"""--why: each sender's deauths checked against the stale-session rule.
Made-up MAC addresses only."""

import datetime as dt
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import service, why  # noqa: E402

AP = "02:aa:00:00:00:01"
AP2 = "02:aa:00:00:00:02"
PRINTER = "02:dd:00:00:00:07"
STRANGER = "02:cc:00:00:00:09"
STA = "02:bb:00:00:00:02"
STA2 = "02:bb:00:00:00:03"


def df(src, dst, ts, bssid=None, count=1, reason=6, rssi=-75, prot=False, ch=11):
    return {"t": "df", "sub": "deauth", "src": src, "dst": dst, "bssid": bssid or src, "reason": reason,
            "prot": prot, "rssi": rssi, "ch": ch, "count": count, "ts": ts}


class WhyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.cfg = service.load_config(None)
        self.cfg.update({"frames_log": str(d / "frames.jsonl"), "aps_file": str(d / "aps.json"),
                         "trust_file": str(d / "trusted.json"), "trusted_bssids": [AP, AP2]})
        now = time.time()
        base = {"rssi_dev": 1, "rssi_n": 500, "last_seen": now, "ch": 11, "ssid": "Office"}
        aps = {AP: dict(base, rssi=-75, rssi_avg=-75), AP2: dict(base, rssi=-45, rssi_avg=-45),
               PRINTER: dict(base, rssi=-87, rssi_avg=-87, ssid="DIRECT-xx")}
        Path(self.cfg["aps_file"]).write_text(json.dumps(aps))
        self.day = dt.date(2026, 12, 1)
        t = dt.datetime.combine(self.day, dt.time(10, 15)).timestamp()
        frames = [
            df(AP, STA, t, count=40),                          # fits, close
            df(AP, STA2, t + 1, count=3, rssi=-82),            # fits, a few dB off
            df(AP, STA, t + 2, count=2, reason=None, prot=True),
            df(AP2, STA, t + 3, count=5, reason=15, rssi=-45),
            df(AP2, STA2, t + 4, count=4, rssi=-30),           # 15 dB off: doesn't fit
            df(PRINTER, STA, t + 5, count=55, reason=7, rssi=-86),
            df(STA2, AP2, t + 6, bssid=AP2, reason=None, prot=True, rssi=-60),
            df(STRANGER, STA, t + 7, count=9, reason=7, rssi=-50),
            df(AP, STA, t + 8, count=7, ch=6),                 # other channel
            df(AP, STA, t - 3600, count=99),                   # outside the time
        ]
        Path(self.cfg["frames_log"] + ".1").write_text("".join(json.dumps(f) + "\n" for f in frames[:5]))
        Path(self.cfg["frames_log"]).write_text("".join(json.dumps(f) + "\n" for f in frames[5:]) + "not json\n")

    def tearDown(self):
        self.tmp.cleanup()

    def run_why(self, **kw):
        lines = []
        rc = why.main(self.cfg, date="2026-12-01", since="10:00", until="10:45", out=lines.append, **kw)
        return rc, "\n".join(lines)

    def test_breakdown_on_one_channel(self):
        rc, text = self.run_why(ch=11)
        self.assertEqual(rc, 0)
        self.assertIn("ch 11: 119 frames from 5 senders; 13 don't fit", text)
        self.assertIn("..:00:00:01  your radio  45 frames", text)
        self.assertIn("   40  fits: at its beacons' signal", text)
        self.assertIn("    3  fits: a few dB off its beacons", text)
        self.assertIn("    2  fits: protected (PMF), signal not judged", text)
        self.assertIn("    5  fits: at its beacons' signal", text)                   # reason 15 from AP2
        self.assertIn("    4  signal too far off its beacons", text)
        self.assertIn("e.g. signal 15 dB off its beacons (limit 10) at -30 dBm", text)
        self.assertIn("..:00:00:07  an AP that isn't yours  55 frames", text)
        self.assertIn("   55  fits (a neighbour's AP): at its beacons' signal", text)
        self.assertIn("    1  fits: a device logging off your AP, protected", text)
        self.assertIn("not a known AP (a device, or a spoofed address)", text)
        self.assertIn("trust it in Heimdallr Nodes > Access Points", text)
        self.assertNotIn("ch 6", text)

    def test_bursts(self):
        rc, text = self.run_why(ch=11)
        self.assertIn("    bursts of 30+ frames in 10 s:", text)
        self.assertIn("10:15:00-10:15:02  45 frames: 40 at its signal, 3 a few dB off, 2 protected -> rated lower "
                      "(your AP's stale sessions)", text)
        self.assertIn("10:15:05-10:15:05  55 frames: 55 at its signal -> rated low (a neighbour's AP)", text)
        self.assertEqual(text.count("bursts of 30+"), 2, "AP2 (9 frames) and the stranger (9) have none")
        self.assertIn("No burst of 30+ frames was rated HIGH; 13 frames don't fit.", text)
        self.assertNotIn("A burst mostly off its AP's signal", text)

    def test_burst_mostly_off_signal_is_high(self):
        t = dt.datetime.combine(self.day, dt.time(10, 30)).timestamp()
        Path(self.cfg["frames_log"] + ".1").unlink()
        with open(self.cfg["frames_log"], "w", encoding="utf-8") as fh:
            fh.write(json.dumps(df(AP, STA, t, count=10)) + "\n")                 # at its signal
            fh.write(json.dumps(df(AP, STA2, t + 4, count=24, rssi=-82)) + "\n")  # a few dB off
            fh.write(json.dumps(df(AP, STA, t + 30, count=31)) + "\n")            # a second burst
            fh.write(json.dumps(df(AP, STA, t + 32, count=1, rssi=-30)) + "\n")   # 45 dB off: doesn't fit
        rc, text = self.run_why(ch=11)
        self.assertIn("10:30:00-10:30:04  34 frames: 10 at its signal, 24 a few dB off -> HIGH: fewer than half "
                      "at its own signal", text)
        self.assertIn("10:30:30-10:30:32  32 frames: 31 at its signal, 1 don't fit -> HIGH: 1 frame don't fit", text)
        self.assertIn("2 bursts rated HIGH (1 with fewer than half at its own signal, 1 with frames that don't fit); "
                      "1 frame doesn't fit.", text)
        self.assertIn("A burst mostly off its AP's signal can be the AP itself at a busy moment", text)
        self.assertIn("Each frame that doesn't fit makes a flood around it HIGH", text)

    def test_neighbour_twin_and_bleed(self):
        t = dt.datetime.combine(self.day, dt.time(10, 30)).timestamp()
        aps = json.loads(Path(self.cfg["aps_file"]).read_text())
        aps[STRANGER] = dict(aps[AP], rssi=-50, rssi_avg=-50)   # a radio you marked as not yours
        aps[AP]["ch"] = 6
        Path(self.cfg["aps_file"]).write_text(json.dumps(aps))
        self.cfg["distrusted_bssids"] = [STRANGER]
        with open(self.cfg["frames_log"], "a", encoding="utf-8") as fh:
            fh.write(json.dumps(df(AP, STA, t, count=2, reason=7, rssi=-105)) + "\n")   # ch 6 radio, on ch 11
        rc, text = self.run_why(ch=11)
        self.assertIn("    9  not one of your trusted radios", text)          # the twin is never a neighbour
        self.assertIn("    2  heard from its own channel (ch 6), judged there", text)

    def test_replays_the_live_verdict(self):
        # Logged by bridge 0.13.2+ while the AP's beacons were at -75; the
        # sensor has moved since and now hears them at -45.
        t = dt.datetime.combine(self.day, dt.time(10, 30)).timestamp()
        Path(self.cfg["frames_log"] + ".1").unlink()
        with open(self.cfg["frames_log"], "w", encoding="utf-8") as fh:
            for rssi in (-75, -76):
                rec = df(AP, STA, t, count=20, rssi=rssi)
                rec.update({"fit": "close", "why": "fits: at its beacons' signal", "base": -75})
                fh.write(json.dumps(rec) + "\n")
            fh.write(json.dumps(df(AP, STA2, t + 1, count=3, rssi=-75)) + "\n")   # logged before 0.13.2
        aps = json.loads(Path(self.cfg["aps_file"]).read_text())
        aps[AP]["rssi_avg"] = aps[AP]["rssi"] = -45
        Path(self.cfg["aps_file"]).write_text(json.dumps(aps))
        rc, text = self.run_why(ch=11)
        self.assertIn("   40  fits: at its beacons' signal", text)
        self.assertIn("its beacons then -75 dBm (3 older frames checked against today's)", text)
        self.assertIn("    3  signal too far off its beacons", text)
        self.assertIn("3 frames logged before bridge 0.13.2 were checked against", text)

    def test_every_channel_and_safe_to_share(self):
        rc, text = self.run_why()
        self.assertIn("ch 6: 7 frames from 1 sender; 0 don't fit", text)
        self.assertIn("ch 11:", text)
        for mac in (AP, AP2, PRINTER, STRANGER, STA, STA2):
            self.assertNotIn(mac, text)
        self.assertNotIn("Office", text)
        self.assertNotIn("DIRECT", text)

    def test_all_fit(self):
        lines = []
        why.main(self.cfg, ch=6, date="2026-12-01", since="10:00", until="10:45", out=lines.append)
        text = "\n".join(lines)
        self.assertIn("No burst was rated HIGH, and every frame fits.", text)
        self.assertNotIn("treat it as a real attack", text, "no advice when there's nothing to act on")

    def test_nothing_and_bad_times(self):
        lines = []
        why.main(self.cfg, ch=1, date="2026-12-01", since="10:00", until="10:45", out=lines.append)
        self.assertIn("No deauth/disassoc frames in that time.", lines)
        lines = []
        self.assertEqual(why.main(self.cfg, since="25:99", out=lines.append), 2)

    def test_cli(self):
        cfg_path = Path(self.tmp.name) / "heimdallr.json"
        cfg_path.write_text(json.dumps({k: self.cfg[k] for k in ("frames_log", "aps_file", "trust_file",
                                                                  "trusted_bssids")}))
        self.assertEqual(service.main(["--config", str(cfg_path), "--why", "--ch", "11",
                                       "--date", "2026-12-01", "--since", "10:00", "--until", "10:45"]), 0)


if __name__ == "__main__":
    unittest.main()
