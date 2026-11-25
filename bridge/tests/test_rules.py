"""Alert profiles and thresholds. Made-up MAC addresses only."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge.reasons import describe  # noqa: E402
from heimdallr_bridge.rules import Rules  # noqa: E402

AP = "02:aa:00:00:00:01"
STA = "02:bb:00:00:00:02"
STA2 = "02:bb:00:00:00:03"
BC = "ff:ff:ff:ff:ff:ff"


def df(src, dst, bssid=AP, count=1, reason=7, prot=False, ch=36, sub="deauth"):
    return {"t": "df", "sub": sub, "src": src, "dst": dst, "bssid": bssid, "reason": reason,
            "prot": prot, "rssi": -55, "ch": ch, "count": count}


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class RulesTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()

    def rules(self, **cfg):
        names = {AP: {"mac": AP, "match": "config", "label": "Lobby AP"},
                 STA: {"mac": STA, "match": "exact", "label": "CN-LT-01"}}
        return Rules(cfg, lookup=lambda m: names.get(m, {"mac": m, "match": "unknown", "label": "unknown device"}),
                     node="test-node", clock=self.clock, wall=lambda: 1795876659.0)

    def test_normal_disconnects_are_quiet_in_alert_profile(self):
        r = self.rules()
        for _ in range(5):
            self.assertEqual(r.process(df(STA, AP, reason=8, sub="disassoc")), [])
            self.clock.t += 3

    def test_broadcast_medium_then_high_then_quiet(self):
        r = self.rules()
        f = r.process(df(AP, BC))
        self.assertEqual([x["severity"] for x in f], ["medium"])
        self.assertEqual(f[0]["detector"], "deauth_broadcast")
        self.assertEqual(r.process(df(AP, BC)), [])                     # still medium: no repeat
        f = r.process(df(AP, BC, count=9))
        self.assertEqual(f[0]["severity"], "high")                      # escalation goes out at once
        self.assertEqual(f[0]["detector"], "deauth_flood")
        self.assertEqual(f[0]["frames"], 11)
        self.assertEqual(f[0]["target"], BC)
        self.assertEqual(r.process(df(AP, BC, count=5)), [])            # standing flood: no repeat
        self.clock.t += 61
        self.assertEqual(len(r.process(df(AP, BC, count=20))), 1)       # re-alert after realert_s

    def test_finding_shape_for_watchtower(self):
        f = self.rules().process(df(AP, BC, count=12))[0]
        for key in ("ts", "severity", "detector", "summary", "src", "target", "bssid", "module"):
            self.assertIn(key, f)
        self.assertEqual(f["module"], "heimdallr:test-node")
        self.assertEqual(f["src_who"]["label"], "Lobby AP")
        self.assertIn("Lobby AP [%s]" % AP, f["summary"])
        self.assertEqual(f["reasons"], {"7": 12})

    def test_unicast_flood_from_one_sender(self):
        r = self.rules()
        self.assertEqual(r.process(df(AP, STA, count=20)), [])
        f = r.process(df(AP, STA, count=10))
        self.assertEqual((f[0]["severity"], f[0]["target"]), ("high", STA))
        self.assertIn("to CN-LT-01", f[0]["summary"])
        g = self.rules().process(df(AP, STA, count=15)) + []
        self.assertEqual(g, [])

    def test_ap_handshake_flood_is_medium(self):
        r = self.rules()
        r.process(df(AP, STA, count=15, reason=15))
        f = r.process(df(AP, STA2, count=15, reason=2))
        self.assertEqual((f[0]["severity"], f[0]["detector"]), ("medium", "deauth_ap_handshake"))
        self.assertIn("AP Lobby AP [%s] repeatedly disconnected 2 devices" % AP, f[0]["summary"])
        self.assertIn("mostly reason 15: 4-way handshake timeout", f[0]["summary"])
        self.assertIn("wrong password", f[0]["summary"])

    def test_other_reason_in_window_escalates_to_high(self):
        r = self.rules()
        self.assertEqual(r.process(df(AP, STA, count=30, reason=15))[0]["severity"], "medium")
        f = r.process(df(AP, STA, count=1, reason=7))         # attack-style reason joins the window
        self.assertEqual((f[0]["severity"], f[0]["detector"]), ("high", "deauth_flood"))

    def test_handshake_reasons_only_soften_frames_from_the_ap(self):
        f = self.rules().process(df(STA, AP, count=30, reason=15))     # sender isn't the BSSID
        self.assertEqual(f[0]["severity"], "high")
        f = self.rules().process(df(AP, STA, count=30, reason=None, prot=True))  # reason hidden
        self.assertEqual(f[0]["severity"], "high")

    def test_handshake_softening_is_configurable(self):
        f = self.rules(ap_handshake_reasons=[]).process(df(AP, STA, count=30, reason=15))
        self.assertEqual(f[0]["severity"], "high")
        f = self.rules(ap_handshake_severity="low").process(df(AP, STA, count=30, reason=15))
        self.assertEqual(f[0]["severity"], "low")
        with self.assertRaises(ValueError):
            self.rules(ap_handshake_severity="meh")

    def test_flood_to_several_targets(self):
        r = self.rules()
        r.process(df(AP, STA, count=20))
        f = r.process(df(AP, STA2, count=20))
        self.assertEqual(f[0]["target"], "multiple")
        self.assertIn("2 devices", f[0]["summary"])

    def test_window_expires(self):
        r = self.rules()
        r.process(df(AP, STA, count=25))
        self.clock.t += 11
        self.assertEqual(r.process(df(AP, STA, count=10)), [])

    def test_channel_flood_from_many_senders(self):
        r = self.rules(flood_frames=1000)
        out = []
        for i in range(4):
            out += r.process(df("02:cc:00:00:00:%02x" % i, STA, count=20))
        chan = [x for x in out if x["src"] == "multiple"]
        self.assertEqual(len(chan), 1)
        self.assertEqual(chan[0]["target"], "channel 36")

    def test_troubleshoot_reports_each_disconnect_in_plain_english(self):
        r = self.rules(profile="troubleshoot")
        f = r.process(df(STA, AP, reason=8, sub="disassoc"))
        self.assertEqual(f[0]["severity"], "info")
        self.assertEqual(f[0]["detector"], "heimdallr_disconnect")
        self.assertIn("CN-LT-01 [%s] left AP Lobby AP" % STA, f[0]["summary"])
        self.assertIn("station left the network", f[0]["summary"])
        f = r.process(df(AP, STA, reason=None, prot=True))
        self.assertIn("AP Lobby AP [%s] disconnected" % AP, f[0]["summary"])
        self.assertIn("reason hidden (protected frame)", f[0]["summary"])

    def test_troubleshoot_still_raises_floods(self):
        r = self.rules(profile="troubleshoot")
        sev = [x["severity"] for x in r.process(df(AP, BC, count=15))]
        self.assertIn("high", sev)
        self.assertIn("info", sev)

    def test_watch_and_ignore(self):
        r = self.rules(watch=[STA[:8]], ignore=["02:dd"])
        f = r.process(df(STA, AP, reason=8))
        self.assertEqual((f[0]["severity"], f[0]["detector"]), ("low", "heimdallr_watch"))
        self.assertEqual(r.process(df("02:dd:00:00:00:09", BC, count=50)), [])

    def test_off_profile_and_validation(self):
        self.assertEqual(self.rules(profile="off").process(df(AP, BC, count=99)), [])
        with self.assertRaises(ValueError):
            self.rules(profile="loud")
        with self.assertRaises(ValueError):
            self.rules(watch_severity="urgent")

    def test_non_frames_and_bad_counts(self):
        r = self.rules()
        self.assertEqual(r.process({"t": "hb"}), [])
        self.assertEqual(r.process(dict(df(AP, BC), count="x"))[0]["frames"], 1)

    def test_state_is_forgotten(self):
        r = self.rules()
        for i in range(300):
            r.process(df("02:ee:00:00:%02x:%02x" % (i // 256, i % 256), STA))
            self.clock.t += 1
        self.assertLess(len(r._windows), 300)

    def test_describe(self):
        self.assertEqual(describe(8), "reason 8: station left the network")
        self.assertEqual(describe(None, True), "reason hidden (protected frame)")
        self.assertEqual(describe(200), "reason 200")


if __name__ == "__main__":
    unittest.main()
