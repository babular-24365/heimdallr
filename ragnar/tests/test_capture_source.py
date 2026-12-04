"""The Heimdallr sensor as a WiFi Defense capture source (design section 12).

    RAGNAR_DIR=/path/to/Ragnar python -m unittest discover -s ragnar/tests

Builds WiFi Defense's own self-test scenarios (deauth flood, beacon flood,
Karma, evil twin, auth flood) twice: as the event dicts scapy would give, and
as the sensor's frame lines, and checks analyze() finds the same things. A
stand-in bridge answers capture requests in a temporary folder. Made-up MACs.
"""

import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

RAGNAR_DIR = os.environ.get("RAGNAR_DIR")
if RAGNAR_DIR:
    sys.path.insert(0, RAGNAR_DIR)
    import heimdallr_capture as hc  # noqa: E402
    import wifi_defense as wd  # noqa: E402

BC = "ff:ff:ff:ff:ff:ff"
AP = "0a:11:22:33:44:01"
TWIN = "0e:99:88:77:66:01"
ATTACKER = "02:de:ad:be:ef:01"


def mac(prefix, i):
    return "%s:%02x:%02x" % (prefix, i // 256, i % 256)


def scenario():
    """(lines the sensor would print, the events scapy would give for the same frames)."""
    lines, events = [], []

    def add(k, kind, s, d, b, ch=6, r=-50, ms=0, rc=None, p=0, ss=None, sec=None, n=1):
        line = {"t": "f", "k": k, "s": s, "d": d, "b": b, "ch": ch, "r": r, "ms": ms}
        if p:
            line["p"] = 1
        if rc is not None:
            line["rc"] = rc
        if n > 1:
            line["n"] = n
        if ss is not None:
            line.update(ss=ss, sec=sec)
        lines.append(line)
        ev = {"kind": kind, "src": s, "dst": d, "bssid": b, "ssid": ss, "channel": ch, "rssi": r,
              "reason": rc, "protected": bool(p), "ts": ms / 1000.0}
        if kind in ("beacon", "probe_resp"):
            ev["security"] = {"open": "Open", "wep": "WEP", "wpa": "WPA"}.get(sec, "WPA2/3")
        events.extend([ev] + [dict(ev) for _ in range(n - 1)])

    for i in range(40):                                     # broadcast deauth flood, unprotected
        add(12, "deauth", AP, BC, AP, ms=i * 10, rc=7)
    for i in range(35):                                     # beacon flood from random addresses
        b = mac("02:00:00:00", i)
        add(8, "beacon", b, BC, b, ch=1, ms=i, ss="FreeWiFi-%d" % i, sec="open")
    for i in range(6):                                      # one radio answering for six names
        add(5, "probe_resp", ATTACKER, mac("3c:aa:bb:cc", i), ATTACKER, ms=i, ss="Home-%d" % i, sec="open")
    add(8, "beacon", AP, BC, AP, ch=36, ss="Office WiFi", sec="wpa2", n=10)
    add(8, "beacon", TWIN, BC, TWIN, ch=36, ss="Office WiFi", sec="wpa2/wpa3")
    for i in range(40):                                     # auth flood from random senders
        add(11, "auth", mac("06:00:00:00", i % 20), AP, AP, ch=36, ms=i)
    return lines, events


def summary(result):
    return sorted((d.get("type"), d.get("severity")) for d in result["detections"])


@unittest.skipUnless(RAGNAR_DIR, "set RAGNAR_DIR to a Ragnar checkout with the patch applied")
class CaptureSourceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_lines_give_the_same_detections_as_scapy_events(self):
        lines, events = scenario()
        got = []
        for line in lines:
            got.extend(hc.line_to_events(line, 0.0))
        baseline = {"Office WiFi": [AP]}
        a = wd.analyze(events, baseline=baseline, window_secs=15)
        b = wd.analyze(got, baseline=baseline, window_secs=15)
        self.assertEqual(summary(a), summary(b))
        types = {d["type"] for d in b["detections"]}
        for want in ("deauth", "beacon_flood", "karma", "rogue_ap", "auth_flood"):
            self.assertTrue(any(t.startswith(want) for t in types), (want, types))
        self.assertEqual(a["counts"], b["counts"])
        self.assertEqual(a["airspace"], b["airspace"])
        office = [x for x in b["aps"] if x["bssid"] == AP][0]
        self.assertEqual(office["beacons"], 10, "a beacon line with n=10 counts ten beacons")

    def test_new_tool_fingerprints_take_sensor_lines(self):
        # Ragnar 456dd8d's tool fingerprints read sequence numbers, durations and
        # beacon clocks the sensor doesn't send: they must not crash on its lines,
        # and the mdk4 check (frame kinds and reasons only) still names the tool.
        tool, sta = "02:de:ad:be:ef:01", "0a:55:66:77:88:02"
        lines = [{"t": "f", "k": 8, "s": AP, "d": BC, "b": AP, "ch": 6, "r": -50, "ms": i * 100,
                  "ss": "Office WiFi", "sec": "wpa2", "n": 3} for i in range(40)]
        lines += [{"t": "f", "k": 12 if i % 2 else 10, "s": tool, "d": sta, "b": AP, "ch": 6, "r": -40,
                   "ms": 5000 + i * 20, "rc": 7 if i % 2 else 8} for i in range(60)]
        events = [e for line in lines for e in hc.line_to_events(line, 0.0)]
        res = wd.analyze(events, baseline={"Office WiFi": [AP]}, window_secs=15)
        if hasattr(wd, "_deauth_tool_detections"):
            self.assertTrue(any("mdk4" in (d.get("detail") or "") for d in res["detections"]),
                            [d.get("type") for d in res["detections"]])
            self.assertIn("forged beacons, BSSID clones and drone Remote ID", hc.FINGERPRINT_NOTE)

    def test_line_conversion(self):
        ev = hc.line_to_events({"t": "f", "k": 12, "s": "0A:11:22:33:44:01", "d": BC, "b": AP, "ch": 36,
                                "r": -61, "ms": 1500, "p": 1}, 100.0)[0]
        self.assertEqual(ev["kind"], "deauth")
        self.assertEqual(ev["src"], AP)
        self.assertTrue(ev["protected"])
        self.assertIsNone(ev["reason"])
        self.assertEqual(ev["ts"], 101.5)
        self.assertNotIn("security", ev)
        self.assertEqual(hc.line_to_events({"t": "f", "k": 4}, 0), [])           # probe requests aren't sent
        many = hc.line_to_events({"t": "f", "k": 8, "s": AP, "b": AP, "n": 5000, "ss": "", "sec": "owe"}, 0)
        self.assertEqual(len(many), hc.BEACON_EXPAND_MAX)
        self.assertEqual(many[0]["security"], "WPA2/3")
        self.assertEqual(many[0]["ssid"], "")

    def bridge(self, reply):
        """A stand-in bridge: takes the request, writes `reply(req)` lines as the finished file."""
        def run():
            path = os.path.join(self.dir, hc.REQUEST)
            for _ in range(400):
                if os.path.exists(path):
                    with open(path, encoding="utf-8") as fh:
                        req = json.load(fh)
                    os.remove(path)
                    final = os.path.join(self.dir, "capture-%s.jsonl" % req["id"])
                    with open(final + ".part", "w", encoding="utf-8") as fh:
                        for rec in reply(req):
                            fh.write(json.dumps(rec) + "\n")
                    os.replace(final + ".part", final)
                    return
                threading.Event().wait(0.01)
        t = threading.Thread(target=run, daemon=True)
        t.start()
        return t

    def test_capture_round_trip(self):
        lines, _ = scenario()
        seen = {}

        def reply(req):
            seen.update(req)
            return lines + [{"t": "fdone", "id": req["id"], "lines": len(lines), "dropped": 12,
                             "chs": [1, 6, 36], "why": "done"}]
        t = self.bridge(reply)
        got = hc.capture(5, channel=6, directory=self.dir, sleep=lambda s: threading.Event().wait(0.01))
        t.join(2)
        events, done = got
        self.assertEqual(seen["seconds"], 5)
        self.assertEqual(seen["channel"], 6)
        self.assertEqual(done["chs"], [1, 6, 36])
        self.assertGreater(len(events), len(lines))
        self.assertEqual([n for n in os.listdir(self.dir)], [], "the capture file is deleted after reading")
        note = hc.source_note(done)
        self.assertIn("ch 1, 6, 36", note)
        self.assertIn("dropped 12 frames", note)

    def test_bridge_error_is_passed_on(self):
        t = self.bridge(lambda req: [{"t": "fdone", "id": req["id"], "lines": 0, "error": "No sensor."}])
        got = hc.capture(5, directory=self.dir, sleep=lambda s: threading.Event().wait(0.01))
        t.join(2)
        self.assertEqual(got, {"error": "No sensor."})

    def test_no_bridge(self):
        got = hc.capture(5, directory=os.path.join(self.dir, "missing"))
        self.assertIn("isn't running", got["error"])

    def test_bridge_never_answers(self):
        clock = [0.0]

        def sleep(s):
            clock[0] += 10
        got = hc.capture(5, directory=self.dir, sleep=sleep, clock=lambda: clock[0])
        self.assertIn("didn't answer", got["error"])

    def test_adapter_entry(self):
        status = os.path.join(self.dir, "status.json")
        old = hc.STATUS_PATH
        hc.STATUS_PATH = status
        try:
            self.assertIsNone(hc.adapter(), "no Heimdallr installed: no entry")
            for state, cfg, usable, label in (
                    ("connected", {"capture": True}, True, hc.LABEL),
                    ("connected", {"sweep_s": 0}, False, "firmware"),
                    ("searching", {"capture": True}, False, "not connected")):
                with open(status, "w", encoding="utf-8") as fh:
                    json.dump({"state": state, "node_config": cfg}, fh)
                a = hc.adapter()
                self.assertEqual(a["iface"], "heimdallr")
                self.assertEqual(a["monitor_capable"], usable)
                self.assertIn(label, a["label"])
        finally:
            hc.STATUS_PATH = old

    def test_wifi_defense_hooks(self):
        self.assertIn("always listening", wd.enable_monitor("heimdallr")["error"])
        self.assertIn("USB adapter", wd.do_airtime("heimdallr")["error"])
        self.assertIn("USB adapter", wd.do_isolation("heimdallr")["error"])
        lines, _ = scenario()
        old_dir, old_bl = hc.CAPTURE_DIR, wd.get_baseline
        hc.CAPTURE_DIR = self.dir
        wd.get_baseline = lambda: {"Office WiFi": [AP]}
        try:
            t = self.bridge(lambda req: lines + [{"t": "fdone", "id": req["id"], "chs": [1, 6, 36], "dropped": 0}])
            res = wd.do_scan("heimdallr", seconds=3, deep=True)
            t.join(2)
        finally:
            hc.CAPTURE_DIR, wd.get_baseline = old_dir, old_bl
        self.assertEqual(res["interface"], "heimdallr")
        self.assertEqual(res["source"], "heimdallr")
        self.assertIn(res["threat"], ("critical", "warning"))
        self.assertIn("firmware 0.7.0", res["sensor_note"])
        self.assertFalse(res["deep"])


if __name__ == "__main__":
    unittest.main()
