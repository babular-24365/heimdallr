"""Deep scan with the Heimdallr sensor (design section 13, patch 0.15.0).

    RAGNAR_DIR=/path/to/Ragnar python -m unittest discover -s ragnar/tests

The sensor's handshake summaries and probe requests are turned into minimal
802.11 frames and fed to Ragnar's own wifiwatch; its deep-scan detectors must
fire on them exactly as on real frames. Made-up MACs.
"""

import json
import os
import sys
import tempfile
import threading
import unittest

RAGNAR_DIR = os.environ.get("RAGNAR_DIR")
if RAGNAR_DIR:
    sys.path.insert(0, RAGNAR_DIR)
    import heimdallr_capture as hc  # noqa: E402
    import heimdallr_view as v  # noqa: E402
    import wifi_defense as wd  # noqa: E402
    from python import wifiwatch as ww  # noqa: E402

AP = "0a:11:22:33:44:01"
STA = "0a:55:66:77:88:02"
LAPTOP = "00:1b:00:00:00:05"
TOOL = "02:de:ad:be:ef:01"
BC = "ff:ff:ff:ff:ff:ff"


def eap(msg, sta=STA, pmkid=False, ms=0):
    return {"t": "eap", "msg": msg, "pmkid": pmkid, "sta": sta, "bssid": AP, "to_ap": msg in (2, 4),
            "ch": 6, "rssi": -60, "ms": ms}


def deauth(dst, ms, rc=7, src=AP):
    return {"t": "f", "k": 12, "s": src, "d": dst, "b": AP, "ch": 6, "r": -50, "ms": ms, "rc": rc}


def probe(ss, ms, sta=LAPTOP):
    return {"t": "f", "k": 4, "s": sta, "d": BC, "b": BC, "ch": 6, "r": -50, "ms": ms, "ss": ss}


@unittest.skipUnless(RAGNAR_DIR, "needs RAGNAR_DIR")
class FrameTest(unittest.TestCase):
    def test_wifiwatch_reads_the_frames_as_the_sensor_saw_them(self):
        for msg in (1, 2, 3, 4):
            for pmkid in (False, True):
                with self.subTest(msg=msg, pmkid=pmkid):
                    f = ww.parse_dot11(hc.frame_bytes(eap(msg, pmkid=pmkid)))
                    self.assertEqual((f["ftype"], f["sa"] if msg in (2, 4) else f["da"], f["bssid"]),
                                     (2, STA, AP))
                    self.assertEqual(f["to_ap"], msg in (2, 4))
                    self.assertEqual(f["eapol"]["msg"], msg)
                    self.assertEqual(f["eapol"]["pmkid"], pmkid and msg == 1)
        d = ww.parse_dot11(hc.frame_bytes(deauth(STA, 0, rc=6)))
        self.assertEqual((d["subtype"], d["da"], d["sa"], d["reason"]), (12, STA, AP, 6))
        p = ww.parse_dot11(hc.frame_bytes(probe("Home", 0)))
        self.assertEqual((p["subtype"], p["sa"], p["ssid"]), (4, LAPTOP, "Home"))

    def test_nothing_crackable_in_the_frames(self):
        frame = hc.frame_bytes(eap(1, pmkid=True))
        self.assertEqual(frame[-16:], bytes(16), "the PMKID is zeros: the sensor never sends it")
        self.assertIsNone(hc.frame_bytes({"t": "eap", "msg": 9, "sta": STA, "bssid": AP}))
        self.assertIsNone(hc.frame_bytes({"t": "f", "k": 4, "s": LAPTOP, "d": BC, "b": BC}))  # wildcard

    def test_wifiwatch_detectors_fire(self):
        raw = ([eap(1, pmkid=True, ms=0)] +
               [deauth(STA, 1000)] + [eap(m, ms=1500 + m) for m in (1, 2, 3, 4)] +
               [probe(n, 2000 + i) for i, n in enumerate(("Home", "Hotel", "Cafe", "Airport"))])
        alerts = []
        watch = ww.WifiWatch(emit=alerts.append)
        for frame, ts, freq in hc.wifiwatch_frames(raw, 1000.0):
            watch.handle(frame, ts, freq)
        dets = {a["detector"] for a in alerts}
        self.assertTrue({"pmkid_harvest", "handshake_harvest", "pnl_leak"} <= dets, dets)


@unittest.skipUnless(RAGNAR_DIR, "needs RAGNAR_DIR")
class DeepScanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.status = os.path.join(self.dir, "status.json")
        self.saved = (hc.CAPTURE_DIR, hc.STATUS_PATH, wd.get_baseline, hc._trusted_radios)
        hc.CAPTURE_DIR, hc.STATUS_PATH = self.dir, self.status
        wd.get_baseline = lambda: {}
        hc._trusted_radios = lambda: {AP}

    def tearDown(self):
        hc.CAPTURE_DIR, hc.STATUS_PATH, wd.get_baseline, hc._trusted_radios = self.saved
        self.tmp.cleanup()

    def fw(self, deep):
        with open(self.status, "w", encoding="utf-8") as fh:
            json.dump({"state": "connected", "node_config": {"capture": True, "deep": deep}}, fh)

    def scan(self, lines, info):
        seen = {}

        def run():
            path = os.path.join(self.dir, hc.REQUEST)
            for _ in range(400):
                if os.path.exists(path):
                    with open(path, encoding="utf-8") as fh:
                        req = json.load(fh)
                    seen.update(req)
                    os.remove(path)
                    final = os.path.join(self.dir, "capture-%s.jsonl" % req["id"])
                    with open(final + ".part", "w", encoding="utf-8") as fh:
                        for rec in lines + [{"t": "fdone", "id": req["id"], "chs": [6], "dropped": 0, "deep": info}]:
                            fh.write(json.dumps(rec) + "\n")
                    os.replace(final + ".part", final)
                    return
                threading.Event().wait(0.01)
        t = threading.Thread(target=run, daemon=True)
        t.start()
        res = wd.do_scan("heimdallr", seconds=3, deep=True)
        t.join(2)
        return res, seen

    def test_deep_scan_with_the_sensor(self):
        self.fw(True)
        lines = ([eap(1, sta=TOOL, pmkid=True, ms=0)] +
                 [deauth(STA, 1000, rc=6)] + [eap(m, ms=1500 + m) for m in (1, 2, 3, 4)] +
                 [probe(n, 2000 + i) for i, n in enumerate(("Home", "Hotel", "Cafe", "Airport"))])
        res, seen = self.scan(lines, {"deep": True, "eapol": True, "probes": True, "asked": True})
        self.assertTrue(seen.get("deep"))
        self.assertTrue(res["deep"])
        types = {d["type"]: d for d in res["detections"]}
        self.assertTrue({"pmkid_harvest", "handshake_harvest", "pnl_leak"} <= set(types), set(types))
        self.assertEqual(types["pmkid_harvest"]["severity"], "pmkid", "Ragnar's rating is kept")
        self.assertIn("Heimdallr: putting a PMKID", types["pmkid_harvest"]["detail"])
        self.assertIn("your own AP with a stale-session reason", types["handshake_harvest"]["detail"])
        self.assertNotIn("leak check is off", res["sensor_note"])
        if hasattr(wd, "_forged_beacon_detections"):
            self.assertIn("not checked with the sensor: attack tools named", res["sensor_note"])

    def test_forged_deauth_gets_no_reassuring_note(self):
        self.fw(True)
        lines = [deauth(STA, 1000, rc=7, src=TOOL)] + [eap(m, ms=1500 + m) for m in (1, 2, 3, 4)]
        res, _ = self.scan(lines, {"deep": True, "eapol": True, "probes": False, "asked": True})
        hh = [d for d in res["detections"] if d["type"] == "handshake_harvest"]
        self.assertTrue(hh)
        self.assertNotIn("heimdallr_note", hh[0])
        self.assertIn("leak check is off", res["sensor_note"])

    def test_old_firmware_says_so(self):
        self.fw(False)
        res, seen = self.scan([], {})
        self.assertNotIn("deep", seen)
        self.assertFalse(res["deep"])
        self.assertIn("firmware 0.7.0", res["sensor_note"])


@unittest.skipUnless(RAGNAR_DIR, "needs RAGNAR_DIR")
class TabTest(unittest.TestCase):
    def test_settings(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "heimdallr.json")
            s = v.update_settings({}, path)
            self.assertEqual((s["watch_handshakes"], s["pnl_check"]), (True, False))
            s = v.update_settings({"pnl_check": True, "watch_handshakes": False}, path)
            self.assertEqual((s["watch_handshakes"], s["pnl_check"]), (False, True))
            with self.assertRaises(ValueError):
                v.update_settings({"pnl_check": "yes"}, path)

    def test_report_card_badge(self):
        base = {"sec": "wpa2", "pmf": 1, "pmkid": 1795876659}
        self.assertIn("pmkid", v._radio_grade(base)[1])
        self.assertEqual(v._radio_grade(base)[0], "fair")
        self.assertNotIn("pmkid", v._radio_grade(dict(base, sec="enterprise"))[1])
        self.assertNotIn("pmkid", v._radio_grade(dict(base, sec="wpa3"))[1])

    def test_facts_and_checks(self):
        for det, word in (("pmkid_harvest", "never answered"), ("handshake_harvest", "deauth-and-capture"),
                          ("pmkid_exposed", "not an attack"), ("pnl_leak", "names are not shown"),
                          ("deauth_neighbour_stale", "can only disconnect devices joined to THAT AP")):
            with self.subTest(det):
                facts = " | ".join(v._finding_facts({"detector": det, "src": AP, "bssid": AP}, {}, {}, {}, {},
                                                    [], [], {}))
                self.assertIn(word, facts)
                self.assertIn("added by Heimdallr", v.explain_footer({"subject": {"detector": det}}))


if __name__ == "__main__":
    unittest.main()
