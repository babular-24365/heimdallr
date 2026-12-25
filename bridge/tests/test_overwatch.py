"""Overwatch focus requests: pinning the sensor and tagging what it hears. Made-up MACs only."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import service  # noqa: E402
from heimdallr_bridge.outputs import StatusFile  # noqa: E402
from heimdallr_bridge.overwatch import FocusDesk, parse_request  # noqa: E402

AP = "02:aa:00:00:00:01"
STA = "02:bb:00:00:00:02"


class Mem:
    def __init__(self):
        self.items = []

    def write(self, r):
        self.items.append(r)

    def close(self):
        pass


class Wall:
    def __init__(self):
        self.t = 1795876659.0

    def __call__(self):
        return self.t


class OverwatchTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "focus-request.json"
        self.wall = Wall()
        self.sent = []
        self.desk = FocusDesk(str(self.path), wall=self.wall)

    def tearDown(self):
        self.tmp.cleanup()

    def request(self, **req):
        self.path.write_text(json.dumps(req), encoding="utf-8")
        st = self.path.stat()
        os.utime(self.path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))   # a rewrite within one tick
        self.desk.poll(self.sent.append)

    def test_a_request_pins_the_sensor_and_tags_findings(self):
        self.request(engagement_id="eng-42", channel=44, secs=600, bssid=AP.upper())
        self.assertEqual(self.sent, [{"cmd": "focus", "ch": 44, "secs": 600}])
        self.assertEqual(self.desk.status["state"], "active")
        f = self.desk.tag({"ts": self.wall.t + 5, "detector": "deauth_flood"})
        self.assertEqual((f["engagement_id"], f["overwatch"], f["engagement_bssid"]), ("eng-42", True, AP))
        self.assertNotIn("engagement_id", self.desk.tag({"ts": self.wall.t - 5}), "before the engagement")

    def test_the_file_is_read_once_per_change(self):
        self.request(engagement_id="eng-42", channel=44, secs=600)
        self.desk.poll(self.sent.append)
        self.assertEqual(len(self.sent), 1)

    def test_rewriting_renews(self):
        self.request(engagement_id="eng-42", channel=44, secs=600)
        self.wall.t += 500
        self.request(engagement_id="eng-42", channel=44, secs=600)
        self.assertEqual(len(self.sent), 2)
        self.assertEqual(self.desk.status["until"], round(self.wall.t + 600, 3))
        self.assertEqual(self.desk.active["start"], self.wall.t - 500, "the same engagement")

    def test_off_releases_and_late_summaries_are_still_tagged(self):
        self.request(engagement_id="eng-42", channel=44, secs=600)
        start = self.wall.t
        self.wall.t += 20
        self.request(off=True)
        self.assertEqual(self.sent[-1], {"cmd": "focus", "off": True})
        self.assertEqual(self.desk.status["state"], "idle")
        self.assertEqual(self.desk.status["last"]["why"], "released")
        self.wall.t += 60
        summary = self.desk.tag({"ts": self.wall.t, "ended": True, "started": start + 3})
        self.assertEqual(summary["engagement_id"], "eng-42", "the flood started during the engagement")
        self.assertNotIn("engagement_id", self.desk.tag({"ts": self.wall.t}), "after the release")

    def test_deleting_the_file_releases(self):
        self.request(engagement_id="eng-42", channel=44, secs=600)
        self.path.unlink()
        self.desk.poll(self.sent.append)
        self.assertEqual(self.sent[-1], {"cmd": "focus", "off": True})
        self.assertIsNone(self.desk.active)

    def test_it_expires_without_renewal(self):
        self.request(engagement_id="eng-42", channel=44, secs=60)
        self.wall.t += 61
        self.desk.poll(self.sent.append)
        self.assertEqual(self.desk.status["last"]["why"], "expired")
        self.assertEqual(self.sent[-1], {"cmd": "focus", "off": True})
        self.assertEqual(len(self.sent), 2, "expiration releases the sensor once")
        self.assertIsNone(self.desk.active)
        self.desk.poll(self.sent.append)
        self.assertEqual(len(self.sent), 2, "later polls do not release again")

    def test_a_new_engagement_replaces_the_old(self):
        self.request(engagement_id="eng-1", channel=44, secs=600)
        self.wall.t += 10
        self.request(engagement_id="eng-2", channel=157, secs=600)
        self.assertEqual(self.sent[-1], {"cmd": "focus", "ch": 157, "secs": 600})
        self.assertEqual(self.desk.tag({"ts": self.wall.t - 5})["engagement_id"], "eng-1")
        self.assertEqual(self.desk.tag({"ts": self.wall.t + 5})["engagement_id"], "eng-2")

    def test_the_pin_comes_back_after_a_restart_or_a_deep_scan(self):
        self.request(engagement_id="eng-42", channel=44, secs=600)
        self.wall.t += 100
        self.desk.reconnected(self.sent.append)
        self.assertEqual(self.sent[-1], {"cmd": "focus", "ch": 44, "secs": 500})
        self.desk.focus_record({"t": "focus", "on": True, "ch": 36, "why": "capture"}, self.sent.append)
        self.assertEqual(len(self.sent), 2, "a deep scan has the radio for now")
        self.desk.focus_record({"t": "focus", "on": False, "ch": 36, "why": "capture"}, self.sent.append)
        self.assertEqual(self.sent[-1]["ch"], 44)
        self.desk.focus_record({"t": "focus", "on": True, "ch": 44, "why": "manual"}, self.sent.append)
        self.assertEqual(len(self.sent), 3, "our own pin: nothing to do")

    def test_bad_requests_are_ignored_and_say_why(self):
        self.request(engagement_id="eng-42", channel=44, secs=600)
        self.request(engagement_id="eng 42!", channel=44)
        self.assertIn("engagement_id", self.desk.status["error"])
        self.assertEqual(self.desk.active["engagement_id"], "eng-42", "the running engagement stays")
        for bad, word in [({"engagement_id": "e", "channel": 15}, "channel"),
                          ({"engagement_id": "e", "channel": 44, "secs": 5}, "secs"),
                          ({"engagement_id": "e", "channel": 44, "bssid": "nope"}, "bssid"),
                          ([], "object")]:
            with self.assertRaises(ValueError) as cm:
                parse_request(json.dumps(bad))
            self.assertIn(word, str(cm.exception))
        self.assertEqual(parse_request('{"engagement_id": "e", "channel": 6}')["secs"], 600)


class ServiceOverwatchTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "focus-request.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_findings_and_frames_carry_the_engagement(self):
        cfg = service.load_config(None)
        cfg["focus_request_file"] = str(self.path)
        findings, frames, sent = Mem(), Mem(), []
        wall = Wall()
        b = service.Bridge(cfg, findings, frames, StatusFile(None), None, wall=wall)
        b.connected("COM5", {"node": "n", "up_ms": 1000})
        b.send = sent.append
        self.path.write_text(json.dumps({"engagement_id": "eng-42", "channel": 36, "secs": 600}), encoding="utf-8")
        b.poll_capture()
        self.assertEqual(sent[-1], {"cmd": "focus", "ch": 36, "secs": 600})
        self.assertEqual(b.status["overwatch"]["engagement_id"], "eng-42")
        wall.t += 1
        b.handle({"t": "df", "sub": "deauth", "src": AP, "dst": STA, "bssid": AP, "reason": 7, "prot": False,
                  "rssi": -60, "ch": 36, "count": 40, "up_ms": 2000})
        self.assertEqual(frames.items[-1]["engagement_id"], "eng-42")
        self.assertEqual(findings.items[-1]["engagement_id"], "eng-42")
        self.assertTrue(findings.items[-1]["overwatch"])
        b.handle({"t": "hello", "fw": "heimdallr", "node": "n", "up_ms": 300})
        self.assertEqual(sent[-1]["cmd"], "focus", "the restarted sensor gets the pin back")

    def test_a_focus_confirms_a_reconnect_on_a_target_ap(self):
        cfg = service.load_config(None)
        cfg["focus_request_file"] = str(self.path)
        findings, frames, sent = Mem(), Mem(), []
        wall = Wall()
        b = service.Bridge(cfg, findings, frames, StatusFile(None), None, wall=wall)
        b.connected("COM5", {"node": "n", "up_ms": 1000})
        b.send = sent.append
        target = "02:cc:00:00:00:09"                  # not one of the operator's networks
        self.path.write_text(json.dumps({"engagement_id": "eng-9", "channel": 44, "secs": 600,
                                         "bssid": target}), encoding="utf-8")
        b.poll_capture()
        # a deauth at the target, then the device completes handshake messages right after
        b.handle({"t": "df", "sub": "deauth", "src": "02:dd:00:00:00:01", "dst": STA, "bssid": target,
                  "reason": 7, "prot": False, "rssi": -30, "ch": 44, "count": 1, "up_ms": 2000})
        for m in (1, 2, 3):
            b.handle({"t": "eap", "msg": m, "pmkid": False, "sta": STA, "bssid": target,
                      "to_ap": m in (2, 4), "ch": 44, "rssi": -30, "up_ms": 2100 + m})
        hh = [f for f in findings.items if f.get("detector") == "handshake_harvest"]
        self.assertEqual(len(hh), 1, "the reconnect is confirmed for the focused target")
        self.assertEqual(hh[0]["engagement_id"], "eng-9")
        self.assertTrue(hh[0]["overwatch"])


if __name__ == "__main__":
    unittest.main()
