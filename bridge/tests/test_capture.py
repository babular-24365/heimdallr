"""Wi-Fi Defense captures through the bridge (design section 12). Made-up MACs."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import service  # noqa: E402
from heimdallr_bridge.capture import BUSY, GONE, NO_SENSOR, OLD_FIRMWARE, REQUEST, TIMEOUT  # noqa: E402
from heimdallr_bridge.outputs import StatusFile  # noqa: E402

AP = "0a:11:22:33:44:01"
FAKE = "02:de:ad:00:00:01"


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


class Mem:
    def __init__(self):
        self.items = []

    def write(self, r):
        self.items.append(r)

    def close(self):
        pass


class CaptureTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.mono = Clock(100.0)
        self.wall = Clock(1795876659.0)
        cfg = service.load_config(None)
        cfg["capture_dir"] = self.dir
        self.frames = Mem()
        self.findings = Mem()
        self.b = service.Bridge(cfg, self.findings, self.frames, StatusFile(None), None,
                                clock=self.mono, wall=self.wall)
        self.sent = []
        self.b.send = self.sent.append
        self.b.handle({"t": "cfg", "node": "n1", "channels": [1, 6, 11], "capture": True})

    def tearDown(self):
        self.b.capture.disconnected()        # closes a capture file a test left open
        self.tmp.cleanup()

    def request(self, cap_id="abc", seconds=15, channel=0):
        with open(os.path.join(self.dir, REQUEST), "w", encoding="utf-8") as fh:
            json.dump({"id": cap_id, "seconds": seconds, "channel": channel}, fh)
        self.b.poll_capture()

    def result(self, cap_id="abc"):
        path = os.path.join(self.dir, "capture-%s.jsonl" % cap_id)
        with open(path, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh]

    def done(self, cap_id="abc"):
        return os.path.exists(os.path.join(self.dir, "capture-%s.jsonl" % cap_id))

    def test_capture_round_trip(self):
        self.request(channel=6)
        self.assertEqual(self.sent[-1], {"cmd": "capture", "s": 15, "ch": 6, "id": "abc"})
        self.assertFalse(os.path.exists(os.path.join(self.dir, REQUEST)))
        self.b.handle({"t": "fstart", "id": "abc", "s": 15, "ch": 6})
        self.b.handle({"t": "f", "k": 12, "s": FAKE, "d": "ff:ff:ff:ff:ff:ff", "b": AP, "ch": 6, "r": -50,
                       "ms": 10, "rc": 7, "junk": "dropped"})
        self.b.handle({"t": "f", "k": 8, "s": AP, "d": "ff:ff:ff:ff:ff:ff", "b": AP, "ch": 6, "r": -60,
                       "ms": 20, "n": 3, "ss": "Office WiFi", "sec": "wpa2"})
        self.assertFalse(self.done(), "not visible to Ragnar until the sensor says it's done")
        self.b.handle({"t": "fdone", "id": "abc", "lines": 2, "dropped": 0, "secs": 15, "ch": 6,
                       "why": "done", "chs": [6]})
        rows = self.result()
        self.assertEqual(len(rows), 3)
        self.assertNotIn("junk", rows[0])
        self.assertEqual(rows[0]["rc"], 7)
        self.assertEqual(rows[1]["n"], 3)
        self.assertEqual(rows[2]["t"], "fdone")
        self.assertEqual(rows[2]["chs"], [6])
        self.assertNotIn("error", rows[2])
        self.assertEqual(self.b.status["last_capture"]["lines"], 2)

    def test_frame_lines_never_reach_logs_or_findings(self):
        self.request()
        self.b.handle({"t": "fstart", "id": "abc", "s": 15, "ch": 0})
        for i in range(30):
            self.b.handle({"t": "f", "k": 12, "s": FAKE, "d": "ff:ff:ff:ff:ff:ff", "b": AP, "ch": 6,
                           "r": -50, "ms": i})
        self.b.handle({"t": "fdone", "id": "abc", "lines": 30, "dropped": 0, "why": "done", "chs": [6]})
        self.assertEqual(self.frames.items, [])
        self.assertEqual(self.findings.items, [])

    def test_frame_lines_without_a_capture_are_ignored(self):
        self.b.handle({"t": "f", "k": 8, "s": AP, "b": AP, "ch": 1, "ms": 0})
        self.assertEqual(os.listdir(self.dir), [])

    def test_no_sensor(self):
        self.b.send = None
        self.request()
        self.assertEqual(self.result()[-1]["error"], NO_SENSOR)

    def test_old_firmware(self):
        self.b.handle({"t": "cfg", "node": "n1", "channels": [1, 6, 11], "sweep_s": 0})
        self.request()
        self.assertEqual(self.result()[-1]["error"], OLD_FIRMWARE)
        self.assertEqual([m for m in self.sent if m.get("cmd") == "capture"], [])

    def test_reconnect_forgets_capture_support_until_cfg(self):
        self.b.connected("/dev/ttyACM0", {"node": "n1", "ver": "0.5.0", "up_ms": 1000})
        self.request()
        self.assertEqual(self.result()[-1]["error"], OLD_FIRMWARE)

    def test_busy(self):
        self.request("one")
        self.request("two")
        self.assertEqual(self.result("two")[-1]["error"], BUSY)
        self.assertFalse(self.done("one"))

    def test_bad_request(self):
        self.request(seconds=500)
        self.assertIn("error", self.result()[-1])
        with open(os.path.join(self.dir, REQUEST), "w", encoding="utf-8") as fh:
            json.dump({"id": "../../etc/x", "seconds": 15}, fh)
        self.b.poll_capture()
        self.assertEqual(sorted(os.listdir(self.dir)), ["capture-abc.jsonl"])

    def test_timeout(self):
        self.request(seconds=5)
        self.b.handle({"t": "f", "k": 8, "s": AP, "b": AP, "ch": 1, "ms": 0})
        self.mono.t += 16
        self.b.poll_capture()
        rows = self.result()
        self.assertEqual(rows[-1]["error"], TIMEOUT)
        self.assertEqual(rows[-1]["lines"], 1)
        self.assertEqual(self.sent[-1], {"cmd": "capture", "off": True})

    def test_disconnect(self):
        self.request()
        self.b.disconnected("device lost")
        self.assertEqual(self.result()[-1]["error"], GONE)

    def test_sensor_refuses(self):
        self.request()
        self.b.handle({"t": "err", "msg": "capture: one is already running"})
        self.assertIn("refused", self.result()[-1]["error"])

    def test_late_fdone_for_another_id_is_ignored(self):
        self.request()
        self.b.handle({"t": "fdone", "id": "old", "lines": 0})
        self.assertFalse(self.done())

    def test_stale_files_are_removed(self):
        old = os.path.join(self.dir, "capture-zzz.jsonl")
        with open(old, "w") as fh:
            fh.write("{}\n")
        os.utime(old, (self.wall.t - 700, self.wall.t - 700))
        self.b.poll_capture()
        self.assertFalse(os.path.exists(old))

    def test_missing_folder_is_quiet(self):
        self.b.capture.dir = os.path.join(self.dir, "nope")
        self.b.poll_capture()            # no error, nothing written


if __name__ == "__main__":
    unittest.main()
