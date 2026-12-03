"""A sensor that is plugged in but silent: a finding once it stays that way."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import service  # noqa: E402
from heimdallr_bridge.outputs import StatusFile  # noqa: E402


class Mem:
    def __init__(self):
        self.items = []

    def write(self, r):
        self.items.append(r)

    def close(self):
        pass


class StuckTest(unittest.TestCase):
    def setUp(self):
        self.found = Mem()
        self.cfg = service.load_config(None)
        self.b = service.Bridge(self.cfg, self.found, Mem(), StatusFile(None), None,
                                clock=lambda: 0.0, wall=lambda: 1795876659.0)

    def stuck(self, silent_s, resets=1):
        return [{"device": "/dev/ttyACM0", "silent_s": silent_s, "resets": resets}]

    def test_one_finding_per_episode(self):
        self.b.searching(self.stuck(30))
        self.assertEqual(self.found.items, [])
        self.assertEqual(self.b.status["sensor_stuck"]["silent_s"], 30)
        self.b.searching(self.stuck(300, resets=0))      # no reset tried yet: wait for it
        self.assertEqual(self.found.items, [])
        self.b.searching(self.stuck(305, resets=2))
        self.b.searching(self.stuck(400, resets=3))
        self.assertEqual(len(self.found.items), 1)
        f = self.found.items[0]
        self.assertEqual((f["severity"], f["detector"]), ("medium", "sensor_not_answering"))
        self.assertIn("has sent nothing for 5 min, even after 2 remote resets", f["summary"])
        self.assertIn("unplug it, wait 5 seconds, plug it back in", f["summary"])
        self.b.connected("/dev/ttyACM0", {"node": "heimdallr-test", "ver": "0.6.0", "up_ms": 1000})
        self.assertIsNone(self.b.status["sensor_stuck"])
        self.b.searching(self.stuck(300))                 # a new episode
        self.assertEqual(len(self.found.items), 2)

    def test_gone_quiet_then_back(self):
        self.b.searching(self.stuck(400))
        self.b.searching([])                              # unplugged, or answering again
        self.assertIsNone(self.b.status["sensor_stuck"])
        self.b.searching(self.stuck(400))
        self.assertEqual(len(self.found.items), 2)

    def test_profile_off_writes_nothing(self):
        self.cfg["alerts"]["profile"] = "off"
        self.b.searching(self.stuck(400))
        self.assertEqual(self.found.items, [])
        self.assertEqual(self.b.status["sensor_stuck"]["resets"], 1)


if __name__ == "__main__":
    unittest.main()
