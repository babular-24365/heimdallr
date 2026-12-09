"""A flood's full size: one more finding when it ends. Made-up MAC addresses only."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import service  # noqa: E402
from heimdallr_bridge.outputs import StatusFile  # noqa: E402
from heimdallr_bridge.rules import Rules  # noqa: E402

AP = "02:aa:00:00:00:01"
STA = "02:bb:00:00:00:02"
STA2 = "02:bb:00:00:00:03"
BC = "ff:ff:ff:ff:ff:ff"
WALL = 1795876659.0


def df(src, dst, count=1, reason=7, ch=44, up_ms=None):
    rec = {"t": "df", "sub": "deauth", "src": src, "dst": dst, "bssid": AP, "reason": reason,
           "prot": False, "rssi": -28, "ch": ch, "count": count}
    if up_ms is not None:
        rec["up_ms"] = up_ms
    return rec


class Mem:
    def __init__(self):
        self.items = []

    def write(self, r):
        self.items.append(r)

    def close(self):
        pass


class FloodSummaryTest(unittest.TestCase):
    def rules(self, **cfg):
        return Rules(cfg, node="test-node", clock=lambda: 0.0, wall=lambda: WALL)

    def attack(self, r, start=100.0, secs=21, per_s=50):
        """aireplay-ng both ways, as the sensor reports it: one line a second per direction."""
        out = []
        for i in range(secs):
            out += r.process(df(AP, STA, count=per_s), now=start + i, ts=WALL + i)
            out += r.process(df(STA, AP, count=per_s), now=start + i, ts=WALL + i)
        return out

    def test_a_flood_gets_its_full_size_when_it_ends(self):
        r = self.rules()
        first = self.attack(r)
        self.assertEqual([f["frames"] for f in first], [50, 50], "one alert per direction, at 50 frames")
        self.assertEqual(r.tick(120.0 + 29), [], "still within the quiet time")
        ended = r.tick(120.0 + 30)
        self.assertEqual(len(ended), 2)
        by_src = {f["src"]: f for f in ended}
        f = by_src[AP]
        self.assertTrue(f["ended"])
        self.assertEqual((f["detector"], f["severity"]), ("deauth_flood", "high"))
        self.assertEqual((f["frames"], f["duration_s"], f["reported_frames"]), (1050, 20, 50))
        self.assertEqual(f["peak"], 550, "the busiest 10 s window (11 lines of 50)")
        self.assertEqual(f["reasons"], {"7": 1050})
        self.assertEqual(f["target"], STA)
        self.assertIn("Deauth flood from %s to %s on ch 44: over, 1050 frames in 20 s (up to 550 in 10 s); "
                      "the first alert counted 50" % (AP, STA), f["summary"])
        self.assertEqual(f["started"], WALL)
        self.assertEqual(by_src[STA]["frames"], 1050)
        self.assertEqual(r.tick(500.0), [], "said once")

    def test_the_next_frame_also_ends_a_quiet_flood(self):
        r = self.rules()
        self.attack(r, secs=3)
        out = r.process(df(AP, STA2, count=1, reason=8), now=102.0 + 31, ts=WALL + 33)
        self.assertEqual(sorted(f["src"] for f in out if f.get("ended")), [AP, STA])

    def test_a_flood_that_hardly_grew_needs_no_summary(self):
        r = self.rules()
        r.process(df(AP, STA, count=30), now=100.0)
        r.process(df(AP, STA, count=5), now=101.0)
        self.assertEqual(r.tick(200.0), [])

    def test_below_the_threshold_nothing_is_followed(self):
        r = self.rules()
        r.process(df(AP, STA, count=20), now=100.0)
        self.assertEqual(r._floods, {})

    def test_more_devices_hit_make_the_target_multiple(self):
        r = self.rules()
        r.process(df(AP, STA, count=40), now=100.0)
        r.process(df(AP, STA2, count=40), now=101.0)
        (f,) = [f for f in r.tick(200.0) if f["src"] == AP]
        self.assertEqual((f["target"], f["targets"]), ("multiple", 2))
        self.assertIn("to 2 devices", f["summary"])

    def test_a_broadcast_burst_gets_one_too(self):
        r = self.rules()
        for i in range(5):
            r.process(df(AP, BC, count=10), now=100.0 + i)
        (f,) = r.tick(200.0)
        self.assertEqual((f["detector"], f["frames"]), ("deauth_flood", 50))
        self.assertTrue(f["summary"].startswith("Broadcast deauth from %s on ch 44: over, 50 frames" % AP))
        r.process(df(AP, BC), now=300.0)
        self.assertEqual(r.tick(400.0), [], "a single broadcast deauth says it all")

    def test_finish_wraps_up_floods_still_going(self):
        r = self.rules()
        self.attack(r, secs=5)
        self.assertEqual(len(r.finish()), 2)
        self.assertEqual(r._floods, {})


class ServiceFloodTest(unittest.TestCase):
    def bridge(self):
        cfg = service.load_config(None)
        self.findings = Mem()
        b = service.Bridge(cfg, self.findings, Mem(), StatusFile(None), None, wall=lambda: WALL)
        b.connected("COM5", {"node": "n", "up_ms": 1000})
        return b

    def test_a_heartbeat_ends_a_quiet_flood(self):
        b = self.bridge()
        for i in range(10):
            b.handle(df(AP, STA, count=40, up_ms=2000 + i * 1000))
        self.assertEqual(len(self.findings.items), 1)
        b.handle({"t": "hb", "up_ms": 11000 + 30000})
        self.assertEqual(len(self.findings.items), 2)
        f = self.findings.items[-1]
        self.assertTrue(f["ended"])
        self.assertEqual(f["frames"], 400)

    def test_a_settings_save_keeps_the_flood(self):
        b = self.bridge()
        for i in range(5):
            b.handle(df(AP, STA, count=40, up_ms=2000 + i * 1000))
        b.apply_config(service.load_config(None))
        for i in range(5, 10):
            b.handle(df(AP, STA, count=40, up_ms=2000 + i * 1000))
        b.handle({"t": "hb", "up_ms": 11000 + 30000})
        self.assertEqual(self.findings.items[-1]["frames"], 400)

    def test_a_sensor_restart_wraps_up_the_flood(self):
        b = self.bridge()
        for i in range(5):
            b.handle(df(AP, STA, count=40, up_ms=2000 + i * 1000))
        b.handle({"t": "hello", "fw": "heimdallr", "node": "n", "up_ms": 300})
        self.assertTrue(self.findings.items[-1]["ended"])
        self.assertEqual(self.findings.items[-1]["frames"], 200)


if __name__ == "__main__":
    unittest.main()
