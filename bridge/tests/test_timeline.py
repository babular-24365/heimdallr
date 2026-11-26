"""Per-device join/roam/disconnect timeline. Made-up MACs."""

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import service  # noqa: E402
from heimdallr_bridge.aps import ApBook  # noqa: E402
from heimdallr_bridge.outputs import StatusFile  # noqa: E402
from heimdallr_bridge.timeline import Timeline, event_text  # noqa: E402

AP1 = "0a:11:22:33:44:01"
AP2 = "0a:11:22:33:44:02"
PHONE = "02:aa:bb:cc:dd:01"
LAPTOP = "3c:aa:bb:cc:dd:02"


class Clock:
    def __init__(self):
        self.t = 1795876659.0

    def __call__(self):
        return self.t


class Mem:
    def __init__(self):
        self.items = []

    def write(self, r):
        self.items.append(r)

    def close(self):
        pass


def sta(mac, bssid, sub="assoc", ssid="Office WiFi"):
    return {"t": "sta", "sub": sub, "mac": mac, "bssid": bssid, "ssid": ssid, "rsn": True, "pmf": 1,
            "sec": "wpa2", "rssi": -55, "ch": 36, "up_ms": 1000}


def df(src, dst, bssid, reason=15, count=1):
    return {"t": "df", "sub": "deauth", "src": src, "dst": dst, "bssid": bssid, "reason": reason,
            "prot": False, "rssi": -60, "ch": 36, "count": count, "up_ms": 2000}


class TimelineTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.tl = Timeline(None, clock=self.clock)
        self.is_ap = lambda m: m in (AP1, AP2)

    def kinds(self, mac):
        return [e["kind"] for e in self.tl.get(mac)["events"]]

    def test_join_roam_kick_left(self):
        self.tl.on_sta(sta(PHONE, AP1), {"match": "exact", "label": "Pat's phone"})
        self.clock.t += 60
        e = self.tl.on_sta(sta(PHONE, AP2, "reassoc"))
        self.assertEqual((e["kind"], e["from"]), ("roam", AP1))
        self.assertEqual(self.tl.current_ap(PHONE), AP2)
        self.tl.on_frame(df(AP2, PHONE, AP2), self.is_ap)
        self.tl.on_frame(df(PHONE, AP2, AP2, reason=8), self.is_ap)
        self.assertEqual(self.kinds(PHONE), ["join", "roam", "kicked", "left"])
        d = self.tl.get(PHONE)
        self.assertEqual(d["name"], "Pat's phone")
        self.assertIn("handshake", d["events"][2]["why"])
        self.assertEqual(d["last_kind"], "left")

    def test_assoc_to_new_ap_is_a_join_with_from(self):
        self.tl.on_sta(sta(PHONE, AP1))
        e = self.tl.on_sta(sta(PHONE, AP2))
        self.assertEqual((e["kind"], e["from"]), ("join", AP1))

    def test_repeats_merge_and_broadcasts_skipped(self):
        self.tl.on_frame(df(AP1, PHONE, AP1, count=3), self.is_ap)
        self.clock.t += 20
        self.tl.on_frame(df(AP1, PHONE, AP1, count=2), self.is_ap, ts=self.clock.t)
        self.assertEqual(len(self.tl.get(PHONE)["events"]), 1)
        self.assertEqual(self.tl.get(PHONE)["events"][0]["count"], 5)
        self.clock.t += 120
        self.tl.on_frame(df(AP1, PHONE, AP1), self.is_ap, ts=self.clock.t)
        self.assertEqual(len(self.tl.get(PHONE)["events"]), 2)
        self.assertIsNone(self.tl.on_frame(df(AP1, "ff:ff:ff:ff:ff:ff", AP1), self.is_ap))
        self.assertIsNone(self.tl.on_frame(df(PHONE, LAPTOP, "0c:00:00:00:00:00"), self.is_ap))

    def test_names_only_from_known_matches(self):
        self.tl.on_sta(sta(PHONE, AP1), {"match": "vendor", "label": "Apple device"})
        self.assertNotIn("name", self.tl.get(PHONE))

    def test_limits_and_persistence(self):
        tl = Timeline(None, clock=self.clock, per_device=3, max_devices=2)
        for i in range(5):
            self.clock.t += 1
            tl.on_sta(sta(PHONE, AP1 if i % 2 else AP2))
        self.assertEqual(len(tl.get(PHONE)["events"]), 3)
        self.clock.t += 1
        tl.on_sta(sta(LAPTOP, AP1))
        self.clock.t += 1
        tl.on_sta(sta("3c:aa:bb:cc:dd:03", AP1))
        self.assertIsNone(tl.get(PHONE))                    # quietest device dropped
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "timeline.json")
            tl.path = Path(path)
            tl.save(force=True)
            self.assertEqual(len(Timeline(path, clock=self.clock).load()), 2)
            self.clock.t += 8 * 24 * 3600
            self.assertEqual(len(Timeline(path, clock=self.clock).load()), 0)   # older than a week

    def test_event_text(self):
        self.tl.on_sta(sta(PHONE, AP1))
        self.tl.on_sta(sta(PHONE, AP2, "reassoc"))
        self.tl.on_frame(df(AP2, PHONE, AP2, count=4), self.is_ap)
        names = {AP1: "Office AP (5 GHz, ch 36)", AP2: "Office AP (5 GHz, ch 44)"}
        ev = self.tl.get(PHONE)["events"]
        self.assertEqual(event_text(ev[1], names.get),
                         "roamed on Office WiFi to Office AP (5 GHz, ch 44) from Office AP (5 GHz, ch 36), -55 dBm")
        self.assertTrue(event_text(ev[2], names.get).startswith("disconnected by Office AP (5 GHz, ch 44): reason 15"))
        self.assertIn("(x4)", event_text(ev[2], names.get))


class BridgeTimelineTest(unittest.TestCase):
    def test_bridge_feeds_timeline(self):
        clock = Clock()
        aps = ApBook(None, clock=clock)
        aps.learn({"bssid": AP1, "ssid": "Office WiFi", "ch": 36})
        cfg = service.load_config(None)
        b = service.Bridge(cfg, Mem(), Mem(), StatusFile(None), None, wall=clock, aps=aps)
        b.handle(sta(PHONE, AP1))
        b.handle(df(AP1, PHONE, AP1))
        b.handle(df(LAPTOP, AP1, AP1, reason=3))
        self.assertEqual([e["kind"] for e in b.timeline.get(PHONE)["events"]], ["join", "kicked"])
        self.assertEqual(b.timeline.get(LAPTOP)["events"][0]["kind"], "left")


if __name__ == "__main__":
    unittest.main()
