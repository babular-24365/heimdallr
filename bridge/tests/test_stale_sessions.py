"""Your own AP turning away devices with stale sessions (reason 6/7) is medium,
not high: deauth_ap_stale. Made-up MAC addresses only."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import service  # noqa: E402
from heimdallr_bridge.outputs import StatusFile  # noqa: E402
from heimdallr_bridge.rules import Rules, signal_matches  # noqa: E402

AP = "02:aa:00:00:00:01"
AP2 = "02:aa:00:00:00:02"
AP3 = "02:aa:00:00:00:03"
STA = "02:bb:00:00:00:02"
STA2 = "02:bb:00:00:00:03"
BC = "ff:ff:ff:ff:ff:ff"
BASE = {"rssi": -75, "rssi_avg": -75, "rssi_dev": 1, "rssi_n": 40}


def df(src, dst, bssid=None, count=1, reason=6, rssi=-75, prot=False, ch=11):
    return {"t": "df", "sub": "deauth", "src": src, "dst": dst, "bssid": bssid or src,
            "reason": reason, "prot": prot, "rssi": rssi, "ch": ch, "count": count}


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class StaleSessionRulesTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.trusted = {AP, AP2, AP3}

    def own_ap(self, mac, rssi):
        return mac in self.trusted and signal_matches(rssi, BASE)

    def rules(self, **cfg):
        return Rules(cfg, node="test-node", clock=self.clock, wall=lambda: 1795876659.0,
                     own_ap=self.own_ap)

    def test_morning_flood_from_your_ap_is_medium(self):
        r = self.rules()
        r.process(df(AP, STA, count=16))
        f = r.process(df(AP, STA2, count=15, reason=7))
        self.assertEqual((f[0]["severity"], f[0]["detector"]), ("medium", "deauth_ap_stale"))
        s = f[0]["summary"]
        self.assertIn("turned away 2 devices with stale sessions", s)
        self.assertIn("at the signal of its own beacons", s)
        self.assertIn("if the AP's own log doesn't show it, treat it as spoofed", s)
        self.assertEqual(f[0]["reasons"], {"6": 16, "7": 15})

    def test_channel_flood_of_your_aps_is_medium(self):
        r = self.rules(flood_frames=1000)
        out = []
        for ap in (AP, AP2, AP3):
            out += r.process(df(ap, STA, count=20))
        chan = [x for x in out if x["src"] == "multiple"]
        self.assertEqual([(x["severity"], x["detector"]) for x in chan], [("medium", "deauth_ap_stale")])
        self.assertIn("3 of your AP radios on ch 11 turned away devices with stale sessions", chan[0]["summary"])

    def test_stays_high_when_anything_differs(self):
        cases = {
            "untrusted sender": df("02:cc:00:00:00:09", STA, count=30),
            "sender isn't the AP": df(AP, STA, bssid=AP2, count=30),
            "signal off the AP's beacons": df(AP, STA, count=30, rssi=-50),
            "no signal": df(AP, STA, count=30, rssi=None),
            "other reason": df(AP, STA, count=30, reason=3),
            "reason hidden (protected)": df(AP, STA, count=30, reason=None, prot=True),
        }
        for name, rec in cases.items():
            with self.subTest(name):
                f = self.rules().process(rec)
                self.assertEqual((f[0]["severity"], f[0]["detector"]), ("high", "deauth_flood"))

    def test_one_odd_frame_in_the_window_escalates_to_high(self):
        r = self.rules()
        self.assertEqual(r.process(df(AP, STA, count=30))[0]["severity"], "medium")
        f = r.process(df(AP, STA, count=1, rssi=-48))        # a different transmitter joins
        self.assertEqual((f[0]["severity"], f[0]["detector"]), ("high", "deauth_flood"))

    def test_channel_flood_with_one_stranger_is_high(self):
        r = self.rules(flood_frames=1000)
        out = []
        for ap in (AP, AP2, "02:cc:00:00:00:09"):
            out += r.process(df(ap, STA, count=20))
        chan = [x for x in out if x["src"] == "multiple"]
        self.assertEqual([(x["severity"], x["detector"]) for x in chan], [("high", "deauth_flood")])

    def test_broadcast_is_never_softened(self):
        f = self.rules().process(df(AP, BC, count=12))
        self.assertEqual((f[0]["severity"], f[0]["detector"]), ("high", "deauth_flood"))

    def test_without_the_check_nothing_changes(self):
        r = Rules({}, node="t", clock=self.clock, wall=lambda: 0.0)
        self.assertEqual(r.process(df(AP, STA, count=30))[0]["severity"], "high")

    def test_configurable(self):
        f = self.rules(ap_stale_reasons=[]).process(df(AP, STA, count=30))
        self.assertEqual(f[0]["severity"], "high")
        f = self.rules(ap_stale_severity="low").process(df(AP, STA, count=30))
        self.assertEqual(f[0]["severity"], "low")
        with self.assertRaises(ValueError):
            self.rules(ap_stale_severity="meh")

    def test_a_failing_check_counts_as_no_match(self):
        def boom(mac, rssi):
            raise RuntimeError("x")
        r = Rules({}, node="t", clock=self.clock, wall=lambda: 0.0, own_ap=boom)
        self.assertEqual(r.process(df(AP, STA, count=30))[0]["severity"], "high")


class SignalMatchTest(unittest.TestCase):
    def test_baseline_margins(self):
        ap = {"rssi_avg": -75, "rssi_dev": 1, "rssi_n": 40}
        self.assertTrue(signal_matches(-75, ap))
        self.assertTrue(signal_matches(-80, ap))      # within max(4, 2*1+3) = 5
        self.assertFalse(signal_matches(-81, ap))
        wide = {"rssi_avg": -70, "rssi_dev": 4, "rssi_n": 40}
        self.assertTrue(signal_matches(-81, wide))    # within 2*4+3 = 11
        self.assertFalse(signal_matches(-82, wide))

    def test_last_beacon_without_a_baseline(self):
        self.assertTrue(signal_matches(-66, {"rssi": -60, "rssi_n": 2}))
        self.assertFalse(signal_matches(-67, {"rssi": -60}))

    def test_missing_data(self):
        self.assertFalse(signal_matches(None, BASE))
        self.assertFalse(signal_matches(-75, None))
        self.assertFalse(signal_matches(-75, {}))


class ServiceWiringTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def test_trusted_radio_with_a_baseline_gives_medium(self):
        cfg = service.load_config(None)
        cfg["trusted_bssids"] = [AP]
        found = []

        class Mem:
            def __init__(self, keep=None):
                self.keep = keep

            def write(self, r):
                if self.keep is not None:
                    self.keep.append(r)

            def close(self):
                pass

        b = service.Bridge(cfg, Mem(found), Mem(), StatusFile(str(Path(self.tmp.name) / "s.json")),
                           None, clock=lambda: 0.0, wall=lambda: 1795876659.0)
        b.handle(dict({"t": "ap", "bssid": AP, "ssid": "Office", "hidden": False, "ch": 11,
                       "sec": "wpa2", "pmf": 1, "why": "new"}, **BASE))
        b.handle(dict(df(AP, STA, count=30), up_ms=1000))
        b.handle(dict(df(AP2, STA, count=30), up_ms=1000))   # not trusted
        sev = {f["src"]: (f["severity"], f["detector"]) for f in found if f.get("detector", "").startswith("deauth")}
        self.assertEqual(sev[AP], ("medium", "deauth_ap_stale"))
        self.assertEqual(sev[AP2], ("high", "deauth_flood"))


if __name__ == "__main__":
    unittest.main()
