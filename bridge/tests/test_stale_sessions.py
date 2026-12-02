"""Your own AP turning away devices with stale sessions (reason 2/6/7) is medium,
not high: deauth_ap_stale. Made-up MAC addresses only."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import service  # noqa: E402
from heimdallr_bridge.outputs import StatusFile  # noqa: E402
from heimdallr_bridge.rules import Rules, signal_matches, signal_offset  # noqa: E402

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
        return signal_offset(rssi, BASE) if mac in self.trusted else None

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
        self.assertIn("at about the signal of its own beacons", s)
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
            "11 dB off the AP's beacons": df(AP, STA, count=30, rssi=-86),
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

    def test_a_few_frames_off_by_a_crowd_stay_medium(self):
        # People walking between the AP and the sensor: some frames 6-8 dB off.
        r = self.rules()
        r.process(df(AP, STA, count=20))
        f = r.process(df(AP, STA2, count=12, rssi=-82))
        self.assertEqual((f[0]["severity"], f[0]["detector"]), ("medium", "deauth_ap_stale"))

    def test_a_burst_mostly_off_the_beacons_is_high(self):
        r = self.rules()
        r.process(df(AP, STA, count=10))
        f = r.process(df(AP, STA2, count=25, rssi=-83))
        self.assertEqual((f[0]["severity"], f[0]["detector"]), ("high", "deauth_flood"))

    def test_reasons_2_and_15_from_your_ap_fit(self):
        r = self.rules()
        r.process(df(AP, STA, count=25, reason=6))
        r.process(df(AP, STA2, count=3, reason=2))
        f = r.process(df(AP, STA2, count=3, reason=15))
        self.assertEqual((f[0]["severity"], f[0]["detector"]), ("medium", "deauth_ap_stale"))
        self.assertIn("reason 15", f[0]["summary"])

    def test_protected_frames_from_your_ap_fit(self):
        r = self.rules()
        r.process(df(AP, STA, count=28))
        f = r.process(df(AP, STA2, count=4, reason=None, prot=True, rssi=-50))
        self.assertEqual((f[0]["severity"], f[0]["detector"]), ("medium", "deauth_ap_stale"))
        self.assertIn("reason hidden (protected frame)", f[0]["summary"])

    def test_after_the_break(self):
        # The office channel after a break: three of your APs, a few frames off
        # by a crowd, handshake timeouts, PMF frames and a device logging off.
        r = self.rules(flood_frames=1000)
        out = []
        out += r.process(df(AP, STA, count=40))
        out += r.process(df(AP, STA2, count=3, rssi=-82))
        out += r.process(df(AP, STA, count=2, reason=None, prot=True))
        out += r.process(df(AP2, STA, count=30))
        out += r.process(df(AP2, STA2, count=5, reason=15))
        out += r.process(df(AP3, STA, count=20, reason=7))
        out += r.process(df(AP3, STA2, count=4, reason=7, rssi=-68))
        out += r.process(df(STA2, AP2, bssid=AP2, reason=None, prot=True, rssi=-60))
        chan = [x for x in out if x["src"] == "multiple"]
        self.assertTrue(chan)
        self.assertTrue(all((x["severity"], x["detector"]) == ("medium", "deauth_ap_stale") for x in chan), chan)

    def test_unprotected_frame_from_a_device_still_escalates(self):
        r = self.rules(flood_frames=1000)
        out = []
        for ap in (AP, AP2, AP3):
            out += r.process(df(ap, STA, count=20))
        out += r.process(df(STA2, AP2, bssid=AP2, reason=3, rssi=-60))
        chan = [x for x in out if x["src"] == "multiple"]
        self.assertEqual(chan[-1]["severity"], "high")

    def test_protected_logoff_from_an_untrusted_ap_doesnt_fit(self):
        r = self.rules(flood_frames=1000)
        out = []
        for ap in (AP, AP2, AP3):
            out += r.process(df(ap, STA, count=20))
        out += r.process(df(STA2, "02:cc:00:00:00:09", bssid="02:cc:00:00:00:09", reason=None, prot=True))
        chan = [x for x in out if x["src"] == "multiple"]
        self.assertEqual(chan[-1]["severity"], "high")

    def test_broadcast_is_never_softened(self):
        f = self.rules().process(df(AP, BC, count=12))
        self.assertEqual((f[0]["severity"], f[0]["detector"]), ("high", "deauth_flood"))

    def test_without_the_check_nothing_changes(self):
        r = Rules({}, node="t", clock=self.clock, wall=lambda: 0.0)
        self.assertEqual(r.process(df(AP, STA, count=30))[0]["severity"], "high")

    def test_configurable(self):
        for rec in (df(AP, STA, count=30), df(AP, STA, count=30, reason=None, prot=True)):
            f = self.rules(ap_stale_reasons=[]).process(rec)
            self.assertEqual(f[0]["severity"], "high")
        r = self.rules(ap_stale_max_db=5)
        r.process(df(AP, STA, count=20))
        f = r.process(df(AP, STA2, count=12, rssi=-82))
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

    def test_offset(self):
        self.assertEqual(signal_offset(-82, {"rssi_avg": -75, "rssi_dev": 1, "rssi_n": 40}), (7, 5.0))
        self.assertEqual(signal_offset(-60, {"rssi": -64}), (4, 6.0))
        self.assertEqual(signal_offset(None, BASE), (None, 0.0))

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

    def test_frame_log_keeps_the_live_verdict(self):
        cfg = service.load_config(None)
        cfg["trusted_bssids"] = [AP]
        logged = []

        class Mem:
            def __init__(self, keep=None):
                self.keep = keep

            def write(self, r):
                if self.keep is not None:
                    self.keep.append(r)

            def close(self):
                pass

        b = service.Bridge(cfg, Mem(), Mem(logged), StatusFile(str(Path(self.tmp.name) / "s.json")),
                           None, clock=lambda: 0.0, wall=lambda: 1795876659.0)
        b.handle(dict({"t": "ap", "bssid": AP, "ssid": "Office", "hidden": False, "ch": 11,
                       "sec": "wpa2", "pmf": 1, "why": "new"}, **BASE))
        b.handle(dict(df(AP, STA), up_ms=1000))
        b.handle(dict(df(AP, STA, rssi=-50), up_ms=1100))
        b.handle(dict(df(STA, AP, bssid=AP, reason=8), up_ms=1200))
        self.assertEqual([(e["fit"], e["base"]) for e in logged[:2]], [("close", -75), (False, -75)])
        self.assertEqual(logged[0]["why"], "fits: at its beacons' signal")
        self.assertIn("25 dB off its beacons", logged[1]["why"])
        self.assertEqual((logged[2]["fit"], logged[2]["why"]), (False, "sent by a device to the AP, not by the AP"))
        self.assertNotIn("base", logged[2])




NEIGHBOUR = "02:ee:00:00:00:01"
NEIGHBOUR2 = "02:ee:00:00:00:02"
FAR = {"rssi": -91, "ch": 11, "ssid": "NextDoor"}          # heard faintly, no baseline yet


class NeighbourAndBleedTest(unittest.TestCase):
    """Office test 2026-12-02: a neighbour's printer clearing its own stale
    sessions at -91 dBm, and one frame of a ch-6 AP heard on ch 11, made the
    morning bursts HIGH."""

    def setUp(self):
        self.clock = Clock()
        self.trusted = {AP, AP2, AP3}
        self.aps = {AP: dict(BASE, ch=11), AP2: dict(BASE, ch=11), AP3: dict(BASE, ch=6),
                    NEIGHBOUR: dict(FAR), NEIGHBOUR2: dict(FAR, rssi=-70)}

    def own_ap(self, mac, rssi):
        return signal_offset(rssi, self.aps.get(mac)) if mac in self.trusted else None

    def rules(self, **cfg):
        return Rules(cfg, node="t", clock=self.clock, wall=lambda: 1795876659.0,
                     own_ap=self.own_ap, ap_info=self.aps.get)

    def chan(self, out):
        return [(x["severity"], x["detector"]) for x in out if x["src"] == "multiple"]

    def test_your_burst_with_a_neighbour_clearing_its_own_stays_medium(self):
        r = self.rules(flood_frames=1000, channel_flood_frames=40)
        out = r.process(df(AP, STA, count=20))
        out += r.process(df(NEIGHBOUR, STA2, count=12, reason=7, rssi=-90))
        out += r.process(df(AP2, STA, count=20))
        self.assertEqual(self.chan(out), [("medium", "deauth_ap_stale")])
        last = [x for x in out if x["src"] == "multiple"][-1]
        self.assertIn("2 of your AP radios on ch 11", last["summary"])
        self.assertIn("(12 of them from neighbours' APs doing the same)", last["summary"])
        self.assertEqual(last["neighbour_frames"], 12)

    def test_a_neighbour_on_its_own_is_low(self):
        f = self.rules().process(df(NEIGHBOUR, STA, count=30, reason=7, rssi=-90))
        self.assertEqual((f[0]["severity"], f[0]["detector"]), ("low", "deauth_neighbour_stale"))
        self.assertIn("A neighbour's AP", f[0]["summary"])
        self.assertIn("can only disconnect its own devices, not yours", f[0]["summary"])
        self.assertIn("if one of your devices was disconnected, treat it as an attack", f[0]["summary"])
        r = self.rules(flood_frames=1000, channel_flood_frames=40, channel_flood_senders=2)
        out = r.process(df(NEIGHBOUR, STA, count=20, reason=7, rssi=-90))
        out += r.process(df(NEIGHBOUR2, STA2, count=20, reason=6, rssi=-70))
        self.assertEqual(self.chan(out), [("low", "deauth_neighbour_stale")])
        self.assertIn("2 neighbours' AP radios on ch 11 (not yours)", out[-1]["summary"])

    def test_a_neighbour_that_doesnt_fit_is_still_high(self):
        cases = {
            "off its beacons": df(NEIGHBOUR, STA, count=30, reason=7, rssi=-60),
            "other reason": df(NEIGHBOUR, STA, count=30, reason=3, rssi=-90),
            "not sent as the AP": df(NEIGHBOUR, STA, bssid=AP, count=30, reason=7, rssi=-90),
            "never heard beaconing": df("02:cc:00:00:00:09", STA, count=30, reason=7, rssi=-90),
        }
        for name, rec in cases.items():
            with self.subTest(name):
                f = self.rules().process(rec)
                self.assertEqual((f[0]["severity"], f[0]["detector"]), ("high", "deauth_flood"))

    def test_a_neighbour_off_signal_makes_your_burst_high(self):
        r = self.rules(flood_frames=1000, channel_flood_frames=40)
        out = r.process(df(AP, STA, count=20))
        out += r.process(df(NEIGHBOUR, STA2, count=2, reason=7, rssi=-60))
        out += r.process(df(AP2, STA, count=20))
        self.assertEqual(self.chan(out), [("high", "deauth_flood")])

    def test_without_the_lookup_a_neighbour_is_high(self):
        r = Rules({}, node="t", clock=self.clock, wall=lambda: 0.0, own_ap=self.own_ap)
        self.assertEqual(r.process(df(NEIGHBOUR, STA, count=30, reason=7, rssi=-90))[0]["severity"], "high")

    def test_neighbour_severity_is_configurable(self):
        f = self.rules(neighbour_stale_severity="medium").process(df(NEIGHBOUR, STA, count=30, reason=7, rssi=-90))
        self.assertEqual(f[0]["severity"], "medium")
        f = self.rules(ap_stale_reasons=[]).process(df(NEIGHBOUR, STA, count=30, reason=7, rssi=-90))
        self.assertEqual(f[0]["severity"], "high")
        with self.assertRaises(ValueError):
            self.rules(neighbour_stale_severity="meh")

    def test_bleed_from_a_nearby_channel_doesnt_count(self):
        # AP3 beacons on ch 6 at -75; one of its frames heard on ch 11 at -105.
        r = self.rules(flood_frames=1000, channel_flood_frames=40)
        out = r.process(df(AP, STA, count=20))
        out += r.process(df(AP3, STA2, count=1, reason=7, rssi=-105))
        out += r.process(df(AP2, STA, count=20))
        self.assertEqual(self.chan(out), [("medium", "deauth_ap_stale")])
        self.assertIn("2 of your AP radios on ch 11", out[-1]["summary"])
        self.assertEqual(r.stale_check(AP3, STA2, AP3, 7, df(AP3, STA2, reason=7, rssi=-105)),
                         ("bleed", "heard from its own channel (ch 6), judged there"))

    def test_what_isnt_bleed(self):
        r = self.rules()
        for name, rec in {
            "stronger than its beacons": df(AP3, STA, reason=7, rssi=-50),
            "same channel": df(AP, STA, reason=7, rssi=-105),
            "too many channels away": df(AP3, STA, reason=7, rssi=-105, ch=13),
            "5 GHz": df(AP3, STA, reason=7, rssi=-105, ch=40),
        }.items():
            with self.subTest(name):
                fit, why = r.stale_check(rec["src"], rec["dst"], rec["bssid"], 7, rec)
                self.assertFalse(fit, why)

    def test_only_bleed_is_not_rated_lower(self):
        f = self.rules().process(df(AP3, STA, count=30, reason=7, rssi=-105))
        self.assertEqual(f[0]["severity"], "high")


class KnownApTest(unittest.TestCase):
    def test_an_evil_twin_candidate_is_never_a_neighbour(self):
        from heimdallr_bridge.ownnet import OwnNetworks
        own = OwnNetworks(None, clock=lambda: 0.0)
        aps = {AP: {"ssid": "Office"}, NEIGHBOUR: {"ssid": "NextDoor"}}
        own.configure(["Office"], [], aps, [NEIGHBOUR2])
        twin = "02:cc:00:00:00:09"
        self.assertEqual(own.known_ap(AP, aps[AP]), aps[AP])                   # learned: trusted
        self.assertEqual(own.known_ap(NEIGHBOUR, aps[NEIGHBOUR]), aps[NEIGHBOUR])
        self.assertIsNone(own.known_ap(twin, {"ssid": "Office"}))              # your network, not trusted
        self.assertIsNone(own.known_ap(NEIGHBOUR2, {"ssid": "NextDoor"}))      # marked as not yours
        self.assertIsNone(own.known_ap(NEIGHBOUR, None))


if __name__ == "__main__":
    unittest.main()
