"""Report-card fields and the attack detectors (firmware 0.5.0 lines). Made-up MACs."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import service  # noqa: E402
from heimdallr_bridge.aps import ApBook  # noqa: E402
from heimdallr_bridge.attacks import signal_differs  # noqa: E402
from heimdallr_bridge.outputs import StatusFile  # noqa: E402
from heimdallr_bridge.ownnet import OwnNetworks  # noqa: E402

MINE = "0a:11:22:33:44:01"
STRANGER = "0e:99:88:77:66:55"
FAKE = "02:de:ad:00:00:01"        # random (locally administered) address


def ap(bssid, ssid="Office WiFi", ch=36, sec="wpa2", pmf=1, **extra):
    rec = {"t": "ap", "bssid": bssid, "ssid": ssid, "hidden": False, "ch": ch, "rssi": -60,
           "sec": sec, "pmf": pmf, "why": "new", "rssi_avg": -60, "rssi_dev": 2, "rssi_n": 40}
    rec.update(extra)
    return rec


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


class AttackTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()

    def bridge(self, profile="alert", **fields):
        cfg = service.load_config(None)
        cfg.update(own_ssids=["Office WiFi"])
        cfg["alerts"]["profile"] = profile
        self.findings = Mem()
        aps = ApBook(None, clock=self.clock)
        aps.learn(ap(MINE, **fields))
        own = OwnNetworks(None, clock=self.clock, learn_s=900)
        b = service.Bridge(cfg, self.findings, Mem(), StatusFile(None), None, wall=self.clock, aps=aps, own=own)
        b.send = lambda m: None
        self.clock.t += 901                     # past the learning window
        return b

    def hb(self, b, new, rand, up_ms=3600000):
        return b.handle({"t": "hb", "up_ms": up_ms, "new_aps": new, "new_aps_rand": rand, "aps": 40})

    # -- the report card's fields -------------------------------------------------------

    def test_new_fields_are_kept(self):
        b = self.bridge(wps=1, wps_locked=False, tkip=True, ft=True)
        a = b.aps.get(MINE)
        self.assertEqual((a["wps"], a["wps_locked"], a["tkip"], a["ft"]), (1, False, True, True))

    def test_wps_or_tkip_turned_on_is_a_downgrade(self):
        b = self.bridge(wps=0, tkip=False)
        out = b.handle(dict(ap(MINE, wps=1, tkip=False), why="changed"))
        self.assertEqual([f["detector"] for f in out], ["own_ap_downgrade"])
        self.assertIn("WPS turned on", out[0]["summary"])
        self.assertIn("find out who did", out[0]["summary"])
        self.assertEqual(out[0]["weaker"], ["WPS turned on"])
        self.assertEqual(b.handle(dict(ap(MINE, wps=2, tkip=False), why="changed")), [],
                         "pressing the WPS button isn't a settings change")

    def test_no_downgrade_when_moving_from_older_firmware(self):
        b = self.bridge()                                       # 0.4.0 record: no wps/tkip fields
        self.assertEqual(b.handle(dict(ap(MINE, wps=1, tkip=True), why="refresh")), [])

    def test_tkip_with_a_security_downgrade(self):
        b = self.bridge(sec="wpa2/wpa3", tkip=False, wps=0)
        out = b.handle(dict(ap(MINE, sec="wpa2", tkip=True, wps=0), why="changed"))
        self.assertIn("wpa2, PMF optional (was wpa2/wpa3, PMF optional); TKIP allowed again", out[0]["summary"])

    # -- Karma ------------------------------------------------------------------------------

    def test_karma(self):
        b = self.bridge()
        b.aps.learn(ap(STRANGER, ssid="Office WiFi"))
        out = b.handle({"t": "karma", "bssid": STRANGER, "ch": 6, "names": 4, "rssi": -55, "secs": 60})
        self.assertEqual((out[0]["detector"], out[0]["severity"]), ("karma_ap", "high"))
        self.assertIn("answered as 4 different network names", out[0]["summary"])
        self.assertIn("your network 'Office WiFi'", out[0]["summary"])
        self.assertEqual(b.handle({"t": "karma", "bssid": STRANGER, "ch": 6, "names": 5}), [], "once per 10 min")
        self.clock.t += 601
        self.assertEqual(len(b.handle({"t": "karma", "bssid": STRANGER, "ch": 6, "names": 5})), 1)

    def test_profile_off_writes_nothing(self):
        b = self.bridge(profile="off")
        self.assertEqual(b.handle({"t": "karma", "bssid": STRANGER, "ch": 6, "names": 4}), [])
        self.assertEqual(self.findings.items, [])

    # -- beacon flood ------------------------------------------------------------------------

    def test_beacon_flood(self):
        b = self.bridge()
        for _ in range(5):
            self.assertEqual(self.hb(b, 4, 1), [])              # a normal minute
        out = self.hb(b, 140, 130)
        self.assertEqual((out[0]["detector"], out[0]["severity"]), ("beacon_flood", "medium"))
        self.assertIn("140 radios appeared in a minute (usually about 4), 130 of them with random", out[0]["summary"])
        self.assertNotIn("src", out[0])
        self.assertEqual(self.hb(b, 140, 130), [], "the same minute again (heartbeat every 30 s)")

    def test_busy_event_is_not_a_flood(self):
        b = self.bridge()
        self.assertEqual(self.hb(b, 60, 5), [], "many new radios, real addresses")

    def test_flood_quiet_after_boot_and_sweep_start(self):
        b = self.bridge()
        self.assertEqual(self.hb(b, 140, 130, up_ms=120000), [], "the sensor's first minutes")
        b.attacks.quiet_for()
        self.assertEqual(self.hb(b, 140, 130), [], "the sweep's first pass")
        self.clock.t += 601
        self.assertEqual(len(self.hb(b, 140, 130)), 1)

    def test_flood_with_your_name_is_high(self):
        b = self.bridge()
        b.aps.learn(ap(FAKE, ssid="Office WiFi"))
        out = self.hb(b, 140, 130)
        self.assertEqual(out[0]["severity"], "high")
        self.assertIn("Some use your network names", out[0]["summary"])

    def test_older_firmware_heartbeat(self):
        b = self.bridge()
        self.assertEqual(b.handle({"t": "hb", "up_ms": 3600000, "aps": 40}), [])

    # -- channel switch ----------------------------------------------------------------------

    def csa(self, **kw):
        rec = {"t": "csa", "bssid": MINE, "ssid": "Office WiFi", "ch": 36, "to": 100, "count": 5,
               "src": "beacon", "rssi": -61, "stayed": False}
        rec.update(kw)
        return rec

    def test_own_ap_channel_switch_is_low(self):
        b = self.bridge()
        out = b.handle(self.csa())
        self.assertEqual((out[0]["detector"], out[0]["severity"]), ("own_ap_channel_switch", "low"))
        self.assertIn("announced a move from ch 36 to ch 100", out[0]["summary"])
        self.assertIn("radar detection on a DFS channel", out[0]["summary"])

    def test_switch_that_never_happened_is_fake(self):
        b = self.bridge()
        b.handle(self.csa())
        out = b.handle(self.csa(stayed=True, after_ms=12000))
        self.assertEqual((out[0]["detector"], out[0]["severity"]), ("csa_spoof", "high"))
        self.assertIn("still beaconing on ch 36 12 s after", out[0]["summary"])

    def test_switch_with_the_wrong_signal_is_fake(self):
        b = self.bridge()
        out = b.handle(self.csa(rssi=-30, src="action"))
        self.assertEqual(out[0]["detector"], "csa_spoof")
        self.assertIn("far from this AP's usual -60 dBm", out[0]["summary"])

    def test_neighbours_switching_is_ignored(self):
        b = self.bridge()
        self.assertEqual(b.handle(self.csa(bssid=STRANGER)), [])

    def test_signal_rule(self):
        base = {"rssi_avg": -60, "rssi_dev": 2, "rssi_n": 40}
        self.assertIsNone(signal_differs(-65, base))
        self.assertIsNotNone(signal_differs(-45, base))
        self.assertIsNone(signal_differs(-30, {"rssi_avg": -60, "rssi_dev": 2, "rssi_n": 1}), "no baseline yet")

    # -- join flood ----------------------------------------------------------------------------

    def test_join_flood(self):
        b = self.bridge()
        rec = {"t": "joins", "bssid": MINE, "ch": 36, "frames": 312, "senders": 32, "random": 30, "rssi": -48, "secs": 10}
        out = b.handle(rec)
        self.assertEqual((out[0]["detector"], out[0]["severity"]), ("join_flood", "high"))
        self.assertIn("312 join requests from at least 32 devices (30 with random addresses)", out[0]["summary"])
        self.assertIn("your AP radio %s ('Office WiFi')" % MINE, out[0]["summary"])
        self.assertEqual(b.handle(rec), [])
        out = b.handle(dict(rec, bssid=STRANGER, senders=25))
        self.assertEqual(out[0]["severity"], "medium", "someone else's AP")

    def test_join_flood_after_a_restart_says_so(self):
        b = self.bridge()
        b.aps.learn(dict(ap(MINE), why="gone"))
        self.clock.t += 40
        b.aps.learn(dict(ap(MINE), why="back", down_ms=40000))
        out = b.handle({"t": "joins", "bssid": MINE, "ch": 36, "frames": 60, "senders": 21, "random": 3, "secs": 10})
        self.assertIn("This AP restarted", out[0]["summary"])


if __name__ == "__main__":
    unittest.main()
