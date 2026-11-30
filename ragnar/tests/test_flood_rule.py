"""The patch's beacon-flood changes in wifi_defense.analyze() (DESIGN 12.9).

    RAGNAR_DIR=/path/to/Ragnar python -m unittest discover -s ragnar/tests

1. A randomized BSSID that shares its middle bytes with a factory BSSID heard in
   the same capture is that radio's guest/IoT network and doesn't count.
2. The randomized share is also checked per band, and the card says which band.
Made-up MACs.
"""

import os
import sys
import unittest

RAGNAR_DIR = os.environ.get("RAGNAR_DIR")
if RAGNAR_DIR:
    sys.path.insert(0, RAGNAR_DIR)
    import wifi_defense as wd  # noqa: E402

BC = "ff:ff:ff:ff:ff:ff"


def beacon(src, ssid, ch, n=1):
    ev = {"kind": "beacon", "src": src, "dst": BC, "bssid": src, "ssid": ssid, "channel": ch,
          "rssi": -60, "reason": None, "protected": False, "ts": 0.0, "security": "WPA2/3"}
    return [dict(ev) for _ in range(n)]


def office():
    """A busy office: enterprise APs with guest networks on randomized BSSIDs derived
    from the radio's own address, printers on Wi-Fi Direct and a public hotspot.
    12 of 23 BSSIDs are randomized; 6 have no factory radio to match."""
    ev = []
    for i, (ch24, ch5) in enumerate([(1, 36), (6, 44), (11, 149), (6, 157), (11, 40)]):
        ev += beacon("00:1b:2c:3d:%02x:10" % i, "Corp", ch24)            # factory radios
        ev += beacon("00:1b:2c:3e:%02x:10" % i, "Corp", ch5)
    ev += beacon("02:1b:2c:3d:00:11", "Corp-Guest", 1)                    # derived guest nets
    ev += beacon("06:1b:2c:3d:01:11", "Corp-Guest", 6)
    ev += beacon("0a:1b:2c:3e:00:11", "Corp-Guest", 36)
    ev += beacon("0e:1b:2c:3e:01:11", "Corp-Guest", 44)
    ev += beacon("12:1b:2c:3e:02:11", "Corp-Guest", 149)
    ev += beacon("16:1b:2c:3d:02:11", "Corp-Guest", 11)
    ev += beacon("00:5e:6f:70:81:92", "Neighbour", 6)
    ev += beacon("3e:71:82:93:a4:01", "DIRECT-ab-Printer", 6)             # no factory match
    ev += beacon("3e:71:82:93:a4:02", "DIRECT-cd-Printer", 149)
    ev += beacon("c6:20:31:42:53:01", "DIRECT-ef-TV", 6)
    ev += beacon("c6:20:31:42:53:02", "DIRECT-gh-TV", 157)
    ev += beacon("66:40:51:62:73:01", "PublicHotspot", 153)
    ev += beacon("66:40:51:62:73:02", "PublicHotspot-Mobile", 153)
    return ev


def flood(count, ch, start=0):
    """A fake-AP flood: random addresses, one name each, one channel."""
    ev = []
    for i in range(start, start + count):
        b = "%02x:%02x:%02x:%02x:%02x:%02x" % (0x02 | (i * 4 & 0xfc), 0x90 + i, 0x13 * i & 0xff,
                                               0x37 * i & 0xff, 0x51 * i & 0xff, i)
        ev += beacon(b, "Free-%d" % i, ch)
    return ev


def flood_card(result):
    return next((d for d in result["detections"] if d["type"] == "beacon_flood"), None)


@unittest.skipUnless(RAGNAR_DIR, "set RAGNAR_DIR to a patched Ragnar checkout")
class FloodRuleTest(unittest.TestCase):
    def test_office_guest_networks_are_not_a_flood(self):
        res = wd.analyze(office(), baseline={})
        self.assertIsNone(flood_card(res), flood_card(res))
        self.assertNotEqual(res["threat"], "critical")
        self.assertEqual(res["airspace"]["bssids"], 23)
        self.assertEqual(res["airspace"]["random_bssids"], 6)
        self.assertEqual(res["airspace"]["vap_bssids"], 6)

    def test_without_the_match_the_office_would_trip(self):
        """The old rule counted every randomized BSSID: 12/23 = 52%, over 18 BSSIDs."""
        bssids = {e["src"] for e in office()}
        rnd = [b for b in bssids if wd._is_locally_administered(b)]
        self.assertEqual(len(rnd), 12)
        self.assertGreaterEqual(len(rnd) / len(bssids), 0.5)

    def test_a_random_address_flood_is_still_caught(self):
        res = wd.analyze(flood(35, 1), baseline={})
        card = flood_card(res)
        self.assertEqual(card["severity"], "flood")
        self.assertEqual(res["threat"], "critical")
        self.assertEqual(card["random_bssids"], 35)
        self.assertEqual(card["bands"][0]["band"], "2.4")
        self.assertEqual(card["bands"][0]["top_channel"], 1)

    def test_a_flood_next_to_the_office_is_caught(self):
        res = wd.analyze(office() + flood(30, 6), baseline={})
        card = flood_card(res)
        self.assertEqual(card["severity"], "flood")
        self.assertIn("2.4 GHz", card["detail"])

    def test_a_one_band_flood_diluted_by_the_other_band_is_caught(self):
        """20 fake APs on 2.4 GHz against 30 factory radios on 5 GHz: 40% overall,
        under the 50% line, but 100% on its own band."""
        ev = flood(20, 6)
        for i in range(30):
            ev += beacon("00:2a:3b:4c:5d:%02x" % i, "Corp5", 36 + 4 * (i % 4))
        res = wd.analyze(ev, baseline={})
        card = flood_card(res)
        self.assertLess(card["la_ratio"], 0.5)
        self.assertEqual(card["severity"], "flood")
        self.assertIn("on 2.4 GHz 20/20 BSSIDs randomized", card["detail"])
        self.assertIn("busiest channel 6", card["detail"])
        self.assertEqual([b["burst"] for b in card["bands"]], [True, False])

    def test_ap_table_has_the_band(self):
        six = dict(beacon("00:7a:8b:9c:ad:be", "SixG", 5)[0], band="6")
        res = wd.analyze(office() + [six], baseline={})
        bands = {a["bssid"]: a["band"] for a in res["aps"]}
        self.assertEqual(bands["00:1b:2c:3d:00:10"], "2.4")
        self.assertEqual(bands["00:1b:2c:3e:00:10"], "5")
        self.assertEqual(bands["00:7a:8b:9c:ad:be"], "6", "6 GHz channel 5 isn't read as 2.4 GHz")

    def test_band_from_channel(self):
        self.assertEqual(wd._band({"channel": 14}), "2.4")
        self.assertEqual(wd._band({"channel": 36}), "5")
        self.assertEqual(wd._band({"channel": 5, "band": "6"}), "6")
        self.assertIsNone(wd._band({"channel": None}))


if __name__ == "__main__":
    unittest.main()
