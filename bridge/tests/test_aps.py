"""AP radios learned from beacons, and how they name addresses. Made-up MACs."""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import aps as aps_mod, service  # noqa: E402
from heimdallr_bridge.aps import ApBook, band, describe  # noqa: E402
from heimdallr_bridge.outputs import StatusFile  # noqa: E402
from heimdallr_bridge.ragnar_devices import DeviceDirectory  # noqa: E402
from test_ragnar_devices import AP_BSSID, AP_DEVICE, FakeRagnar  # noqa: E402

RADIO = "06:aa:00:00:00:24"


def ap_rec(bssid=RADIO, ssid="Office WiFi", ch=36, sec="wpa2", pmf=1, hidden=False, why="new"):
    return {"t": "ap", "bssid": bssid, "ssid": ssid, "hidden": hidden, "ch": ch, "rssi": -58,
            "sec": sec, "pmf": pmf, "why": why, "up_ms": 1000}


class Clock:
    def __init__(self):
        self.t = 1795876659.0

    def __call__(self):
        return self.t


class ApBookTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "aps.json"
        self.clock = Clock()

    def tearDown(self):
        self.tmp.cleanup()

    def test_learn_new_changed_and_refresh(self):
        book = ApBook(None, clock=self.clock)
        self.assertTrue(book.learn(ap_rec(), node="n1"))
        self.assertFalse(book.learn(ap_rec(why="refresh")))       # nothing changed
        self.assertTrue(book.learn(ap_rec(ch=40)))                # channel change
        a = book.get(RADIO.upper())
        self.assertEqual((a["ssid"], a["ch"], a["node"]), ("Office WiFi", 40, "n1"))

    def test_security_changes_are_kept(self):
        book = ApBook(None, clock=self.clock)
        book.learn(ap_rec())
        self.assertNotIn("sec_changes", book.get(RADIO))
        book.learn(ap_rec(why="refresh"))                         # same: nothing kept
        self.clock.t += 60
        self.assertTrue(book.learn(ap_rec(sec="wpa2/wpa3")))      # an upgrade is kept too
        self.clock.t += 60
        book.learn(ap_rec(sec="wpa2/wpa3", pmf=2))
        book.learn({"t": "ap", "bssid": RADIO, "why": "back", "down_ms": 5000})   # no sec: not a change
        self.assertEqual(book.get(RADIO)["sec_changes"], [
            {"ts": 1795876719, "sec": ["wpa2", "wpa2/wpa3"], "pmf": [1, 1]},
            {"ts": 1795876779, "sec": ["wpa2/wpa3", "wpa2/wpa3"], "pmf": [1, 2]}])
        for i in range(10):
            book.learn(ap_rec(sec="wpa2" if i % 2 else "wpa3"))
        self.assertEqual(len(book.get(RADIO)["sec_changes"]), aps_mod.MAX_SEC_CHANGES)

    def test_hidden_network_keeps_revealed_name(self):
        book = ApBook(None, clock=self.clock)
        book.learn(ap_rec(ssid="Back Office", hidden=True))      # name from a probe response
        book.learn(ap_rec(ssid="", hidden=True))                   # beacons hide it
        self.assertEqual(book.get(RADIO)["ssid"], "Back Office")
        self.assertEqual(describe(ApBook(None).get(RADIO) or {"ch": 6}), "hidden network AP (2.4 GHz, ch 6)")

    def test_save_load_and_forget(self):
        book = ApBook(str(self.path), clock=self.clock)
        book.learn(ap_rec())
        book.learn(ap_rec(bssid="06:aa:00:00:00:25", ssid="Old"))
        book.save(force=True)
        data = json.loads(self.path.read_text())
        data["06:aa:00:00:00:25"]["last_seen"] -= 31 * 24 * 3600      # not heard for a month
        self.path.write_text(json.dumps(data))
        loaded = ApBook(str(self.path), clock=self.clock).load()
        self.assertEqual(list(loaded.all()), [RADIO])

    def test_save_is_throttled(self):
        book = ApBook(str(self.path), clock=self.clock, save_every_s=30)
        book.learn(ap_rec())
        book.save()
        self.assertTrue(self.path.exists())
        book.learn(ap_rec(ch=40))
        book.save()                                     # too soon: not written
        self.assertEqual(json.loads(self.path.read_text())[RADIO]["ch"], 36)
        self.clock.t += 31
        book.save()
        self.assertEqual(json.loads(self.path.read_text())[RADIO]["ch"], 40)

    def test_band_and_describe(self):
        self.assertEqual(band(6), "2.4 GHz")
        self.assertEqual(band(149), "5 GHz")
        self.assertEqual(describe({"ssid": "Office WiFi", "ch": 36}), "Office WiFi AP (5 GHz, ch 36)")

    def test_cli_lists_aps(self):
        book = ApBook(str(self.path), clock=self.clock)
        book.learn(ap_rec())
        book.save(force=True)
        buf = io.StringIO()
        with (patch.object(aps_mod, "ApBook", side_effect=lambda path: ApBook(path, clock=self.clock)),
              redirect_stdout(buf)):
            aps_mod.main(["--file", str(self.path)])
        self.assertIn("Office WiFi", buf.getvalue())
        self.assertIn("PMF optional", buf.getvalue())


class ApLookupTest(unittest.TestCase):
    def setUp(self):
        self.fake = FakeRagnar()
        self.book = ApBook(None)

    def tearDown(self):
        self.fake.close()

    def test_learned_ap_names_a_bssid(self):
        d = DeviceDirectory(str(self.fake.root), aps=self.book)
        self.book.learn(ap_rec())
        m = d.lookup(RADIO)
        self.assertEqual((m.kind, m.label), ("ap", "Office WiFi AP (5 GHz, ch 36)"))
        out = m.to_dict()
        self.assertEqual((out["ssid"], out["band"], out["sec"], out["pmf"]), ("Office WiFi", "5 GHz", "wpa2", 1))

    def test_learned_ap_with_known_device_says_whose_radio(self):
        d = DeviceDirectory(str(self.fake.root), aps=self.book)
        self.book.learn(ap_rec(bssid=AP_BSSID))          # same first five bytes as the AP Ragnar knows
        m = d.lookup(AP_BSSID)
        self.assertEqual(m.kind, "ap")
        self.assertEqual(m.label, "Office WiFi AP (5 GHz, ch 36), radio of U6-Office")
        self.assertEqual(m.device.mac, AP_DEVICE)

    def test_config_name_wins_over_learned(self):
        d = DeviceDirectory(str(self.fake.root), known={RADIO[:14]: "Lobby AP"}, aps=self.book)
        self.book.learn(ap_rec())
        self.assertEqual(d.lookup(RADIO).label, "Lobby AP")

    def test_service_learns_aps_and_names_deauth_sender(self):
        cfg = service.load_config(None)
        d = DeviceDirectory(str(self.fake.root), aps=self.book)
        found = []

        class Mem:
            def __init__(self, sink):
                self.sink = sink

            def write(self, r):
                self.sink.append(r)

            def close(self):
                pass

        b = service.Bridge(cfg, Mem(found), Mem([]), StatusFile(None), d, aps=self.book)
        b.handle(ap_rec())
        b.handle({"t": "aps_end"})
        self.assertEqual(b.status["aps_known"], 1)
        b.handle({"t": "df", "sub": "deauth", "src": RADIO, "dst": "ff:ff:ff:ff:ff:ff", "bssid": RADIO,
                  "reason": 7, "prot": False, "rssi": -50, "ch": 36, "count": 12})
        self.assertIn("Office WiFi AP (5 GHz, ch 36) [%s]" % RADIO, found[0]["summary"])
        self.assertEqual(found[0]["src_who"]["match"], "ap")

    def test_version_parsing_for_the_aps_request(self):
        self.assertGreaterEqual(service._version("0.2.0"), (0, 2, 0))
        self.assertLess(service._version("0.1.0"), (0, 2, 0))
        self.assertLess(service._version("dev"), (0, 2, 0))


if __name__ == "__main__":
    unittest.main()
