"""Devices seen joining, and PMF readiness. Made-up MACs only."""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import clients as clients_mod, service  # noqa: E402
from heimdallr_bridge.clients import ClientBook, readiness  # noqa: E402
from heimdallr_bridge.outputs import StatusFile  # noqa: E402
from heimdallr_bridge.ragnar_devices import DeviceDirectory  # noqa: E402
from heimdallr_bridge.report import known_names, mask  # noqa: E402

DEV = "02:cc:00:00:00:01"
AP = "06:aa:00:00:00:24"


def sta(mac=DEV, pmf=1, rsn=True, sec="wpa2", sub="assoc", ssid="Office WiFi", bssid=AP):
    return {"t": "sta", "sub": sub, "mac": mac, "bssid": bssid, "ssid": ssid, "rsn": rsn,
            "pmf": pmf, "sec": sec, "rssi": -60, "ch": 36, "up_ms": 1000}


class Clock:
    def __init__(self):
        self.t = 1795876659.0

    def __call__(self):
        return self.t


class ClientBookTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "clients.json"
        self.clock = Clock()

    def tearDown(self):
        self.tmp.cleanup()

    def test_readiness(self):
        self.assertEqual(readiness({"rsn": True, "pmf": 1}), "ready")
        self.assertEqual(readiness({"rsn": True, "pmf": 2}), "ready")
        self.assertEqual(readiness({"rsn": True, "pmf": 0}), "at_risk")
        self.assertEqual(readiness({"rsn": True, "pmf": 0}, ap_pmf=0), "unknown")
        self.assertEqual(readiness({"rsn": False, "pmf": 0}), "not_applicable")

    def test_learn_counts_joins_and_roams_and_networks(self):
        book = ClientBook(None, clock=self.clock)
        self.assertTrue(book.learn(sta(), {"label": "CN-LT-01", "match": "exact"}, node="n1"))
        self.assertFalse(book.learn(sta(sub="reassoc")))                 # nothing important changed
        self.assertFalse(book.learn(sta(ssid="Guest")))
        self.assertTrue(book.learn(sta(pmf=0)))                          # PMF support changed
        c = book.get(DEV.upper())
        self.assertEqual((c["joins"], c["roams"]), (3, 1))
        self.assertEqual(c["networks"], ["Office WiFi", "Guest"])
        self.assertEqual((c["name"], c["match"], c["node"]), ("CN-LT-01", "exact", "n1"))
        self.assertFalse(book.learn({"t": "sta", "mac": "bad"}))

    def test_private_and_unknown_devices_get_no_name(self):
        book = ClientBook(None, clock=self.clock)
        book.learn(sta(), {"label": "private (randomized) address", "match": "private"})
        self.assertNotIn("name", book.get(DEV))
        self.assertEqual(book.get(DEV)["match"], "private")

    def test_save_load_and_forget(self):
        book = ClientBook(str(self.path), clock=self.clock)
        book.learn(sta())
        book.learn(sta(mac="02:cc:00:00:00:02"))
        book.save(force=True)
        data = json.loads(self.path.read_text())
        data["02:cc:00:00:00:02"]["last_seen"] -= 31 * 24 * 3600
        self.path.write_text(json.dumps(data))
        self.assertEqual(list(ClientBook(str(self.path), clock=self.clock).load().all()), [DEV])

    def test_service_learns_devices_with_names(self):
        class Dir:
            def lookup(self, mac):
                class M:
                    def to_dict(_):
                        return {"mac": mac, "match": "exact", "label": "CN-LT-01"}
                return M()

            def annotate(self, rec):
                return rec

        class Mem:
            def write(self, r):
                pass

            def close(self):
                pass

        b = service.Bridge(service.load_config(None), Mem(), Mem(), StatusFile(None), Dir())
        b.handle(sta(pmf=0))
        self.assertEqual(b.status["clients_known"], 1)
        self.assertEqual(b.clients.get(DEV)["name"], "CN-LT-01")

    def test_managed_inventory_refresh_and_trust_removal(self):
        cfg = service.load_config(None)
        cfg.update(known={DEV: "Cart A"}, trusted_bssids=[AP])
        directory = DeviceDirectory(self.tmp.name, known=cfg["known"])
        book = ClientBook(str(self.path), clock=self.clock)
        bridge = service.Bridge(cfg, None, None, StatusFile(None), directory, clients=book, wall=self.clock)
        bridge.handle(sta())
        self.assertEqual(book.get(DEV)["identity"]["display_name"], "Cart A")
        observed = book.get(DEV)["last_seen"]
        self.clock.t += 45
        bridge.apply_config(dict(cfg, known={DEV: "Cart B"}))
        restored = ClientBook(str(self.path), clock=self.clock).load().get(DEV)
        self.assertEqual(restored["identity"]["display_name"], "Cart B")
        self.assertEqual((restored["joins"], restored["last_seen"]), (1, observed))
        self.assertEqual(clients_mod._client_name(restored), "Cart B")
        bridge.apply_config(dict(cfg, distrusted_bssids=[AP]))
        self.assertNotIn("identity", book.get(DEV))
        bridge.handle(sta())
        self.assertNotIn("identity", book.get(DEV))

    def test_heartbeat_backfills_legacy_clients_without_changing_radio_data(self):
        cfg = service.load_config(None)
        cfg.update(known={DEV: "Cart A"}, trusted_bssids=[AP])
        book = ClientBook(str(self.path), clock=self.clock)
        book.learn(sta())
        before = dict(book.get(DEV))
        bridge = service.Bridge(cfg, None, None, StatusFile(None),
                                DeviceDirectory(self.tmp.name, known=cfg["known"]), clients=book, wall=self.clock)
        self.assertEqual(book.get(DEV)["identity"]["display_name"], "Cart A")
        bridge.directory.set_known({DEV: "Cart C"})
        bridge.handle({"t": "hb", "up_ms": 60000})
        current = dict(book.get(DEV))
        self.assertEqual(current.pop("inventory_class"), "trusted")
        self.assertEqual(current["identity"]["display_name"], "Cart C")
        self.assertEqual(current.pop("identity")["source"], "config")
        self.assertEqual(current, before)
        bridge.handle(sta(bssid="02:00:00:00:00:04"))
        self.assertNotIn("identity", book.get(DEV))

    def test_cached_identity_names_masked_without_directory(self):
        self.path.write_text(json.dumps({DEV: {"identity": {"schema": 1, "display_name": "Cart A",
                                                             "hostname": "cart-device"}}}))
        names = known_names({"clients_file": str(self.path)})
        for value in ("Cart A", "cart-device"):
            self.assertNotIn(value, mask(value, names))

    def test_cli_report(self):
        book = ClientBook(str(self.path), clock=self.clock)
        book.learn(sta(), {"label": "Ready laptop", "match": "exact"})
        book.learn(sta(mac="02:cc:00:00:00:02", pmf=0), {"label": "Old printer", "match": "exact"})
        book.save(force=True)
        aps = Path(self.tmp.name) / "aps.json"
        aps.write_text(json.dumps({AP: {"ssid": "Office WiFi", "pmf": 1}}))
        buf = io.StringIO()
        with (patch.object(clients_mod, "ClientBook", side_effect=lambda path: ClientBook(path, clock=self.clock)),
              redirect_stdout(buf)):
            clients_mod.main(["--file", str(self.path), "--aps", str(aps)])
        out = buf.getvalue()
        self.assertIn("Office WiFi: 2 devices, 1 would lose Wi-Fi", out)
        self.assertLess(out.index("Old printer"), out.index("Ready laptop"))   # at-risk listed first


if __name__ == "__main__":
    unittest.main()
