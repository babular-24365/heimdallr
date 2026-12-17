"""Offline synthetic inventory fixtures. All addresses are fictitious."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import service
from heimdallr_bridge.clients import _client_name
from heimdallr_bridge.inventory import LocalInventory, MAX_BYTES
from heimdallr_bridge.outputs import StatusFile
from heimdallr_bridge.ragnar_devices import DeviceDirectory


AP = "02:00:00:00:00:01"
STA = "02:00:00:00:00:02"
OTHER = "02:00:00:00:00:03"
NOW = 1800000000


class InventoryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.tick = 0
        self.inv = LocalInventory({AP: "lab"}, self.root, lambda: self.tick)
        self.leases = self.root / "lab.leases"
        self.snapshot = self.root / "lab.json"
        self.row = {"source": "router", "hostname": "cart-a", "last_seen": NOW - 5}

    def lookup(self, identity=None):
        return self.inv.enrich(AP, STA, identity, NOW + self.tick)

    def test_expiring_lease_then_router_then_no_evidence(self):
        self.leases.write_text(f"{NOW+10} {STA} 192.0.2.10 cart-b hidden-id")
        self.snapshot.write_text(json.dumps({STA: self.row}))
        record = self.lookup()
        self.assertEqual((record["source"], record["display_name"]), ("dhcp", "cart-b"))
        self.assertIsNone(record["hostname_last_seen"])
        self.assertEqual(record["hostname_expires_at"], NOW + 10)
        self.assertNotIn("192.0.2", json.dumps(record))
        self.assertNotIn("hidden-id", json.dumps(record))
        self.tick = 10
        self.assertEqual(self.lookup()["source"], "router")
        self.assertEqual(self.lookup()["hostname_last_seen"], NOW - 5)
        self.tick = 86400
        self.assertIsNone(self.lookup())

    def test_explicit_alias_keeps_priority(self):
        self.leases.write_text(f"0 {STA} 192.0.2.2 cart-c *")
        for source in ("config", "ragnar_label"):
            alias = {"schema": 1, "user_defined": True, "source": source, "display_name": "Cart"}
            result = self.lookup(alias)
            self.assertEqual((result["display_name"], result["source"]), ("Cart", source))
            self.assertEqual((result["hostname"], result["hostname_source"]), ("cart-c", "dhcp"))
            self.assertNotIn("hostname", alias)

    def test_discovery_refresh_and_priority(self):
        self.snapshot.write_text(json.dumps({STA: dict(self.row, source="discovery")}))
        self.assertEqual(self.lookup()["source"], "discovery")
        original = {"hostname": "inventory-name", "user_defined": False}
        self.assertEqual(self.lookup(original), original)
        self.snapshot.write_text("{}")
        self.tick = 61
        self.assertIsNone(self.lookup())

    def test_wrong_radio_and_mac_and_disabled(self):
        self.leases.write_text(f"0 {STA} 192.0.2.2 cart *")
        self.assertIsNone(self.inv.enrich(OTHER, STA, None, NOW))
        self.assertIsNone(self.inv.enrich(AP, OTHER, None, NOW))
        for mapping in (None, {}, {AP: "../lab"}, {AP: "lab.json"}):
            self.assertIsNone(LocalInventory(mapping, self.root).enrich(AP, STA, None, NOW))

    def test_invalid_sources_and_conflicting_leases(self):
        self.snapshot.write_text("{")
        self.leases.write_text("\n".join(f"0 {STA} 192.0.2.2 {v} *"
                                          for v in ("*", "bad/name", "192.0.2.2", "abc", "def")))
        self.assertIsNone(self.lookup())
        self.tick = 70
        self.leases.write_text(" " * (MAX_BYTES + 1))
        self.snapshot.write_text(json.dumps({STA: dict(self.row, last_seen=NOW+300)}))
        self.assertIsNone(self.lookup())

    def test_managed_import_is_local_and_does_not_grant_trust(self):
        self.snapshot.write_text(json.dumps({STA: self.row}))
        cfg = service.load_config(None)
        cfg.update(managed_bssids=[AP.replace(":", "-")], client_inventory={AP: "lab"})
        with patch("heimdallr_bridge.inventory.ROOT", self.root):
            b = service.Bridge(cfg, None, None, StatusFile(None), wall=lambda: NOW)
        b.handle({"t": "sta", "mac": STA, "bssid": AP, "sub": "assoc"})
        client = b.clients.get(STA)
        self.assertEqual(client["inventory_class"], "managed")
        self.assertEqual(_client_name(client), "cart-a")
        self.assertFalse(b.own.is_trusted(AP))
        self.assertFalse(b.own.trusted())
        self.assertFalse(b.own.ssids)
        self.assertFalse(b.own.learning())
        self.assertEqual(b.own.channels(b.aps.all()), [])
        b.apply_config(dict(cfg, managed_bssids=[]))
        self.assertEqual(client["inventory_class"], "unmanaged")
        self.assertNotIn("identity", client)
        self.assertEqual(client["joins"], 1)

    def test_managed_without_matching_export_never_uses_global_alias(self):
        cfg = service.load_config(None)
        cfg.update(known={STA: "Different site"}, managed_bssids=[AP])
        directory = DeviceDirectory(str(self.root), known=cfg["known"])
        b = service.Bridge(cfg, None, None, StatusFile(None), directory, wall=lambda: NOW)
        b.handle({"t": "sta", "mac": STA, "bssid": AP})
        client = b.clients.get(STA)
        self.assertEqual(client["inventory_class"], "managed")
        self.assertNotIn("identity", client)
        self.assertEqual(_client_name(client), "")
        b.apply_config(dict(cfg, trusted_bssids=[AP]))
        self.assertEqual(client["inventory_class"], "trusted")
        self.assertEqual(_client_name(client), "Different site")
        b.apply_config(dict(cfg, trusted_bssids=[AP], distrusted_bssids=[AP]))
        self.assertEqual(client["inventory_class"], "unmanaged")
        self.assertNotIn("identity", client)

    def test_managed_grant_never_follows_a_client_to_another_radio(self):
        self.snapshot.write_text(json.dumps({STA: self.row}))
        cfg = service.load_config(None)
        cfg.update(managed_bssids=[AP], client_inventory={AP: "lab", OTHER: "lab"})
        with patch("heimdallr_bridge.inventory.ROOT", self.root):
            b = service.Bridge(cfg, None, None, StatusFile(None), wall=lambda: NOW)
        b.handle({"t": "sta", "mac": STA, "bssid": AP})
        self.assertIn("identity", b.clients.get(STA))
        b.handle({"t": "sta", "mac": STA, "bssid": OTHER, "sub": "reassoc"})
        self.assertNotIn("identity", b.clients.get(STA))
        self.assertEqual(b.clients.get(STA)["inventory_class"], "unmanaged")

    def test_managed_rejects_invalid_or_broad_permissions(self):
        for invalid in (AP, True, [None, "*", "02:00", "ff:ff:ff:ff:ff:ff"], {AP: True}):
            self.assertFalse(LocalInventory({}, managed=invalid).managed)

    def test_mapping_alone_does_not_authorize_inventory(self):
        self.snapshot.write_text(json.dumps({STA: self.row}))
        cfg = service.load_config(None)
        b = service.Bridge(cfg, None, None, StatusFile(None), wall=lambda: NOW)
        b.inventory = self.inv
        sta = {"t": "sta", "mac": STA, "bssid": AP, "sub": "assoc"}
        b.handle(sta)
        self.assertNotIn("identity", b.clients.get(STA))
        with patch("heimdallr_bridge.inventory.ROOT", self.root):
            b.apply_config(dict(cfg, trusted_bssids=[AP], client_inventory={AP: "lab"}))
        self.assertEqual(b.clients.get(STA)["identity"]["display_name"], "cart-a")
        b.handle(sta)
        self.assertEqual(b.clients.get(STA)["identity"]["display_name"], "cart-a")
        b.apply_config(dict(cfg, trusted_bssids=[AP]))
        self.assertNotIn("identity", b.clients.get(STA))
