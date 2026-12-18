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

    def bridge(self, **options):
        root = patch("heimdallr_bridge.inventory.ROOT", self.root)
        root.start()
        self.addCleanup(root.stop)
        cfg = service.load_config(None)
        cfg.update(options)
        directory = DeviceDirectory(str(self.root), known=cfg["known"])
        return service.Bridge(cfg, None, None, StatusFile(None), directory,
                              clock=lambda: self.tick, wall=lambda: NOW + self.tick)

    def test_validate_before_reload_and_restore_defaults(self):
        b = self.bridge(trusted_bssids=[AP], inventory_settings={"refresh_s": 10})
        for bad in ([], None, {"enabled": "false"}, {"router": 0}, {"unknown": True},
                    {"refresh_s": True}, {"refresh_s": 9}, {"refresh_s": 3601},
                    {"snapshot_max_age_s": 59}, {"snapshot_max_age_s": 2592001}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                b.apply_config(dict(b.cfg, inventory_settings=bad, trusted_bssids=[]))
        self.assertTrue(b.own.is_trusted(AP))
        self.assertEqual(b.inventory.settings["refresh_s"], 10)
        b.apply_config(dict(b.cfg, inventory_settings={}))
        self.assertEqual(b.inventory.settings["refresh_s"], 60)
        self.assertEqual(b.inventory.settings["snapshot_max_age_s"], 86400)
        self.assertTrue(b.own.is_trusted(AP))

    def test_disabled_keeps_permissions_and_ignores_imports(self):
        with patch("heimdallr_bridge.inventory._read", side_effect=AssertionError):
            b = self.bridge(managed_bssids=[AP], client_inventory={AP: "lab"},
                            inventory_settings={"enabled": False})
            b.handle({"t": "sta", "mac": STA, "bssid": AP})
            b.handle({"t": "hb"})
        self.assertEqual(b.clients.get(STA)["inventory_class"], "managed")
        self.assertNotIn("identity", b.clients.get(STA))
        self.assertFalse(b.own.is_trusted(AP))
        self.assertIsNone(b.status["inventory"]["last_refresh"])

    def test_disabled_source_cannot_leak_through_legacy_label(self):
        b = self.bridge(known={STA: "Cart"}, trusted_bssids=[AP])
        b.handle({"t": "sta", "mac": STA, "bssid": AP})
        client = b.clients.get(STA)
        self.assertEqual(client["name"], "Cart")
        for opts in ({"enabled": False}, {"config": False}):
            b.apply_config(dict(b.cfg, inventory_settings=opts))
            self.assertEqual(_client_name(client), "")
            self.assertEqual(client["name"], "Cart")
            self.assertEqual(b.status["inventory"]["mac_only"], 1)
        b.apply_config(dict(b.cfg, inventory_settings={}))
        self.assertEqual(_client_name(client), "Cart")
        self.assertNotIn("suppress_legacy_name", client)

    def test_refresh_without_heartbeat_and_radio_counts(self):
        b = self.bridge(managed_bssids=[AP], trusted_bssids=[OTHER],
                        client_inventory={AP: "lab"}, inventory_settings={"refresh_s": 10})
        for ap in (AP, OTHER, "02:00:00:00:00:04"):
            b.aps.learn({"bssid": ap, "ch": 1, "ssid": "Lab"})
        b.handle({"t": "sta", "mac": STA, "bssid": AP})
        self.snapshot.write_text(json.dumps({STA: self.row}))
        self.tick = 9
        b.poll_inventory()
        self.assertNotIn("identity", b.clients.get(STA))
        self.tick = 10
        b.poll_inventory()
        info = b.status["inventory"]
        self.assertEqual(info["radios"], {"managed": 1, "trusted": 1, "unmanaged": 1})
        self.assertEqual(info["identified"], 1)
        self.assertEqual(info["last_refresh"], NOW+10)
        self.assertFalse(any(info["warnings"].values()))

    def test_malformed_imports_are_reported(self):
        self.leases.write_text("not a lease")
        self.snapshot.write_text("[]")
        b = self.bridge(managed_bssids=[AP], client_inventory={AP: "lab"})
        self.assertEqual(b.status["inventory"]["warnings"]["invalid_files"], 2)
        self.assertEqual(b.status["inventory"]["warnings"]["missing_scopes"], 0)

    def test_source_switches_and_snapshot_expiration(self):
        self.leases.write_text(f"0 {STA} 192.0.2.1 cart-b *")
        self.snapshot.write_text(json.dumps({STA: self.row}))
        b = self.bridge(managed_bssids=[AP], client_inventory={AP: "lab"})
        b.handle({"t": "sta", "mac": STA, "bssid": AP})
        client = b.clients.get(STA)
        self.assertEqual(client["identity"]["source"], "dhcp")
        settings = {"dhcp": False, "snapshot_max_age_s": 60}
        b.apply_config(dict(b.cfg, inventory_settings=settings))
        self.assertEqual(client["identity"]["source"], "router")
        self.tick = 55
        b.handle({"t": "hb"})
        self.assertNotIn("identity", client)
        self.assertEqual(b.status["inventory"]["warnings"]["expired_records"], 1)
        b.apply_config(dict(b.cfg, inventory_settings={"dhcp": False, "router": False}))
        self.assertNotIn("identity", client)
        self.snapshot.write_text(json.dumps({STA: dict(self.row, source="discovery")}))
        b.apply_config(dict(b.cfg, inventory_settings={"dhcp": False, "discovery": False}))
        self.assertNotIn("identity", client)
        b.apply_config(dict(b.cfg, inventory_settings={"dhcp": False}))
        self.assertEqual(client["identity"]["source"], "discovery")

    def test_health_counts_scope_warnings_and_no_private_fields(self):
        third = "02:00:00:00:00:04"
        b = self.bridge(managed_bssids=[AP, OTHER, third],
                        client_inventory={AP: "lab", OTHER: "lab", "bad": "../invalid"})
        info = b.status["inventory"]
        self.assertIsNone(info["coverage_pct"])
        self.assertEqual(info["warnings"]["missing_scopes"], 1)
        self.assertEqual(info["warnings"]["invalid_mappings"], 1)
        self.assertEqual(info["warnings"]["unmapped_managed"], 1)
        self.snapshot.write_text("{")
        self.leases.write_text(f"0 {STA} 192.0.2.1 cart-b *")
        b.apply_config(dict(b.cfg, inventory_request={"at": NOW, "action": "refresh"}))
        for i, ap in enumerate([AP, OTHER, "02:00:00:00:00:09"]):
            b.handle({"t": "sta", "mac": STA if not i else f"02:00:00:00:00:1{i}", "bssid": ap})
        b.handle({"t": "hb"})
        info = b.status["inventory"]
        self.assertEqual(info["warnings"]["invalid_files"], 1)
        self.assertEqual(info["warnings"]["missing_scopes"], 0)
        self.assertEqual((info["eligible"], info["identified"], info["mac_only"]), (2, 1, 1))
        self.assertEqual(info["coverage_pct"], 50)
        for value in ("cart-b", "192.0.2.1", STA, AP, '"lab"'):
            self.assertNotIn(value, json.dumps(info))

    def test_clear_preserves_alias_and_expires_once(self):
        self.snapshot.write_text(json.dumps({STA: self.row}))
        b = self.bridge(trusted_bssids=[AP], known={STA: "Cart"}, client_inventory={AP: "lab"},
                        inventory_settings={"refresh_s": 10})
        b.handle({"t": "sta", "mac": STA, "bssid": AP})
        client = b.clients.get(STA)
        self.assertEqual(client["identity"]["hostname"], "cart-a")
        self.tick = 1
        b.apply_config(dict(b.cfg, inventory_request={"at": NOW+1, "action": "clear"}))
        self.assertTrue(b.status["inventory"]["cleared"])
        self.assertEqual(client["identity"]["display_name"], "Cart")
        self.assertIsNone(client["identity"]["hostname"])
        self.tick = 6
        b.apply_config(dict(b.cfg))
        self.assertIsNone(client["identity"]["hostname"])
        self.tick = 11
        b.handle({"t": "hb"})
        self.assertEqual(client["identity"]["hostname"], "cart-a")
        self.assertFalse(b.status["inventory"]["cleared"])
        self.assertEqual(b.status["inventory"]["last_refresh"], NOW+11)
        b.apply_config(dict(b.cfg))
        self.assertEqual(client["identity"]["hostname"], "cart-a")
        self.assertEqual((client["joins"], client["last_seen"]), (1, NOW))

    def test_refresh_after_clear_and_revocation(self):
        self.snapshot.write_text(json.dumps({STA: self.row}))
        b = self.bridge(managed_bssids=[AP], client_inventory={AP: "lab"})
        b.handle({"t": "sta", "mac": STA, "bssid": AP})
        b.apply_config(dict(b.cfg, inventory_request={"at": NOW, "action": "clear"}))
        self.assertNotIn("identity", b.clients.get(STA))
        self.snapshot.write_text(json.dumps({STA: dict(self.row, hostname="cart-b")}))
        b.apply_config(dict(b.cfg, inventory_request={"at": NOW, "action": "refresh"}))
        self.assertEqual(b.clients.get(STA)["identity"]["display_name"], "cart-b")
        self.assertEqual(b.status["last_inventory_request"]["action"], "refresh")
        with patch("heimdallr_bridge.inventory._read", side_effect=AssertionError):
            b.apply_config(dict(b.cfg, distrusted_bssids=[AP]))
        self.assertNotIn("identity", b.clients.get(STA))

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
