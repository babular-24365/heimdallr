"""Tests for ragnar_devices against a fake Ragnar data directory.

All MAC addresses here are made up. Run from the bridge folder:
    python -m unittest discover -s tests -v
"""

import hashlib
import io
import json
import sqlite3
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import ragnar_devices as rd  # noqa: E402

AP_DEVICE = "f0:9f:c2:10:20:30"     # an AP as Ragnar sees it (management MAC)
AP_BSSID = "f0:9f:c2:10:20:3b"      # one of its radios: last byte differs
AP_BSSID_LA = "f2:9f:c2:10:20:3a"   # extra-SSID radio: locally administered bit set
LAPTOP = "3c:22:fb:11:22:33"
PHONE = "5c:11:22:33:44:55"
PLACEHOLDER = "00:00:c0:a8:01:05"
PRIVATE = "72:dd:f1:30:50:15"


def make_db(path: Path, rows, wal=True):
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    if wal:
        conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        "CREATE TABLE hosts (mac TEXT PRIMARY KEY, ip TEXT, hostname TEXT, vendor TEXT, "
        "ports TEXT, status TEXT, last_seen TEXT, notes TEXT)"
    )
    conn.executemany(
        "INSERT INTO hosts (mac, ip, hostname, vendor, status, last_seen) VALUES (?,?,?,?,?,?)", rows
    )
    conn.commit()
    return conn


class FakeRagnar:
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        nets = self.root / "data" / "networks"
        self.home_db = nets / "home_wifi" / "db" / "home_wifi.db"
        self.home = make_db(self.home_db, [
            (AP_DEVICE, "192.168.1.2", "U6-Office", "Ubiquiti", "alive", "2026-11-24T10:00:00"),
            (LAPTOP, "192.168.1.40", "ws-laptop", "Intel", "alive", "2026-11-24T10:05:00"),
            (PLACEHOLDER, "192.168.1.5", "Unknown", "", "alive", "2026-11-24T10:00:00"),
        ])
        (nets / "home_wifi" / "ssid.txt").write_text("Home WiFi", encoding="utf-8")
        self.lan = make_db(nets / "lan" / "db" / "lan.db", [
            (PHONE, "192.168.1.60", "Unknown", "Apple", "alive", "2026-11-24T09:00:00"),
            # same laptop seen earlier on the wired network: the newer, live record should win
            (LAPTOP, "192.168.1.41", "old-name", "Intel", "degraded", "2026-11-01T00:00:00"),
        ])
        (self.root / "data" / "asset_meta.json").write_text(json.dumps({
            LAPTOP.upper(): {"label": "Test laptop", "owner": "it"},
            "11:22:33:44:55:66": {"label": "Label-only device"},
        }), encoding="utf-8")

    def close(self):
        self.home.close()
        self.lan.close()
        self.tmp.cleanup()


class RagnarDevicesTest(unittest.TestCase):
    def setUp(self):
        self.fake = FakeRagnar()
        self.dir = rd.DeviceDirectory(str(self.fake.root), known={"dc:a6:32:00": "Garage AP"})

    def tearDown(self):
        self.fake.close()

    def test_identity_preserves_inventory_evidence_under_alias(self):
        self.dir.set_known({LAPTOP.upper(): "Service cart"})
        self.assertEqual(self.dir.client_identity(LAPTOP, "Home WiFi"), {
            "schema": 1, "display_name": "Service cart", "source": "config",
            "user_defined": True, "hostname": "ws-laptop", "vendor": "Intel",
            "inventory_last_seen": "2026-11-24T10:05:00"})
        self.dir.set_known({})
        identity = self.dir.client_identity(LAPTOP, "Home WiFi")
        self.assertEqual((identity["display_name"], identity["source"]), ("Test laptop", "ragnar_label"))
        self.assertEqual(self.dir.client_identity(LAPTOP, "lan")["hostname"], "old-name")
        self.assertIsNone(self.dir.client_identity(LAPTOP, "Unrelated")["hostname"])

    def test_inventory_preferences_leave_normal_lookup_unchanged(self):
        self.dir.set_known({LAPTOP: "Cart"})
        before = self.dir.lookup(LAPTOP).to_dict()
        opts = {"config": False}
        def resolve():
            return self.dir.client_identity(LAPTOP, "Home WiFi", settings=opts)
        self.assertEqual(resolve()["source"], "ragnar_label")
        opts["ragnar_label"] = False
        self.assertEqual(resolve()["source"], "ragnar_hostname")
        opts["ragnar_hostname"] = False
        self.assertIsNone(resolve())
        opts["config"] = True
        self.assertIsNone(resolve()["hostname"])
        self.assertEqual(resolve()["display_name"], "Cart")
        self.assertEqual(self.dir.lookup(LAPTOP).to_dict(), before)

    def test_hostname_and_vendor_have_different_roles(self):
        identity = self.dir.client_identity(AP_DEVICE, "Home WiFi")
        self.assertEqual(identity["source"], "ragnar_hostname")
        self.assertFalse(identity["user_defined"])
        vendor = self.dir.client_identity(PHONE, "lan")
        self.assertEqual(vendor["vendor"], "Apple")
        self.assertIsNone(vendor["display_name"])
        self.assertIsNone(vendor["source"])
        self.assertIsNone(self.dir.client_identity(PHONE, "Home WiFi"))

    def test_identity_rejects_prefix_guesses_and_group_addresses(self):
        self.dir.set_known({"02:00:00": "Group", "ff:ff:ff:ff:ff:ff": "Broadcast"})
        for mac in ("02:00:00:00:00:09", "ff:ff:ff:ff:ff:ff", "invalid"):
            self.assertIsNone(self.dir.client_identity(mac, "Home WiFi"))

    def test_exact_uses_asset_label_and_live_record(self):
        m = self.dir.lookup(LAPTOP)
        self.assertEqual(m.kind, "exact")
        self.assertEqual(m.label, "Test laptop")
        self.assertEqual(m.device.ip, "192.168.1.40")   # live record beat the degraded one
        self.assertEqual(m.device.network, "Home WiFi")  # from ssid.txt

    def test_exact_uses_hostname_then_vendor(self):
        self.assertEqual(self.dir.lookup(AP_DEVICE).label, "U6-Office")
        self.assertEqual(self.dir.lookup(PHONE).label, "Apple device (192.168.1.60)")

    def test_mac_formats_normalised(self):
        self.assertEqual(self.dir.lookup("3C-22-FB-11-22-33").kind, "exact")

    def test_near_match_for_ap_radios(self):
        for bssid in (AP_BSSID, AP_BSSID_LA):
            m = self.dir.lookup(bssid)
            self.assertEqual(m.kind, "near", bssid)
            self.assertIn("U6-Office", m.label)

    def test_config_prefix(self):
        m = self.dir.lookup("dc:a6:32:00:aa:bb")
        self.assertEqual((m.kind, m.label), ("config", "Garage AP"))

    def test_placeholders_ignored(self):
        self.assertNotIn(PLACEHOLDER, [d.mac for d in self.dir.devices()])

    def test_label_only_device(self):
        self.assertEqual(self.dir.lookup("11:22:33:44:55:66").label, "Label-only device")

    def test_broadcast_private_unknown_invalid(self):
        self.assertEqual(self.dir.lookup("ff:ff:ff:ff:ff:ff").kind, "broadcast")
        self.assertEqual(self.dir.lookup(PRIVATE).kind, "private")
        self.assertEqual(self.dir.lookup("00:1b:44:11:3a:b7").kind, "unknown")
        self.assertEqual(self.dir.lookup("not-a-mac").kind, "invalid")

    def test_annotate_df_record(self):
        rec = {"t": "df", "sub": "disassoc", "src": LAPTOP, "dst": AP_BSSID, "bssid": AP_BSSID,
               "prot": True, "ch": 149}
        out = self.dir.annotate(rec)
        self.assertEqual(out["src_who"]["label"], "Test laptop")
        self.assertEqual(out["dst_who"]["match"], "near")
        self.assertEqual(out["ch"], 149)  # original fields kept

    def test_reads_while_ragnar_holds_a_write_transaction(self):
        # Ragnar mid-write: an uncommitted insert must neither block nor be seen.
        self.fake.home.execute("BEGIN IMMEDIATE")
        self.fake.home.execute(
            "INSERT INTO hosts (mac, ip, hostname, status) VALUES ('3c:22:fb:99:99:99','192.168.1.99','new','alive')"
        )
        self.dir.refresh(force=True)
        self.assertEqual(self.dir.lookup("3c:22:fb:99:99:99").kind, "unknown")
        self.assertEqual(self.dir.lookup(LAPTOP).kind, "exact")
        self.fake.home.rollback()

    def test_never_modifies_the_database(self):
        digest = hashlib.sha256(self.fake.home_db.read_bytes()).hexdigest()
        self.dir.refresh(force=True)
        self.dir.lookup(LAPTOP)
        self.assertEqual(hashlib.sha256(self.fake.home_db.read_bytes()).hexdigest(), digest)

    def test_refresh_is_rate_limited(self):
        now = [0.0]
        d = rd.DeviceDirectory(str(self.fake.root), refresh_s=60, clock=lambda: now[0])
        d.lookup(LAPTOP)
        self.fake.home.execute("DELETE FROM hosts WHERE mac = ?", (LAPTOP,))
        self.fake.home.commit()
        now[0] = 30.0
        self.assertEqual(d.lookup(LAPTOP).kind, "exact")   # cached
        now[0] = 61.0
        self.assertEqual(d.lookup(LAPTOP).label, "Test laptop")  # reloaded; asset label keeps it known
        self.assertEqual(d.lookup(LAPTOP).device.ip, "192.168.1.41")  # now the wired record

    def test_missing_ragnar_dir_warns_not_crashes(self):
        d = rd.DeviceDirectory(str(self.fake.root / "nope"))
        self.assertEqual(d.lookup(LAPTOP).kind, "unknown")
        self.assertTrue(d.warnings)

    def test_cli_annotate(self):
        capture = self.fake.root / "capture.log"
        capture.write_text(
            "ESP-ROM:esp32c5 boot text\n"
            '  12.0s  {"t":"hb","mgmt":10}\n'
            '{"t":"df","sub":"deauth","src":"%s","dst":"ff:ff:ff:ff:ff:ff","bssid":"%s"}\n'
            % (AP_BSSID, AP_BSSID),
            encoding="utf-8",
        )
        buf = io.StringIO()
        with redirect_stdout(buf):
            rd.main(["--ragnar-dir", str(self.fake.root), "annotate", str(capture)])
        lines = [json.loads(l) for l in buf.getvalue().splitlines()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]["dst_who"]["match"], "broadcast")
        self.assertEqual(lines[0]["src_who"]["match"], "near")


GUEST_A = "50:aa:bb:cc:00:01"   # Ragnar's "(Unknown)" vendor, with an IP
GUEST_B = "50:aa:bb:cc:00:02"   # "(Unknown)" vendor, no IP


class ActiveNetworkTest(unittest.TestCase):
    """Ragnar scanning the wired "lan" network now; "Home WiFi" is an earlier scan."""

    def setUp(self):
        self.fake = FakeRagnar()
        nets = self.fake.root / "data" / "networks"
        (nets / ".last_ssid").write_text("LAN\n", encoding="utf-8")   # slug "lan"
        self.fake.lan.executemany(
            "INSERT INTO hosts (mac, ip, hostname, vendor, status, last_seen) VALUES (?,?,?,?,?,?)",
            [(GUEST_A, "192.0.2.153", "", "(Unknown)", "alive", "2026-11-24T08:00:00"),
             (GUEST_B, "", "", "(Unknown)", "alive", "2026-11-24T08:00:00")])
        self.fake.lan.commit()
        self.dir = rd.DeviceDirectory(str(self.fake.root))

    def tearDown(self):
        self.fake.close()

    def test_active_network_read_from_last_ssid(self):
        self.dir.refresh(force=True)
        self.assertEqual((self.dir.active_ssid, self.dir.active_slug), ("LAN", "lan"))

    def test_active_record_beats_newer_record_elsewhere(self):
        m = self.dir.lookup(LAPTOP)
        self.assertEqual(m.device.ip, "192.168.1.41")   # the lan record, though older and degraded
        self.assertEqual(m.label, "Test laptop")        # no "earlier scan" note
        self.assertIs(m.to_dict()["active_network"], True)
        self.assertNotIn("last_seen", m.to_dict())

    def test_earlier_scan_is_named_and_flagged(self):
        m = self.dir.lookup(AP_DEVICE)
        self.assertEqual(m.kind, "exact")
        self.assertEqual(m.label, "U6-Office (from the Home WiFi scan, last seen 2026-11-24)")
        d = m.to_dict()
        self.assertIs(d["active_network"], False)
        self.assertEqual(d["last_seen"], "2026-11-24T10:00:00")

    def test_near_match_carries_the_flag(self):
        m = self.dir.lookup(AP_BSSID)
        self.assertEqual(m.kind, "near")
        self.assertIn("from the Home WiFi scan", m.label)
        self.assertIs(m.to_dict()["active_network"], False)

    def test_unknown_vendor_is_not_used_as_a_name(self):
        self.assertEqual(self.dir.lookup(GUEST_A).label, "192.0.2.153")
        self.assertEqual(self.dir.lookup(GUEST_B).label, GUEST_B)
        self.assertNotIn("vendor", self.dir.lookup(GUEST_A).to_dict())

    def test_records_scopes(self):
        active = {d.mac for d in self.dir.records()}
        self.assertEqual(active, {PHONE, LAPTOP, GUEST_A, GUEST_B})
        home = self.dir.records("Home WiFi")
        self.assertEqual({d.mac for d in home}, {AP_DEVICE, LAPTOP})
        self.assertEqual({d.mac for d in self.dir.records("home_wifi")}, {AP_DEVICE, LAPTOP})
        everything = [d.mac for d in self.dir.records("all")]
        self.assertEqual(everything.count(LAPTOP), 2)      # one record per network
        self.assertIn("11:22:33:44:55:66", everything)     # label-only device

    def test_no_last_ssid_means_no_flags(self):
        (self.fake.root / "data" / "networks" / ".last_ssid").unlink()
        self.dir.refresh(force=True)
        self.assertIsNone(self.dir.active_slug)
        self.assertNotIn("active_network", self.dir.lookup(AP_DEVICE).to_dict())
        self.assertEqual(self.dir.lookup(LAPTOP).device.ip, "192.168.1.40")  # live record again
        self.assertEqual(len(self.dir.records()), len(self.dir.records("all")))

    def test_active_network_without_records_warns(self):
        (self.fake.root / "data" / "networks" / ".last_ssid").write_text("Brand New", encoding="utf-8")
        self.dir.refresh(force=True)
        self.assertTrue(any("Brand New" in w for w in self.dir.warnings))
        self.assertEqual(self.dir.records(), [])

    def test_cli_list_scopes(self):
        def run(*extra):
            buf = io.StringIO()
            with redirect_stdout(buf), redirect_stderr(io.StringIO()):
                rd.main(["--ragnar-dir", str(self.fake.root), "list", *extra])
            return buf.getvalue()
        self.assertNotIn(AP_DEVICE, run())
        self.assertIn(AP_DEVICE, run("--all-networks"))
        self.assertIn(AP_DEVICE, run("--network", "Home WiFi"))

    def test_vendor_unknown_variants(self):
        for vendor in ("(Unknown)", "(Unknown: locally administered)", "Unknown (discovered by ping)"):
            self.assertEqual(rd._clean_vendor(vendor), "", vendor)
        self.assertEqual(rd._clean_vendor("Apple, Inc."), "Apple, Inc.")

    def test_hostname_cleanup(self):
        self.assertEqual(rd._clean_hostname("ws-01.localdomain"), "ws-01")
        self.assertEqual(rd._clean_hostname("mbp.localdomain / mbp.localdomain / MBP.localdomain"), "mbp")
        self.assertEqual(rd._clean_hostname("tv.local / printer.lan"), "tv / printer")  # different names kept
        self.assertEqual(rd._clean_hostname("Unknown"), "")
        # Ragnar truncated the stored value mid-repeat
        self.assertEqual(rd._clean_hostname("Team-MBP.localdomain / Team-MBP.localdomain / Team-MB"), "Team-MBP")
        self.assertEqual(rd._clean_hostname("tv / tvroom"), "tv / tvroom")  # a longer name isn't a truncation
        self.assertEqual(rd._clean_hostname(".localdomain"), ".localdomain")  # suffix alone isn't stripped to nothing

    def test_same_name_different_macs_both_listed(self):
        a, b = "8c:00:00:00:00:01", "98:00:00:00:00:02"
        self.fake.lan.executemany(
            "INSERT INTO hosts (mac, ip, hostname, vendor, status, last_seen) VALUES (?,?,?,?,?,?)",
            [(a, "192.0.2.176", "Team-MBP.localdomain", "", "alive", "2026-11-24T08:00:00"),
             (b, "192.0.2.253", "Team-MBP.localdomain / Team-MBP.localdomain", "", "alive", "2026-11-24T08:00:00")])
        self.fake.lan.commit()
        self.dir.refresh(force=True)
        named = [(d.mac, d.name) for d in self.dir.records() if d.name == "Team-MBP"]
        self.assertEqual(sorted(named), [(a, "Team-MBP"), (b, "Team-MBP")])
        self.assertEqual(self.dir.lookup(b).label, "Team-MBP")

    def test_short_date(self):
        self.assertEqual(rd._short_date("2026-11-20 14:03:00"), "2026-11-20")
        self.assertEqual(rd._short_date("not a date"), "not a date")


if __name__ == "__main__":
    unittest.main()
