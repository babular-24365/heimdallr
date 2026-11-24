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
from contextlib import redirect_stdout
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


if __name__ == "__main__":
    unittest.main()
