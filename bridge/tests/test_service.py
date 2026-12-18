"""The bridge service: config, record handling, outputs and replay."""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import service  # noqa: E402
from heimdallr_bridge.outputs import JsonlWriter, StatusFile  # noqa: E402

AP = "02:aa:00:00:00:01"
STA = "02:bb:00:00:00:02"
BC = "ff:ff:ff:ff:ff:ff"


class Mem:
    def __init__(self):
        self.items = []

    def write(self, r):
        self.items.append(r)

    def close(self):
        pass


def df(src, dst, count=1, reason=7, up_ms=1000):
    return {"t": "df", "sub": "deauth", "src": src, "dst": dst, "bssid": AP, "reason": reason,
            "prot": False, "rssi": -60, "ch": 36, "count": count, "up_ms": up_ms}


class ServiceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def bridge(self, cfg=None, clock=lambda: 0.0):
        cfg = cfg or service.load_config(None)
        self.findings, self.frames = Mem(), Mem()
        self.status_path = self.root / "status.json"
        return service.Bridge(cfg, self.findings, self.frames, StatusFile(str(self.status_path)),
                              None, clock=clock, wall=lambda: 1795876659.0)

    def test_defaults_without_a_config_file(self):
        cfg = service.load_config(str(self.root / "missing.json"))
        self.assertEqual(cfg["alerts"]["profile"], "alert")
        self.assertIsNone(cfg["port"])
        with self.assertRaises(FileNotFoundError):
            service.load_config(str(self.root / "missing.json"), required=True)

    def test_inventory_config_status_and_reset(self):
        p = self.root / "config.json"
        p.write_text(json.dumps({"inventory_settings": {"dhcp": False, "refresh_s": 120},
                                 "inventory_request": {"action": "clear", "at": 1795876658}}))
        bridge = self.bridge(service.load_config(str(p)))
        self.assertFalse(bridge.inventory.cleared, "no replay of a previous clear at startup")
        bridge.handle({"t": "hb"})
        info = json.loads(self.status_path.read_text())["inventory"]
        self.assertFalse(info["settings"]["dhcp"])
        self.assertTrue(info["settings"]["router"])
        self.assertEqual(info["settings"]["refresh_s"], 120)
        p.write_text(json.dumps({"inventory_settings": {"enabled": "false"}}))
        with self.assertRaises(ValueError):
            service.load_config(str(p))
        p.write_text(json.dumps({"inventory_settings": {}}))
        bridge.apply_config(service.load_config(str(p)))
        info = json.loads(self.status_path.read_text())["inventory"]
        self.assertTrue(info["settings"]["dhcp"])
        self.assertEqual(info["settings"]["refresh_s"], 60)

    def test_config_merges_alerts(self):
        p = self.root / "h.json"
        p.write_text(json.dumps({"alerts": {"profile": "troubleshoot"}, "port": "/dev/ttyACM3", "bogus": 1}))
        cfg = service.load_config(str(p))
        self.assertEqual(cfg["alerts"]["profile"], "troubleshoot")
        self.assertEqual(cfg["alerts"]["flood_frames"], 30)       # defaults kept
        self.assertEqual(cfg["port"], "/dev/ttyACM3")
        self.assertNotIn("bogus", cfg)

    def test_findings_cleared_at_is_a_known_key(self):
        p = self.root / "h.json"
        p.write_text(json.dumps({"findings_cleared_at": 1764400000}))
        with self.assertNoLogs("heimdallr", level="WARNING"):
            cfg = service.load_config(str(p))
        self.assertEqual(cfg["findings_cleared_at"], 1764400000)

    def test_frames_logged_and_findings_written(self):
        b = self.bridge()
        b.connected("/dev/ttyACM0", {"node": "c5-lobby", "ver": "0.1.0", "chip": "esp32c5"})
        b.handle(df(STA, AP, reason=8))
        b.handle(df(AP, BC, count=12))
        self.assertEqual(len(self.frames.items), 2)
        self.assertEqual(self.frames.items[0]["node"], "c5-lobby")
        self.assertIn("rx_ts", self.frames.items[0])
        self.assertEqual([f["severity"] for f in self.findings.items], ["high"])
        self.assertEqual(self.findings.items[0]["module"], "heimdallr:c5-lobby")

    def test_status_file_tracks_the_node(self):
        b = self.bridge()
        b.connected("/dev/ttyACM0", {"node": "c5-lobby", "ver": "0.1.0", "chip": "esp32c5"})
        b.handle({"t": "hb", "up_ms": 5000, "mgmt": 10, "frames": 2, "ch": 36, "extra": 1})
        st = json.loads(self.status_path.read_text())
        self.assertEqual((st["state"], st["node"], st["device"]), ("connected", "c5-lobby", "/dev/ttyACM0"))
        self.assertEqual(st["heartbeat"]["mgmt"], 10)
        self.assertNotIn("extra", st["heartbeat"])
        b.disconnected("device lost")
        self.assertEqual(json.loads(self.status_path.read_text())["state"], "searching")

    def test_focus_events_go_to_the_frame_log_only(self):
        b = self.bridge()
        b.handle({"t": "focus", "on": True, "ch": 40, "why": "rate"})
        self.assertEqual(self.frames.items[0]["t"], "focus")
        self.assertEqual(self.findings.items, [])

    def test_names_from_ragnar_in_frames_and_findings(self):
        class Dir:
            def lookup(self, mac):
                class M:
                    def to_dict(_):
                        return {"mac": mac, "match": "exact", "label": "Lobby AP"} if mac == AP else \
                            {"mac": mac, "match": "unknown", "label": "unknown device"}
                return M()

            def annotate(self, rec):
                return dict(rec, src_who=self.lookup(rec["src"]).to_dict())

        cfg = service.load_config(None)
        findings, frames = Mem(), Mem()
        b = service.Bridge(cfg, findings, frames, StatusFile(None), Dir(), clock=lambda: 0.0)
        b.handle(df(AP, BC, count=12))
        self.assertEqual(frames.items[0]["src_who"]["label"], "Lobby AP")
        self.assertIn("Lobby AP", findings.items[0]["summary"])

    def test_replay_uses_node_time(self):
        capture = self.root / "capture.log"
        lines = ["boot text"]
        # 40 frames from one sender, but spread over 40 s of node time: never 30 within 10 s
        for i in range(40):
            lines.append("  1.0s  " + json.dumps(df(AP, STA, up_ms=1000 + i * 1000)))
        capture.write_text("\n".join(lines) + "\n")
        b = self.bridge()
        self.assertEqual(service.replay(str(capture), b), 40)
        self.assertEqual(self.findings.items, [])
        # the same 40 frames within 4 s do trigger
        capture.write_text("\n".join(json.dumps(df(AP, STA, up_ms=1000 + i * 100)) for i in range(40)))
        b = self.bridge()
        service.replay(str(capture), b)
        self.assertEqual(len(self.findings.items), 1)

    def test_buffered_frames_get_their_real_time(self):
        now = [1795876659.0]
        cfg = service.load_config(None)
        findings, frames = Mem(), Mem()
        b = service.Bridge(cfg, findings, frames, StatusFile(None), None, wall=lambda: now[0])
        b.connected("COM5", {"node": "n", "up_ms": 600000})          # node up 600 s
        b.handle(df(AP, BC, count=12, up_ms=300000))                 # sat in the buffer for 300 s
        self.assertEqual(frames.items[0]["ts"], now[0] - 300)
        self.assertEqual(frames.items[0]["rx_ts"], now[0])
        self.assertEqual(findings.items[0]["ts"], now[0] - 300)

    def test_node_restart_resets_clock_and_windows(self):
        now = [1795876659.0]
        cfg = service.load_config(None)
        findings, frames = Mem(), Mem()
        b = service.Bridge(cfg, findings, frames, StatusFile(None), None, wall=lambda: now[0])
        b.connected("COM5", {"node": "n", "up_ms": 600000})
        b.handle(df(AP, STA, count=25, up_ms=599000))
        b.handle({"t": "hello", "fw": "heimdallr", "node": "n", "up_ms": 300})   # rebooted
        b.handle(df(AP, STA, count=10, up_ms=400))       # 35 in total, but across a restart
        self.assertEqual(findings.items, [])
        self.assertAlmostEqual(frames.items[1]["ts"], now[0] + 0.1, places=3)

    def test_cli_replay_to_stdout(self):
        capture = self.root / "capture.log"
        capture.write_text(json.dumps(df(AP, BC, count=12)) + "\n")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = service.main(["--replay", str(capture), "--stdout"])
        self.assertEqual(rc, 0)
        self.assertIn('"severity": "high"', buf.getvalue())

    def test_self_test_passes(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(service.self_test(), 0)

    def test_findings_file_exists_before_first_finding(self):
        # Watchtower skips a file's existing contents on first sight, so the
        # file must be there (empty) before anything is written to it.
        cfg = service.load_config(None)
        cfg.update(ragnar_dir=str(self.root / "no-ragnar"),
                   watchtower_log=str(self.root / "log" / "heimdallr.jsonl"),
                   frames_log=str(self.root / "lib" / "frames.jsonl"),
                   status_file=str(self.root / "lib" / "status.json"),
                   aps_file=str(self.root / "lib" / "aps.json"))
        b = service.build(cfg)
        try:
            path = self.root / "log" / "heimdallr.jsonl"
            self.assertTrue(path.exists())
            self.assertEqual(path.stat().st_size, 0)
        finally:
            b.close()

    def test_test_finding_reaches_the_log(self):
        log_path = self.root / "heimdallr.jsonl"
        cfg_path = self.root / "h.json"
        cfg_path.write_text(json.dumps({"watchtower_log": str(log_path)}))
        with redirect_stdout(io.StringIO()):
            self.assertEqual(service.main(["--config", str(cfg_path), "--test-finding"]), 0)
        rec = json.loads(log_path.read_text().strip())
        self.assertEqual((rec["severity"], rec["detector"]), ("medium", "heimdallr_test"))
        self.assertIn("summary", rec)

    def test_jsonl_writer_rotates(self):
        path = self.root / "frames.jsonl"
        w = JsonlWriter(str(path), max_bytes=200, backups=2)
        for i in range(20):
            w.write({"i": i, "pad": "x" * 30})
        w.close()
        self.assertTrue(path.exists())
        self.assertTrue((self.root / "frames.jsonl.1").exists())
        self.assertTrue((self.root / "frames.jsonl.2").exists())
        self.assertFalse((self.root / "frames.jsonl.3").exists())
        self.assertLessEqual(path.stat().st_size, 200)
        last = [json.loads(l) for l in path.read_text().splitlines()][-1]
        self.assertEqual(last["i"], 19)


if __name__ == "__main__":
    unittest.main()
