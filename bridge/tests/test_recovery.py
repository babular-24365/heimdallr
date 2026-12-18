"""Synthetic USB and systemd responses. Never restart a real service."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from heimdallr_bridge import selfupdate as su, serial_link


class RecoveryTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.report = self.root / "status.json"
        self.now = 500
        self.calls = []
        self.rc = 0
        self.worker = su.SensorRecovery({"status_file": str(self.report)}, run=self.run_service,
                                        clock=lambda: self.now, sleep=self.tick,
                                        status_path=str(self.root / "progress.json"))
        candidates = patch.object(serial_link, "candidates", return_value=[])
        candidates.start()
        self.addCleanup(candidates.stop)

    def run_service(self, cmd, **kwargs):
        self.calls.append(cmd)
        return self.rc, ""

    def tick(self, seconds):
        self.now += seconds

    def write(self, **fields):
        self.report.write_text(json.dumps(fields))

    def test_requires_a_new_report(self):
        def tick(seconds):
            self.tick(seconds)
            self.write(state="connected", connected_since=501, last_heard=501 if self.now < 508 else 508)
        self.worker.sleep = tick
        result = self.worker.update(500)
        self.assertEqual(self.now, 508)
        self.assertEqual(result["state"], "done")
        self.assertEqual(self.calls, [["systemctl", "restart", "heimdallr-bridge"]])
        self.assertEqual([step["state"] for step in result["steps"].values()], ["ok"] * 4)
        self.assertEqual(json.loads((self.root / "progress.json").read_text())["what"], "recovery")

    def test_unplugged(self):
        result = self.worker.update(500)
        self.assertEqual(result["state"], "failed")
        self.assertIn("Unplug", result["message"])

    def test_stale_status_cannot_claim_success(self):
        self.write(state="connected", connected_since=1, last_heard=300)
        self.assertEqual(self.worker.update(500)["state"], "failed")

    def test_restart_fails(self):
        self.rc = 1
        self.assertEqual(self.worker.update(500)["steps"]["restart"]["state"], "failed")

    def test_no_restart_on_stale_request_or_healthy_sensor(self):
        self.assertEqual(self.worker.update(1)["state"], "failed")
        self.write(state="connected", last_heard=499)
        self.assertEqual(self.worker.update(500)["state"], "nothing")
        self.assertFalse(self.calls)

    def test_lock_and_dispatch(self):
        path = self.root / "req"
        path.write_text('{"at":500,"what":"recovery"}')
        req = su.read_request(str(path))
        self.assertEqual(req["what"], "recovery")
        with patch.object(su.os, "geteuid", return_value=0, create=True), \
                patch.object(su, "read_request", return_value=req), \
                patch.object(su, "_lock", return_value=None) as lock, \
                patch.object(su.SensorRecovery, "update", return_value={"state":"done", "message":"ok"}) as start:
            self.assertEqual(su.main({}, from_request=True), 1)
            start.assert_not_called()
            lock.return_value = True
            self.assertEqual(su.main({}, from_request=True), 0)
            start.assert_called_once_with(500)

    def test_restart_respects_usb_reset_cooldown(self):
        path = str(self.root / "memory")
        first = serial_link.SensorMemory(path)
        first.answered("synthetic")
        first.did_reset("synthetic")
        second = serial_link.SensorMemory(path, clock=lambda: self.now).load()
        self.assertFalse(second.silent("synthetic", "usb"))
        self.tick(121)
        self.assertTrue(second.silent("synthetic", "usb"))
