"""Run the installer against disposable Git files. No sudo, downloads or services."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import install_heimdallr as setup


class FirstInstallTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.folder = self.root / "custom Ragnar"
        self.folder.mkdir()
        self.home = self.root / "home"
        self.home.mkdir()
        self.saved = self.home / setup.PATCH
        self.view = self.folder / "heimdallr_view.py"
        self.src = self.root / "source"
        (self.src / "ragnar").mkdir(parents=True)
        (self.src / "ragnar" / setup.PATCH).write_bytes(
            b"diff --git a/heimdallr_view.py b/heimdallr_view.py\nnew file mode 100644\n"
            b"--- /dev/null\n+++ b/heimdallr_view.py\n@@ -0,0 +1 @@\n+ok = True\n")
        (self.src / "release.json").write_text(json.dumps(dict(bridge="1", patch="2", ragnar_min="abc")))
        self.calls = []
        self.fail_restart = False
        self.real = setup.run
        for mock in (patch.object(setup, "ROOT", self.src), patch.object(setup, "STATUS", self.root/"status"),
                     patch.object(setup, "run", self.fake), patch.object(setup.time, "sleep")):
            mock.start()
            self.addCleanup(mock.stop)

    def fake(self, *args, **kwargs):
        self.calls.append(args)
        if args[0] == "git" and "apply" in args:
            return self.real(*args, **kwargs)
        if args[:3] == ("sudo", "systemctl", "restart") and self.fail_restart:
            self.fail_restart = False
            raise RuntimeError("restart failed")
        return subprocess.CompletedProcess(args, 0, stdout="main" if "rev-parse" in args else "")

    def test_install_and_repeat_without_sensor(self):
        setup.install(self.folder, self.home)
        self.assertTrue(self.view.exists())
        self.assertTrue(self.saved.exists())
        self.calls.clear()
        setup.install(self.folder, self.home)
        self.assertFalse(any(cmd[0] == "sudo" for cmd in self.calls))

    def test_rollback_only_our_patch(self):
        other = self.folder / "other"
        other.write_text("keep")
        self.fail_restart = True
        with self.assertRaisesRegex(RuntimeError, "restart failed"):
            setup.install(self.folder, self.home)
        self.assertFalse(self.view.exists())
        self.assertTrue(self.saved.exists())
        self.assertEqual(other.read_text(), "keep")

    def test_saved_copy_protected(self):
        self.saved.write_text("old")
        with self.assertRaises(RuntimeError):
            setup.install(self.folder, self.home)
        self.assertEqual(self.saved.read_text(), "old")
        self.assertFalse(any(cmd[0] == "sudo" for cmd in self.calls))

    def test_incompatible_patch_stops_before_sudo(self):
        (self.src / "ragnar" / setup.PATCH).write_text("not a patch")
        with self.assertRaises(RuntimeError):
            setup.install(self.folder, self.home)
        self.assertFalse(any(cmd[0] == "sudo" for cmd in self.calls))
