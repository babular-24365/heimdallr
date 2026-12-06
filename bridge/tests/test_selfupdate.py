"""One-click updates: the README's steps with checks first and a way back.

Real git repositories in a temporary folder stand in for the Heimdallr
checkout (with an "origin" to pull from) and Ragnar's folder; systemctl and
install.sh are faked. No network, nothing outside the temporary folder."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import selfupdate  # noqa: E402

HAS_GIT = shutil.which("git") is not None
BASE_APP = "print('ragnar')\n"


def git(repo, *args):
    p = subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.autocrlf=false",
                        "-C", str(repo)] + list(args), capture_output=True, text=True)
    if p.returncode:
        raise AssertionError("git %s: %s%s" % (" ".join(args), p.stdout, p.stderr))
    return p.stdout.strip()


def write(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


@unittest.skipUnless(HAS_GIT, "needs git")
class SelfUpdateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        self.t = t
        # Ragnar's folder: one upstream commit; the patch goes on as working-tree changes.
        self.ragnar = t / "Ragnar"
        self.ragnar.mkdir()
        git(self.ragnar, "init", "-q", "-b", "main")
        git(self.ragnar, "config", "core.autocrlf", "false")
        write(self.ragnar / "app.py", BASE_APP)
        git(self.ragnar, "add", "-A")
        git(self.ragnar, "commit", "-qm", "ragnar")
        self.old_patch = self.make_patch("0.1.0", "")
        self.new_patch = self.make_patch("0.2.0", "# v2\n")

        # The Heimdallr repository ("origin") and the user's checkout of it.
        self.origin = t / "origin"
        self.origin.mkdir()
        git(self.origin, "init", "-q", "-b", "main")
        git(self.origin, "config", "core.autocrlf", "false")
        self.release(self.origin, "1.0.0", self.old_patch, "0.1.0")
        git(self.origin, "add", "-A")
        git(self.origin, "commit", "-qm", "old")
        self.src = t / "heimdallr"
        subprocess.run(["git", "-c", "core.autocrlf=false", "clone", "-q", str(self.origin), str(self.src)],
                       check=True, capture_output=True)
        git(self.src, "config", "core.autocrlf", "false")
        self.old_commit = git(self.src, "rev-parse", "HEAD")
        self.release(self.origin, "1.1.0", self.new_patch, "0.2.0")
        git(self.origin, "commit", "-qam", "new")

        # Installed: bridge 1.0.0 and patch 0.1.0 applied, with its copy in the home folder.
        self.home = t / "home"
        self.home.mkdir()
        write(self.home / "heimdallr-nodes.patch", self.old_patch)
        git(self.ragnar, "apply", str(self.home / "heimdallr-nodes.patch"))
        self.install = t / "opt" / "bridge"
        write(self.install / "heimdallr_bridge" / "__init__.py", '__version__ = "1.0.0"\n')
        self.source_file = t / "opt" / "source"
        write(self.source_file, str(self.src) + "\n")
        self.status_path = t / "update-status.json"

        self.manifest = {"schema": 1, "bridge": "1.1.0", "patch": "0.2.0", "firmware": "0.7.0", "ragnar_min": "0" * 40}
        self.calls = []
        self.install_fails = False
        self.ragnar_up = True
        self.now = [1000.0]

    def tearDown(self):
        self.tmp.cleanup()

    def make_patch(self, version, extra):
        """A patch like the real one: a new heimdallr_view.py and a changed app.py."""
        write(self.ragnar / "heimdallr_view.py", "import json\n\nVERSION = '%s'\n" % version)
        write(self.ragnar / "app.py", BASE_APP + "import heimdallr_view\n" + extra)
        git(self.ragnar, "add", "-A")
        diff = git(self.ragnar, "diff", "--cached") + "\n"
        git(self.ragnar, "reset", "-q", "--hard")
        return diff

    def release(self, repo, bridge, patch, patch_version):
        write(repo / "bridge" / "heimdallr_bridge" / "__init__.py", '__version__ = "%s"\n' % bridge)
        write(repo / "bridge" / "install.sh", "#!/bin/bash\n")
        write(repo / "ragnar" / "heimdallr-nodes.patch", patch)

    # -- fakes ---------------------------------------------------------------------

    def runner(self, cmd, cwd=None, timeout=120):
        self.calls.append(cmd)
        if cmd[0] == "systemctl" and cmd[1] == "show":
            up = self.ragnar_up or cmd[2] != "ragnar"
            return 0, "ActiveState=%s\nNRestarts=0" % ("active" if up else "failed")
        if cmd[0] == "systemctl":
            return 0, ""
        if cmd[:2] == ["bash", "install.sh"]:
            if self.install_fails:
                return 1, "self-test FAILED (1)"
            dst = self.install / "heimdallr_bridge"
            shutil.rmtree(dst)
            shutil.copytree(Path(cwd) / "heimdallr_bridge", dst)
            return 0, "Installed."
        if cmd[0] == "cp":
            shutil.copyfile(cmd[1], cmd[2])
            return 0, ""
        if cmd[0] == "git":
            cmd = cmd[:1] + ["-c", "core.autocrlf=false"] + cmd[1:]
        return selfupdate.run_cmd(cmd, cwd=cwd, timeout=timeout)

    def updater(self):
        def clock():
            self.now[0] += 1
            return self.now[0]
        return selfupdate.Updater(
            {"ragnar_dir": str(self.ragnar)}, run=self.runner, status_path=str(self.status_path),
            source_file=str(self.source_file), install_dir=str(self.install), backup_dir=str(self.t / "rollback"),
            fetch=lambda url: json.dumps(self.manifest).encode(), clock=clock, sleep=lambda s: None,
            owner=lambda path: None, home=str(self.home))

    def view_version(self):
        return (self.ragnar / "heimdallr_view.py").read_text(encoding="utf-8").split("VERSION = '")[1][:5]

    def installed_bridge(self):
        return (self.install / "heimdallr_bridge" / "__init__.py").read_text(encoding="utf-8")

    def assert_untouched(self):
        self.assertEqual(self.view_version(), "0.1.0")
        self.assertIn("1.0.0", self.installed_bridge())
        self.assertEqual(git(self.src, "rev-parse", "HEAD"), self.old_commit)
        self.assertEqual((self.home / "heimdallr-nodes.patch").read_text(encoding="utf-8"), self.old_patch)

    # -- the tests ------------------------------------------------------------------

    def test_updates_bridge_and_patch(self):
        st = self.updater().update(request_at=999)
        self.assertEqual(st["state"], "done", st)
        self.assertEqual(st["request_at"], 999)
        self.assertEqual({k: v["state"] for k, v in st["steps"].items()},
                         {"check": "ok", "download": "ok", "bridge": "ok", "patch": "ok"})
        self.assertEqual(self.view_version(), "0.2.0")
        self.assertIn("# v2", (self.ragnar / "app.py").read_text(encoding="utf-8"))
        self.assertIn("1.1.0", self.installed_bridge())
        self.assertEqual((self.home / "heimdallr-nodes.patch").read_text(encoding="utf-8"), self.new_patch,
                         "the home copy is the applied version, ready for the next swap")
        self.assertEqual((self.home / "heimdallr-nodes.patch.prev").read_text(encoding="utf-8"), self.old_patch)
        self.assertNotEqual(git(self.src, "rev-parse", "HEAD"), self.old_commit)
        self.assertIn(["systemctl", "restart", "ragnar"], self.calls)
        saved = json.loads(self.status_path.read_text(encoding="utf-8"))
        self.assertEqual(saved["state"], "done")
        self.assertEqual(git(self.ragnar, "diff", "--cached"), "", "Ragnar's index stays its own")

    def test_patch_only(self):
        write(self.install / "heimdallr_bridge" / "__init__.py", '__version__ = "1.1.0"\n')
        st = self.updater().update()
        self.assertEqual(st["state"], "done", st)
        self.assertEqual(st["steps"]["bridge"]["state"], "skipped")
        self.assertFalse(any(c[:2] == ["bash", "install.sh"] for c in self.calls))
        self.assertEqual(self.view_version(), "0.2.0")

    def test_nothing_to_do(self):
        self.manifest.update(bridge="1.0.0", patch="0.1.0")
        st = self.updater().update()
        self.assertEqual(st["state"], "nothing")
        self.assertFalse(any(c[0] == "git" and "pull" in c for c in self.calls))
        self.assert_untouched()

    def test_refuses_a_checkout_with_local_changes(self):
        write(self.src / "bridge" / "install.sh", "#!/bin/bash\necho mine\n")
        st = self.updater().update()
        self.assertEqual(st["state"], "refused")
        self.assertIn("local changes", st["message"])
        self.assertEqual(st["steps"]["download"]["state"], "skipped")
        self.assertEqual(self.view_version(), "0.1.0")
        self.assertIn("1.0.0", self.installed_bridge())

    def test_refuses_a_checkout_on_another_branch(self):
        git(self.src, "checkout", "-q", "-b", "mine")
        st = self.updater().update()
        self.assertEqual(st["state"], "refused")
        self.assertIn("not main", st["message"])

    def test_refuses_when_the_home_patch_isnt_what_is_applied(self):
        write(self.home / "heimdallr-nodes.patch", self.new_patch)
        st = self.updater().update()
        self.assertEqual(st["state"], "refused")
        self.assertIn("doesn't come off cleanly", st["message"])
        self.assertIn("1.0.0", self.installed_bridge())
        self.assertEqual(git(self.src, "rev-parse", "HEAD"), self.old_commit)

    def test_refuses_without_a_git_checkout(self):
        os.remove(self.source_file)
        st = self.updater().update()
        self.assertEqual(st["state"], "refused")
        self.assertIn("install.sh once", st["message"])

    def test_new_patch_that_doesnt_fit_ragnar_changes_nothing(self):
        # Ragnar moved on: its app.py no longer matches what the new patch expects.
        write(self.ragnar / "app.py", "print('ragnar 2')\nimport heimdallr_view\n")
        git(self.ragnar, "add", "app.py")
        git(self.ragnar, "commit", "-qm", "ragnar moved")
        git(self.ragnar, "checkout", "--", ".")
        st = self.updater().update()
        self.assertIn(st["state"], ("refused", "failed"), st)
        self.assertEqual(git(self.src, "rev-parse", "HEAD"), self.old_commit, "the checkout went back")
        self.assertIn("1.0.0", self.installed_bridge())

    def test_new_patch_made_for_another_ragnar_is_caught_before_anything_changes(self):
        # The old patch comes off fine, but the new one expects different Ragnar code.
        other = self.new_patch.replace(" print('ragnar')", " print('another ragnar')")
        self.assertNotEqual(other, self.new_patch)
        write(self.origin / "ragnar" / "heimdallr-nodes.patch", other)
        git(self.origin, "commit", "-qam", "patch for another ragnar")
        st = self.updater().update()
        self.assertEqual(st["state"], "failed", st)
        self.assertIn("doesn't fit this Ragnar", st["message"])
        self.assertEqual(st["steps"]["download"]["state"], "failed")
        self.assert_untouched()

    def test_downloaded_versions_must_match_release_json(self):
        self.manifest["bridge"] = "1.2.0"
        st = self.updater().update()
        self.assertEqual(st["state"], "failed")
        self.assertIn("not 1.2.0", st["message"])
        self.assert_untouched()

    def test_failed_install_puts_the_old_bridge_back(self):
        self.install_fails = True
        st = self.updater().update()
        self.assertEqual(st["state"], "rolled_back", st)
        self.assertIn("self-test FAILED", st["message"])
        self.assertEqual(st["steps"]["patch"]["state"], "skipped")
        self.assert_untouched()
        self.assertIn(["systemctl", "restart", "heimdallr-bridge"], self.calls)

    def test_ragnar_that_wont_start_gets_the_old_patch_back(self):
        self.ragnar_up = False
        st = self.updater().update()
        self.assertEqual(st["state"], "rolled_back", st)
        self.assertIn("journalctl -u ragnar", st["message"])
        self.assertEqual(self.view_version(), "0.1.0")
        self.assertNotIn("# v2", (self.ragnar / "app.py").read_text(encoding="utf-8"))
        self.assertEqual((self.home / "heimdallr-nodes.patch").read_text(encoding="utf-8"), self.old_patch)
        self.assertIn("1.1.0", self.installed_bridge(), "the new bridge stays: it works with the old patch")
        self.assertEqual(sum(1 for c in self.calls if c == ["systemctl", "restart", "ragnar"]), 2)

    def test_patch_that_doesnt_compile_is_taken_off_before_any_restart(self):
        bad = self.make_patch("0.2.0", "def broken(:\n")
        git(self.ragnar, "apply", str(self.home / "heimdallr-nodes.patch"))   # make_patch reset it
        write(self.origin / "ragnar" / "heimdallr-nodes.patch", bad)
        git(self.origin, "commit", "-qam", "broken")
        st = self.updater().update()
        self.assertEqual(st["state"], "rolled_back", st)
        self.assertIn("didn't compile", st["message"])
        self.assertEqual(self.view_version(), "0.1.0")
        self.assertNotIn(["systemctl", "restart", "ragnar"], self.calls)

    # -- readiness: what the card says before anyone presses Update ------------------

    def ready(self):
        from heimdallr_bridge import updates
        return updates.readiness(str(self.ragnar), source_file=str(self.source_file), run=lambda cmd: self.runner(cmd),
                                 home=str(self.home), owner=lambda p: None)

    def test_ready_when_everything_is_in_place(self):
        r = self.ready()
        self.assertEqual(r["problems"], [])
        self.assertTrue(r["ok"])
        self.assertEqual(r["src"], str(self.src))
        self.assertEqual(r["patch_file"], str(self.home / "heimdallr-nodes.patch"))

    def test_ready_lists_every_problem(self):
        git(self.src, "checkout", "-q", "-b", "mine")
        write(self.src / "bridge" / "install.sh", "#!/bin/bash\necho mine\n")
        write(self.home / "heimdallr-nodes.patch", self.new_patch)
        r = self.ready()
        self.assertFalse(r["ok"])
        text = "\n".join(r["problems"])
        self.assertIn("not main", text)
        self.assertIn("local changes", text)
        self.assertIn("doesn't come off cleanly", text)
        self.assertEqual(len(r["problems"]), 3)

    def test_ready_needs_the_patch_and_its_copy(self):
        os.remove(self.home / "heimdallr-nodes.patch")
        self.assertIn("is missing", self.ready()["problems"][0])
        subprocess.run(["git", "-C", str(self.ragnar), "checkout", "-q", "--", "."], check=True)   # patch off
        os.remove(self.ragnar / "heimdallr_view.py")
        self.assertIn("isn't applied", self.ready()["problems"][0])

    def test_ready_without_install_sh_record(self):
        os.remove(self.source_file)
        r = self.ready()
        self.assertFalse(r["ok"])
        self.assertIn("install.sh once", r["problems"][0])

    def test_up_to_date_run_says_whether_the_button_would_work(self):
        self.manifest.update(bridge="1.0.0", patch="0.1.0")
        st = self.updater().update()
        self.assertEqual(st["state"], "nothing")
        self.assertIn("Ready for one-click updates", st["message"])
        self.assertTrue(st["ready"]["ok"])
        write(self.src / "bridge" / "install.sh", "#!/bin/bash\necho mine\n")
        st = self.updater().update()
        self.assertEqual(st["state"], "nothing")
        self.assertIn("aren't possible right now", st["message"])
        self.assertIn("local changes", st["message"])
        self.assertFalse(st["ready"]["ok"])

    def test_the_update_check_carries_readiness(self):
        from heimdallr_bridge import updates
        r = updates.check({"ragnar_dir": str(self.ragnar)}, "0.7.0", now=1000,
                          fetcher=lambda url: json.dumps(self.manifest).encode(),
                          rc=lambda c: 0, out=lambda c: "abc1234", ready=lambda rd: self.ready())
        self.assertEqual(r["ready"], {"ok": True, "problems": []})
        text = "\n".join(updates.describe(r, str(self.ragnar), now=1000))
        self.assertIn("One-click updates: ready", text)
        broken = updates.check({"ragnar_dir": str(self.ragnar)}, "0.7.0", now=1000,
                               fetcher=lambda url: json.dumps(self.manifest).encode(), rc=lambda c: 0,
                               out=lambda c: "abc1234", ready=lambda rd: 1 / 0)
        self.assertFalse(broken["ready"]["ok"], "a broken readiness check never breaks the version check")
        self.assertTrue(broken["ok"])

    def test_unexpected_errors_never_leave_it_running(self):
        u = self.updater()
        u.check = lambda: (_ for _ in ()).throw(RuntimeError("disk full"))
        st = u.update()
        self.assertEqual(st["state"], "failed")
        self.assertIn("disk full", st["message"])
        self.assertIsNotNone(st["finished"])


class RequestTest(unittest.TestCase):
    def test_take_request(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "update-request.json")
            self.assertEqual(selfupdate.take_request(p), (False, None))
            Path(p).write_text(json.dumps({"at": 1234}))
            self.assertEqual(selfupdate.take_request(p), (True, 1234))
            self.assertFalse(os.path.exists(p), "removed, so the path unit doesn't start it again")
            Path(p).write_text("garbage")
            self.assertEqual(selfupdate.take_request(p), (True, None))

    def test_units_and_installer(self):
        root = Path(__file__).resolve().parents[1]
        path = (root / "systemd" / "heimdallr-update.path").read_text(encoding="utf-8")
        self.assertIn("PathExists=%s" % selfupdate.REQUEST_PATH, path)
        unit = (root / "systemd" / "heimdallr-update.service").read_text(encoding="utf-8")
        self.assertIn("--update --from-request", unit)
        self.assertIn("Type=oneshot", unit)
        self.assertNotIn("[Install]", unit, "never started at boot: only by the path unit")
        install = (root / "install.sh").read_text(encoding="utf-8")
        self.assertIn('echo "$src" > "$PREFIX/source"', install)
        self.assertIn("enable --now heimdallr-update.path", install)


if __name__ == "__main__":
    unittest.main()
