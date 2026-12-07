"""Updating Ragnar from the tab with the Heimdallr patch kept.

Real git repositories in a temporary folder: Ragnar's upstream and its clone
(with the patch applied), and the Heimdallr repository and checkout.
systemctl, install.sh and Ragnar's post_update.sh are faked."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import selfupdate, updates  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_selfupdate import BASE_APP, HAS_GIT, git, write  # noqa: E402

SHA = "a" * 40


@unittest.skipUnless(HAS_GIT, "needs git")
class RagnarUpdateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.t = Path(self.tmp.name)
        # Ragnar upstream, and the Pi's clone of it.
        self.upstream = t / "ragnar-upstream"
        self.upstream.mkdir()
        git(self.upstream, "init", "-q", "-b", "main")
        git(self.upstream, "config", "core.autocrlf", "false")
        write(self.upstream / "app.py", BASE_APP)
        write(self.upstream / "requirements.txt", "flask\n")
        write(self.upstream / "scripts" / "post_update.sh", "#!/bin/bash\n")
        git(self.upstream, "add", "-A")
        git(self.upstream, "commit", "-qm", "ragnar 1")
        self.ragnar = t / "Ragnar"
        subprocess.run(["git", "-c", "core.autocrlf=false", "clone", "-q", str(self.upstream), str(self.ragnar)],
                       check=True, capture_output=True)
        git(self.ragnar, "config", "core.autocrlf", "false")
        self.head = git(self.ragnar, "rev-parse", "HEAD")
        self.old_patch = self.make_patch("0.1.0", "")
        self.new_patch = self.make_patch("0.2.0", "# v2\n")

        # The Heimdallr repository and the user's checkout of it.
        self.origin = t / "origin"
        self.origin.mkdir()
        git(self.origin, "init", "-q", "-b", "main")
        git(self.origin, "config", "core.autocrlf", "false")
        self.release(self.origin, "1.0.0", self.old_patch)
        git(self.origin, "add", "-A")
        git(self.origin, "commit", "-qm", "old")
        self.src = t / "heimdallr"
        subprocess.run(["git", "-c", "core.autocrlf=false", "clone", "-q", str(self.origin), str(self.src)],
                       check=True, capture_output=True)
        git(self.src, "config", "core.autocrlf", "false")
        self.release(self.origin, "1.1.0", self.new_patch)
        git(self.origin, "commit", "-qam", "new")

        self.home = t / "home"
        self.home.mkdir()
        write(self.home / "heimdallr-nodes.patch", self.old_patch)
        git(self.ragnar, "apply", str(self.home / "heimdallr-nodes.patch"))
        self.install = t / "opt" / "bridge"
        write(self.install / "heimdallr_bridge" / "__init__.py", '__version__ = "1.0.0"\n')
        self.source_file = t / "opt" / "source"
        write(self.source_file, str(self.src) + "\n")
        self.status_path = t / "update-status.json"
        self.manifest = {"schema": 1, "bridge": "1.0.0", "patch": "0.1.0", "firmware": "0.7.0", "ragnar_min": "0" * 40}
        self.calls = []
        self.ragnar_up = True
        self.now = [1000.0]

    def tearDown(self):
        self.tmp.cleanup()

    def make_patch(self, version, extra):
        write(self.ragnar / "heimdallr_view.py", "import json\n\nVERSION = '%s'\n" % version)
        write(self.ragnar / "app.py", BASE_APP + "import heimdallr_view\n" + extra)
        git(self.ragnar, "add", "-A")
        diff = git(self.ragnar, "diff", "--cached") + "\n"
        git(self.ragnar, "reset", "-q", "--hard")
        return diff

    def release(self, repo, bridge, patch):
        write(repo / "bridge" / "heimdallr_bridge" / "__init__.py", '__version__ = "%s"\n' % bridge)
        write(repo / "bridge" / "install.sh", "#!/bin/bash\n")
        write(repo / "ragnar" / "heimdallr-nodes.patch", patch)

    def upstream_commit(self, files):
        for name, text in files.items():
            write(self.upstream / name, text)
        git(self.upstream, "add", "-A")
        git(self.upstream, "commit", "-qm", "ragnar next")
        return git(self.upstream, "rev-parse", "HEAD")

    # -- fakes ---------------------------------------------------------------------

    def runner(self, cmd, cwd=None, timeout=120):
        self.calls.append(cmd)
        if cmd[0] == "systemctl" and cmd[1] == "show":
            up = self.ragnar_up or cmd[2] != "ragnar"
            return 0, "ActiveState=%s\nNRestarts=0" % ("active" if up else "failed")
        if cmd[0] == "systemctl":
            return 0, ""
        if cmd[0] == "bash" and cmd[1].endswith("post_update.sh"):
            return 0, "post-update done"
        if cmd[:2] == ["bash", "install.sh"]:
            dst = self.install / "heimdallr_bridge"
            shutil.rmtree(dst)
            shutil.copytree(Path(cwd) / "heimdallr_bridge", dst)
            return 0, "Installed."
        if cmd[0] == "cp":
            shutil.copyfile(cmd[1], cmd[2])
            return 0, ""
        env = None
        if cmd[0] == "env":
            env = dict(os.environ)
            while "=" in cmd[1]:
                k, v = cmd[1].split("=", 1)
                env[k] = v
                cmd = cmd[1:]
            cmd = cmd[1:]
        if cmd[0] == "git":
            cmd = cmd[:1] + ["-c", "core.autocrlf=false"] + cmd[1:]
        if env is not None:
            p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)
            return p.returncode, (p.stdout + p.stderr).strip()
        return selfupdate.run_cmd(cmd, cwd=cwd, timeout=timeout)

    def updater(self):
        def clock():
            self.now[0] += 1
            return self.now[0]
        return selfupdate.RagnarUpdater(
            {"ragnar_dir": str(self.ragnar)}, run=self.runner, status_path=str(self.status_path),
            source_file=str(self.source_file), install_dir=str(self.install), backup_dir=str(self.t / "rollback"),
            fetch=lambda url: json.dumps(self.manifest).encode(), clock=clock, sleep=lambda s: None,
            owner=lambda path: None, home=str(self.home))

    def view_version(self):
        return (self.ragnar / "heimdallr_view.py").read_text(encoding="utf-8").split("VERSION = '")[1][:5]

    def post_update_calls(self):
        return [c for c in self.calls if c[0] == "bash" and c[1].endswith("post_update.sh")]

    # -- the tests ------------------------------------------------------------------

    def test_updates_ragnar_and_keeps_the_patch(self):
        target = self.upstream_commit({"new.py": "print('new')\n"})
        st = self.updater().update(request_at=7)
        self.assertEqual(st["state"], "done", st["message"])
        self.assertEqual(st["what"], "ragnar")
        self.assertEqual({k: v["state"] for k, v in st["steps"].items()},
                         {"check": "ok", "download": "ok", "bridge": "skipped", "ragnar": "ok"})
        self.assertEqual(git(self.ragnar, "rev-parse", "HEAD"), target)
        self.assertTrue((self.ragnar / "new.py").exists())
        self.assertEqual(self.view_version(), "0.1.0", "the patch is back on")
        self.assertIn("import heimdallr_view", (self.ragnar / "app.py").read_text(encoding="utf-8"))
        self.assertEqual(git(self.ragnar, "diff", "--cached"), "", "Ragnar's index stays its own")
        self.assertEqual(self.post_update_calls()[0][2:], ["--repo", str(self.ragnar), "--no-restart"])
        self.assertIn(["systemctl", "restart", "ragnar"], self.calls)
        self.assertFalse(any(c[:2] == ["bash", "install.sh"] for c in self.calls))
        self.assertFalse(list(self.t.glob("Ragnar/.git/heimdallr-fit.index")), "the scratch index is removed")
        self.assertEqual((self.home / "heimdallr-nodes.patch").read_text(encoding="utf-8"), self.old_patch)

    def test_new_requirements_install_dependencies(self):
        self.upstream_commit({"requirements.txt": "flask\nrequests\n"})
        st = self.updater().update()
        self.assertEqual(st["state"], "done", st["message"])
        self.assertIn("requirements changed", st["steps"]["download"]["msg"])
        self.assertEqual(self.post_update_calls()[0][-1], "--deps")

    def test_already_up_to_date(self):
        st = self.updater().update()
        self.assertEqual(st["state"], "nothing")
        self.assertIn("Ragnar is up to date (%s on main). Ready" % self.head[:7], st["message"])
        self.assertFalse(any("systemctl" == c[0] for c in self.calls))

    def test_a_ragnar_the_patch_doesnt_fit_changes_nothing(self):
        self.upstream_commit({"app.py": BASE_APP + "print('upstream moved this line')\n"})
        st = self.updater().update()
        self.assertEqual(st["state"], "refused", st["message"])
        self.assertIn("changed code the Heimdallr patch 0.1.0 edits", st["message"])
        self.assertIn("Nothing was changed", st["message"])
        self.assertEqual(git(self.ragnar, "rev-parse", "HEAD"), self.head)
        self.assertEqual(self.view_version(), "0.1.0")
        self.assertFalse(any(c[0] == "systemctl" for c in self.calls))

    def test_installs_a_heimdallr_update_in_the_same_run(self):
        self.manifest.update(bridge="1.1.0", patch="0.2.0")
        target = self.upstream_commit({"new.py": "print('new')\n"})
        st = self.updater().update()
        self.assertEqual(st["state"], "done", st["message"])
        self.assertEqual(st["steps"]["bridge"]["state"], "ok")
        self.assertEqual(git(self.ragnar, "rev-parse", "HEAD"), target)
        self.assertEqual(self.view_version(), "0.2.0", "the new patch went on the new Ragnar")
        self.assertEqual((self.home / "heimdallr-nodes.patch").read_text(encoding="utf-8"), self.new_patch)
        self.assertEqual((self.home / "heimdallr-nodes.patch.prev").read_text(encoding="utf-8"), self.old_patch)
        self.assertIn("1.1.0", (self.install / "heimdallr_bridge" / "__init__.py").read_text(encoding="utf-8"))
        self.assertIn("patch 0.1.0 → 0.2.0", st["message"])

    def test_ragnar_that_doesnt_stay_up_is_rolled_back(self):
        self.manifest.update(patch="0.2.0", bridge="1.1.0")
        self.upstream_commit({"new.py": "print('new')\n"})
        self.ragnar_up = False
        st = self.updater().update()
        self.assertEqual(st["state"], "rolled_back", st["message"])
        self.assertIn("Ragnar %s and its patch were put back" % self.head[:7], st["message"])
        self.assertEqual(git(self.ragnar, "rev-parse", "HEAD"), self.head)
        self.assertEqual(self.view_version(), "0.1.0")
        self.assertEqual((self.home / "heimdallr-nodes.patch").read_text(encoding="utf-8"), self.old_patch)
        self.assertEqual(git(self.ragnar, "diff", "--cached"), "")
        self.assertEqual(self.calls.count(["systemctl", "restart", "ragnar"]), 2)

    def test_local_changes_the_update_doesnt_touch_are_kept(self):
        # Ragnar writes its own config and databases into its folder
        target = self.upstream_commit({"new.py": "print('new')\n"})
        write(self.ragnar / "requirements.txt", "flask\nmine\n")
        write(self.ragnar / "data" / "lan.db-shm", "runtime\n")
        r = updates.ragnar_readiness(str(self.ragnar), source_file=str(self.source_file), home=str(self.home),
                                     owner=lambda p: None)
        self.assertEqual((r["ok"], r["problems"]), (True, []))
        self.assertEqual(sorted(r["local"]), ["data/lan.db-shm", "requirements.txt"], "the patch's files don't count")
        st = self.updater().update()
        self.assertEqual(st["state"], "done", st["message"])
        self.assertIn("2 locally changed files kept", st["steps"]["check"]["msg"])
        self.assertEqual(git(self.ragnar, "rev-parse", "HEAD"), target)
        self.assertEqual((self.ragnar / "requirements.txt").read_text(encoding="utf-8"), "flask\nmine\n")
        self.assertEqual((self.ragnar / "data" / "lan.db-shm").read_text(encoding="utf-8"), "runtime\n")

    def test_local_changes_the_update_touches_are_refused(self):
        self.upstream_commit({"requirements.txt": "flask\nrequests\n", "notes.txt": "upstream\n"})
        write(self.ragnar / "requirements.txt", "flask\nmine\n")
        write(self.ragnar / "notes.txt", "my notes\n")
        write(self.ragnar / "other.txt", "untouched\n")
        st = self.updater().update()
        self.assertEqual(st["state"], "refused")
        self.assertIn("changes files that also changed in Ragnar's folder (notes.txt, requirements.txt)",
                      st["message"])
        self.assertNotIn("other.txt", st["message"])
        self.assertEqual(git(self.ragnar, "rev-parse", "HEAD"), self.head)
        self.assertEqual((self.ragnar / "requirements.txt").read_text(encoding="utf-8"), "flask\nmine\n")
        self.assertEqual(self.view_version(), "0.1.0", "the patch is still on")

    def test_local_commits_are_refused(self):
        self.upstream_commit({"new.py": "print('new')\n"})
        git(self.ragnar, "stash", "push", "-u", "-q", "-m", "test-tmp")
        write(self.ragnar / "mine.py", "x = 1\n")
        git(self.ragnar, "add", "mine.py")
        git(self.ragnar, "commit", "-qm", "mine")
        git(self.ragnar, "stash", "pop", "-q")
        st = self.updater().update()
        self.assertEqual(st["state"], "refused")
        self.assertIn("commits of its own", st["message"])

    @unittest.skipUnless(os.name == "posix", "needs file modes")
    def test_ragnars_chmod_r_755_is_not_a_change(self):
        # Ragnar's installer runs chmod -R 755 on its folder: mode-only changes on every file
        git(self.ragnar, "config", "core.fileMode", "true")
        for root, dirs, files in os.walk(self.ragnar):
            dirs[:] = [d for d in dirs if d != ".git"]
            for name in files:
                os.chmod(os.path.join(root, name), 0o755)
        self.assertTrue(git(self.ragnar, "status", "--porcelain"), "git itself sees mode changes")
        r = updates.ragnar_readiness(str(self.ragnar), source_file=str(self.source_file), home=str(self.home),
                                     owner=lambda p: None)
        self.assertEqual((r["ok"], r["problems"]), (True, []))
        target = self.upstream_commit({"new.py": "print('new')\n"})
        st = self.updater().update()
        self.assertEqual(st["state"], "done", st["message"])
        self.assertEqual(git(self.ragnar, "rev-parse", "HEAD"), target)

    def test_readiness_for_the_card(self):
        r = updates.ragnar_readiness(str(self.ragnar), source_file=str(self.source_file), home=str(self.home),
                                     owner=lambda p: None)
        self.assertEqual((r["ok"], r["problems"]), (True, []))
        (self.home / "heimdallr-nodes.patch").unlink()
        r = updates.ragnar_readiness(str(self.ragnar), home=str(self.home), owner=lambda p: None)
        self.assertIn("is missing", r["problems"][0])
        r = updates.ragnar_readiness(str(self.t / "nowhere"), home=str(self.home), owner=lambda p: None)
        self.assertIn("isn't a git checkout", r["problems"][0])


class UpstreamTest(unittest.TestCase):
    def out_for(self, url="https://github.com/example/Ragnar.git", branch="main", head=SHA):
        table = {"--abbrev-ref": branch, "remote.origin.url": url}

        def out(cmd):
            for key, val in table.items():
                if key in cmd:
                    return val
            return head if cmd[-2:] == ["rev-parse", "HEAD"] else None
        return out

    def test_states(self):
        ls = lambda url, br: "%s\trefs/heads/%s\n" % ("b" * 40, br)
        up = updates.ragnar_upstream("/r", rc=lambda c: 1, out=self.out_for(), ls_remote=ls)
        self.assertEqual((up["state"], up["latest"], up["branch"]), ("update", "b" * 40, "main"))
        up = updates.ragnar_upstream("/r", rc=lambda c: 0, out=self.out_for(), ls_remote=ls)
        self.assertEqual(up["state"], "ahead")
        up = updates.ragnar_upstream("/r", rc=lambda c: 1, out=self.out_for(head="b" * 40), ls_remote=ls)
        self.assertEqual(up["state"], "current")

    def test_unknown(self):
        calls = []
        ls = lambda url, br: calls.append(url) or ""
        up = updates.ragnar_upstream("/r", out=self.out_for(url="git@github.com:x/y.git"), ls_remote=ls)
        self.assertEqual(up["state"], "unknown")
        self.assertIn("https", up["error"])
        self.assertEqual(calls, [], "only https origins are asked")
        up = updates.ragnar_upstream("/r", out=self.out_for(), ls_remote=ls)
        self.assertEqual(up["state"], "unknown")
        up = updates.ragnar_upstream("/r", out=self.out_for(branch="HEAD"), ls_remote=ls)
        self.assertIn("isn't on a branch", up["error"])

    def test_check_and_describe(self):
        manifest = json.dumps({"schema": 1, "bridge": "9.0.0", "patch": "9.1.0", "firmware": "0.7.0",
                               "ragnar_min": "0" * 40}).encode()
        res = updates.check({"ragnar_dir": "/r"}, "0.7.0", now=1.0, fetcher=lambda u: manifest,
                            rc=lambda c: 0, out=lambda c: "abc1234",
                            ready=lambda d: {"ok": True, "problems": []},
                            fw_ready=lambda s, l: {"ok": True, "problems": []},
                            upstream=lambda d: {"branch": "main", "latest": "c" * 40, "state": "update", "error": None},
                            ragnar_ready=lambda d: {"ok": False, "problems": ["The Ragnar patch isn't applied"]})
        self.assertEqual(res["ragnar"]["state"], "update")
        self.assertEqual(res["ragnar"]["latest"], "c" * 40)
        self.assertEqual(res["ragnar_ready"], {"ok": False, "problems": ["The Ragnar patch isn't applied"]})
        text = "\n".join(updates.describe(res, "/r"))
        self.assertIn("UPDATE AVAILABLE", text)
        self.assertIn("--update-ragnar", text)
        self.assertIn("Ragnar updates from the tab: not possible right now", text)

    def test_patch_paths(self):
        text = "--- a/app.py\n+++ b/app.py\n--- /dev/null\n+++ b/heimdallr_view.py\n"
        self.assertEqual(updates.patch_paths(text), ["app.py", "heimdallr_view.py"])

    def test_request_and_unit(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.json")
            Path(p).write_text(json.dumps({"at": 3, "what": "ragnar"}))
            self.assertEqual(selfupdate.read_request(p)["what"], "ragnar")
        root = Path(__file__).resolve().parents[1]
        unit = (root / "systemd" / "heimdallr-update.service").read_text(encoding="utf-8")
        self.assertIn("--update-ragnar", unit)
        self.assertIn("TimeoutStartSec=40min", unit)


if __name__ == "__main__":
    unittest.main()
