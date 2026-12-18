"""One-click update of the bridge and the Ragnar patch, of the sensor's firmware,
and of Ragnar itself with the patch kept.

    sudo python3 -m heimdallr_bridge --update            # the software card's Update button
    sudo python3 -m heimdallr_bridge --update-firmware   # the firmware card's Update button
    sudo python3 -m heimdallr_bridge --update-ragnar     # the Ragnar card's Update button

It does what the README's "Updating Heimdallr" steps 1 and 2 say, with every
check done before anything changes and a way back if a step fails:

1. **Check.** Read the latest versions (release.json). Your Heimdallr checkout
   (the folder install.sh was run from, saved in /opt/heimdallr/source) must be
   a git checkout of main with no local changes, and the patch applied now must
   come off cleanly with ``~/heimdallr-nodes.patch``. Any "no" stops here,
   with nothing changed, and the card keeps showing the commands to run by hand.
2. **Download.** ``git pull --ff-only`` in the checkout, as its owner. The new
   code must be the versions release.json names, and the new patch must fit
   this Ragnar (checked against Ragnar's own files, the git index). If not, the
   checkout goes back to where it was.
3. **Bridge.** A copy of the installed bridge is kept, then the new install.sh
   runs (it self-tests and restarts the bridge). If that fails, the copy goes
   back and the bridge restarts on it.
4. **Patch.** The old patch comes off and the new one goes on, as the Ragnar
   folder's owner; the changed Python files must compile, then Ragnar restarts
   and must stay up. If anything fails, the old patch goes back on and Ragnar
   restarts again. A failed patch step keeps the new bridge, which works with
   the old patch.

The firmware update (``FirmwareUpdater``) flashes the sensor from the Pi with
esptool (install.sh puts a pinned copy in /opt/heimdallr/esptool):

1. **Check.** release.json names a newer firmware and its checksum, the sensor
   is connected and is a XIAO ESP32-C5, and esptool is installed.
2. **Download.** The release's app image (the file the web flasher writes), at
   most 1 MB. Its SHA-256 must match release.json, and it must be a Heimdallr
   image for the ESP32-C5 with the version release.json names.
3. **Backup.** The bridge stops (it holds the serial port, so nothing is
   watched until step 5 ends), and the sensor's app partition is read back as
   it is now: that copy, checked like the download, is what goes back if the
   new firmware doesn't come up.
4. **Flash.** Only the app partition (0x10000) is written, so the bootloader,
   the partition table and the sensor's settings stay. esptool checks what it
   wrote.
5. **Verify.** The bridge starts again and must see the sensor answer with the
   new version within 2 minutes. If it doesn't, the old firmware is written
   back. The pause is logged as a low finding, so a gap in watching is never
   silent.

The Ragnar update (``RagnarUpdater``) does the README's "When updating the
Ragnar service" steps. Ragnar's own Update button sets local changes aside and
puts them back, which drops the patch (and the Heimdallr tab with it) whenever
Ragnar changed the lines it edits; this checks that first:

1. **Check.** ``git fetch`` in Ragnar's folder (as its owner) for the newest
   commit on its branch, which must come after this one. The patch must be
   applied, come off cleanly with ``~/heimdallr-nodes.patch``, and be the only
   change in the folder. If Heimdallr itself has an update, the software
   card's checks must pass too, because it's installed in the same run.
2. **Download.** When a newer Heimdallr release is out, ``git pull`` in the
   Heimdallr checkout (as in the software update). Then the patch to put back
   (the new one, or the applied one) must fit the new Ragnar, checked against
   its files in a scratch index: if it doesn't, nothing changes, and the card
   says to wait for a Heimdallr patch that fits.
3. **Bridge.** As in the software update, when the bridge is behind.
4. **Ragnar.** The patch comes off, Ragnar fast-forwards to the new commit,
   the patch goes back on and its Python must compile; then Ragnar's own
   ``scripts/post_update.sh --no-restart`` runs (with ``--deps`` when
   requirements.txt changed), and Ragnar restarts and must stay up. If it
   doesn't, the old commit and the old patch go back and Ragnar restarts
   again. Python packages post_update.sh upgraded stay upgraded.

The tab writes /var/lib/heimdallr/update-request.json ({"at", "what"});
heimdallr-update.path sees it and starts heimdallr-update.service, which runs
this as root, outside the bridge's sandbox (it has to write /opt/heimdallr and
Ragnar's folder, restart both services and open the sensor's serial port).
Progress goes to /var/lib/heimdallr/update-status.json.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from . import firmware, serial_link, updates

REQUEST_PATH = "/var/lib/heimdallr/update-request.json"
STATUS_PATH = "/var/lib/heimdallr/update-status.json"
SOURCE_FILE = updates.SOURCE_FILE
INSTALL_DIR = "/opt/heimdallr/bridge"
BACKUP_DIR = "/var/lib/heimdallr/rollback"
LOCK_PATH = "/run/lock/heimdallr-update.lock"
PATCH_NAME = updates.PATCH_NAME
RAGNAR_UP_S = 90            # Ragnar must be active within this long after a restart ...
RAGNAR_STEADY_S = 15        # ... and still active, without restarting, this long after that
BRIDGE_UP_S = 30
STEPS = ("check", "download", "bridge", "patch")
FW_STEPS = ("check", "download", "backup", "flash", "verify")
RAGNAR_STEPS = ("check", "download", "bridge", "ragnar")
POST_UPDATE_TIMEOUT_S = 25 * 60      # Ragnar's post_update.sh may apt-get and pip install on a Pi
FIRMWARE_DIR = "/var/lib/heimdallr/firmware"
SENSOR_UP_S = 120           # after flashing, the bridge must see the sensor with the new version this soon
ESPTOOL_TIMEOUT_S = 300

_VER_RE = re.compile(r'^__version__ = "([^"]+)"', re.MULTILINE)
_PATCH_VER_RE = re.compile(r"^\+VERSION = '([^']+)'", re.MULTILINE)
_PATCH_PY_RE = re.compile(r"^\+\+\+ b/(\S+\.py)$", re.MULTILINE)

Result = Tuple[int, str]                      # return code, combined output
Runner = Callable[..., Result]


class Stop(Exception):
    """A step said no. ``state`` is what the whole update ends as."""

    def __init__(self, msg: str, state: str = "failed") -> None:
        super().__init__(msg)
        self.state = state


def run_cmd(cmd: Sequence[str], cwd: Optional[str] = None, timeout: float = 120) -> Result:
    try:
        p = subprocess.run(list(cmd), cwd=cwd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "timed out after %d s" % timeout
    except OSError as exc:
        return 127, str(exc)
    return p.returncode, ((p.stdout or "") + (p.stderr or "")).strip()


owner_of = updates.owner_of


def _tail(text: str, n: int = 6) -> str:
    lines = [l for l in (text or "").splitlines() if l.strip()]
    return "\n".join(lines[-n:])[-600:]


class Updater:
    def __init__(self, cfg: dict, run: Runner = run_cmd, status_path: Optional[str] = STATUS_PATH,
                 source_file: str = SOURCE_FILE, install_dir: str = INSTALL_DIR, backup_dir: str = BACKUP_DIR,
                 fetch: Callable[[str], bytes] = updates.fetch, clock: Callable[[], float] = time.time,
                 sleep: Callable[[float], None] = time.sleep, owner: Callable[[str], Optional[Tuple[str, str]]] = owner_of,
                 echo: Callable[[str], None] = lambda s: None, home: Optional[str] = None) -> None:
        self.cfg = cfg
        self._run = run
        self.status_path = status_path
        self.source_file = source_file
        self.install_dir = install_dir
        self.backup_dir = backup_dir
        self.fetch = fetch
        self.clock = clock
        self.sleep = sleep
        self.owner = owner
        self.echo = echo
        self.home = home                      # where heimdallr-nodes.patch lives; default: the checkout owner's home
        self.ragnar_dir = cfg.get("ragnar_dir") or ""
        self.status: Dict[str, object] = {}

    # -- plumbing ----------------------------------------------------------------

    def run(self, cmd: Sequence[str], cwd: Optional[str] = None, as_owner_of: Optional[str] = None,
            timeout: float = 120) -> Result:
        """Run a command, as the owner of ``as_owner_of`` when that isn't us
        (git in the user's checkout and Ragnar's folder keeps their files theirs)."""
        cmd = list(cmd)
        who = self.owner(as_owner_of) if as_owner_of else None
        if who:
            cmd = ["runuser", "-u", who[0], "--", "env", "HOME=" + who[1]] + cmd
        return self._run(cmd, cwd=cwd, timeout=timeout)

    def git(self, repo: str, *args: str, timeout: float = 120) -> Result:
        # core.fileMode=false: Ragnar's installer runs chmod -R 755 on its folder, so
        # most files differ from git in mode only; that isn't a change worth keeping
        return self.run(["git", "-c", "core.fileMode=false", "-C", repo] + list(args),
                        as_owner_of=repo, timeout=timeout)

    def save(self) -> None:
        if self.status_path:
            updates.save(self.status_path, self.status)

    def step(self, name: str, state: str, msg: str = "") -> None:
        steps = self.status.setdefault("steps", {})
        steps[name] = {"state": state, "msg": msg, "ts": round(self.clock())}
        self.echo("%-9s %-8s %s" % (name, state, msg))
        self.save()

    # -- the steps ---------------------------------------------------------------

    def readiness(self, need_patch: bool = True) -> dict:
        return updates.readiness(self.ragnar_dir, source_file=self.source_file,
                                 run=lambda cmd: self.run(cmd), home=self.home, owner=self.owner,
                                 need_patch=need_patch)

    def check(self) -> dict:
        try:
            latest = updates.parse_manifest(self.fetch(updates.MANIFEST_URL))
        except ValueError as exc:
            raise Stop(str(exc))
        except Exception as exc:
            raise Stop("couldn't reach GitHub: %s" % (getattr(exc, "reason", None) or exc))
        installed = {"bridge": self.installed_bridge(), "patch": updates.patch_version(self.ragnar_dir)}
        want_bridge = updates.compare(installed["bridge"], latest["bridge"]) == "update"
        want_patch = updates.compare(installed["patch"], latest["patch"]) == "update"
        self.status.update(installed=installed, latest={k: latest[k] for k in ("bridge", "patch")})
        ready = self.readiness(need_patch=want_patch or not (want_bridge or want_patch))
        self.status["ready"] = {"ok": ready["ok"], "problems": ready["problems"]}
        if not (want_bridge or want_patch):
            raise Stop("Already up to date: bridge %s, patch %s.%s" % (
                installed["bridge"], installed["patch"],
                " Ready for one-click updates." if ready["ok"] else
                " One-click updates aren't possible right now: " + "; ".join(ready["problems"])), "nothing")
        if not ready["ok"]:
            raise Stop("; ".join(ready["problems"]), "refused")
        src, old_patch = ready["src"], ready["patch_file"]
        return {"src": src, "old_patch": old_patch, "installed": installed, "latest": latest,
                "want_bridge": want_bridge, "want_patch": want_patch}

    def installed_bridge(self) -> Optional[str]:
        try:
            text = Path(self.install_dir, "heimdallr_bridge", "__init__.py").read_text(encoding="utf-8")
        except OSError:
            return None
        m = _VER_RE.search(text)
        return m.group(1) if m else None

    def pull_checkout(self, plan: dict) -> None:
        """git pull in the Heimdallr checkout; the new code must be what release.json names."""
        src = plan["src"]
        code, old = self.git(src, "rev-parse", "HEAD")
        if code:
            raise Stop("git rev-parse failed in %s: %s" % (src, _tail(old, 2)))
        plan["old_commit"] = old.strip()
        code, out = self.git(src, "pull", "--ff-only", "origin", "main", timeout=300)
        if code:
            raise Stop("git pull failed in %s: %s" % (src, _tail(out, 3)))
        got = self.tree_versions(src)
        parts = ("bridge",) if plan.get("patch_channel") else ("bridge", "patch")
        for part in parts:
            if got[part] != plan["latest"][part]:
                self.git(src, "reset", "--keep", plan["old_commit"])
                raise Stop("The downloaded %s is %s, not %s as release.json says: try again in a few "
                           "minutes" % (part, got[part], plan["latest"][part]))

    def download(self, plan: dict) -> None:
        src = plan["src"]
        self.pull_checkout(plan)
        try:
            new_patch = os.path.join(src, "ragnar", PATCH_NAME)
            if plan["want_patch"]:
                # Against Ragnar's own files (the git index), so the patch applied now doesn't get in the way.
                code, out = self.git(self.ragnar_dir, "apply", "--cached", "--check", new_patch)
                if code:
                    raise Stop("The new patch doesn't fit this Ragnar (%s): nothing was changed. Check the "
                               "README's compatibility row. %s" % (self.ragnar_commit(), _tail(out, 2)))
            plan["new_patch"] = new_patch
        except Stop:
            self.git(src, "reset", "--keep", plan["old_commit"])
            raise

    def tree_versions(self, src: str) -> Dict[str, Optional[str]]:
        out: Dict[str, Optional[str]] = {"bridge": None, "patch": None}
        try:
            m = _VER_RE.search(Path(src, "bridge", "heimdallr_bridge", "__init__.py").read_text(encoding="utf-8"))
            out["bridge"] = m.group(1) if m else None
            m = _PATCH_VER_RE.search(Path(src, "ragnar", PATCH_NAME).read_text(encoding="utf-8"))
            out["patch"] = m.group(1) if m else None
        except OSError:
            pass
        return out

    def ragnar_commit(self) -> str:
        code, out = self.git(self.ragnar_dir, "rev-parse", "--short", "HEAD")
        return out.strip() if code == 0 else "?"

    def active(self, unit: str) -> Tuple[bool, str]:
        code, out = self.run(["systemctl", "show", unit, "-p", "ActiveState", "-p", "NRestarts"])
        props = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
        return code == 0 and props.get("ActiveState") == "active", props.get("NRestarts", "")

    def bridge(self, plan: dict) -> None:
        if not plan["want_bridge"]:
            self.step("bridge", "skipped", "bridge %s is already the latest" % plan["installed"]["bridge"])
            return
        self.step("bridge", "running", "installing bridge %s" % plan["latest"]["bridge"])
        backup = os.path.join(self.backup_dir, "heimdallr_bridge")
        installed = os.path.join(self.install_dir, "heimdallr_bridge")
        shutil.rmtree(backup, ignore_errors=True)
        os.makedirs(self.backup_dir, exist_ok=True)
        shutil.copytree(installed, backup, ignore=shutil.ignore_patterns("__pycache__"))
        code, out = self.run(["bash", "install.sh"], cwd=os.path.join(plan["src"], "bridge"), timeout=600)
        ok = code == 0
        if ok:
            ok = self.wait_active("heimdallr-bridge", BRIDGE_UP_S, 5)
            out = out if ok else "the bridge didn't stay running after the install"
        if not ok:
            shutil.rmtree(installed, ignore_errors=True)
            shutil.copytree(backup, installed)
            self.run(["systemctl", "restart", "heimdallr-bridge"])
            self.git(plan["src"], "reset", "--keep", plan["old_commit"])
            raise Stop("install.sh failed, so bridge %s was put back: %s" % (plan["installed"]["bridge"],
                                                                            _tail(out, 3)), "rolled_back")
        self.step("bridge", "ok", "bridge %s installed and running" % plan["latest"]["bridge"])

    def wait_active(self, unit: str, up_s: float, steady_s: float) -> bool:
        end = self.clock() + up_s
        while True:
            up, restarts = self.active(unit)
            if up:
                break
            if self.clock() >= end:
                return False
            self.sleep(2)
        self.sleep(steady_s)
        up2, restarts2 = self.active(unit)
        return up2 and restarts2 == restarts

    def compiles(self, patch_text: str) -> Tuple[bool, str]:
        files = [os.path.join(self.ragnar_dir, f) for f in _PATCH_PY_RE.findall(patch_text)]
        files = [f for f in files if os.path.isfile(f)]
        if not files:
            return True, ""
        # compile() without writing .pyc files into Ragnar's folder
        code, out = self.run([sys.executable, "-c",
                              "import sys\nfor f in sys.argv[1:]:\n    compile(open(f, encoding='utf-8').read(), f, 'exec')",
                              ] + files)
        return code == 0, out

    def patch(self, plan: dict) -> None:
        if not plan["want_patch"]:
            self.step("patch", "skipped", "patch %s is already the latest" % plan["installed"]["patch"])
            return
        old, new, rd = plan["old_patch"], plan["new_patch"], self.ragnar_dir
        self.step("patch", "running", "swapping patch %s for %s and restarting Ragnar"
                  % (plan["installed"]["patch"], plan["latest"]["patch"]))
        code, out = self.git(rd, "apply", "-R", old)
        if code:
            raise Stop("Taking the old patch off failed, and git changed nothing: %s" % _tail(out, 2), "rolled_back")
        code, out = self.git(rd, "apply", new)
        if code:
            self.git(rd, "apply", old)
            raise Stop("The new patch didn't go on, so the old one was put back: %s" % _tail(out, 2), "rolled_back")
        ok, out = self.compiles(Path(new).read_text(encoding="utf-8"))
        if not ok:
            self.git(rd, "apply", "-R", new)
            self.git(rd, "apply", old)
            raise Stop("The patched Python didn't compile, so the old patch was put back: %s" % _tail(out, 2),
                       "rolled_back")
        prev = old + ".prev"
        self.copy_as_owner(old, prev)
        self.copy_as_owner(new, old)
        self.run(["systemctl", "restart", "ragnar"], timeout=180)
        if self.wait_active("ragnar", RAGNAR_UP_S, RAGNAR_STEADY_S):
            self.step("patch", "ok", "patch %s applied; Ragnar restarted" % plan["latest"]["patch"])
            return
        self.git(rd, "apply", "-R", new)
        self.git(rd, "apply", prev)
        self.copy_as_owner(prev, old)
        self.run(["systemctl", "restart", "ragnar"], timeout=180)
        raise Stop("Ragnar didn't stay up with patch %s, so patch %s was put back and Ragnar restarted. "
                   "Check: journalctl -u ragnar -n 50" % (plan["latest"]["patch"], plan["installed"]["patch"]),
                   "rolled_back")

    def copy_as_owner(self, src: str, dst: str) -> None:
        """Copy a patch file into the user's home, keeping it theirs."""
        code, out = self.run(["cp", src, dst], as_owner_of=os.path.dirname(dst) or ".")
        if code:
            shutil.copyfile(src, dst)

    # -- the whole update --------------------------------------------------------

    def update(self, request_at: Optional[float] = None) -> dict:
        self.status = {"started": round(self.clock()), "request_at": request_at, "state": "running",
                       "finished": None, "message": "", "steps": {}}
        for name in STEPS:
            self.status["steps"][name] = {"state": "waiting", "msg": "", "ts": None}
        self.save()
        current = "check"
        try:
            self.step("check", "running", "checking versions, your checkout and the applied patch")
            plan = self.check()
            self.step("check", "ok", "bridge %s → %s, patch %s → %s" % (
                plan["installed"]["bridge"], plan["latest"]["bridge"] if plan["want_bridge"] else "(same)",
                plan["installed"]["patch"], plan["latest"]["patch"] if plan["want_patch"] else "(same)"))
            current = "download"
            self.step("download", "running", "git pull in %s" % plan["src"])
            self.download(plan)
            self.step("download", "ok", "got bridge %s and patch %s" % (plan["latest"]["bridge"], plan["latest"]["patch"]))
            current = "bridge"
            self.bridge(plan)
            current = "patch"
            self.patch(plan)
            self.status.update(state="done", message="Updated: bridge %s, patch %s." % (
                plan["latest"]["bridge"] if plan["want_bridge"] else plan["installed"]["bridge"],
                plan["latest"]["patch"] if plan["want_patch"] else plan["installed"]["patch"]))
        except Stop as stop:
            self.step(current, "ok" if stop.state == "nothing" else "failed", str(stop))
            for name in STEPS[STEPS.index(current) + 1:]:
                self.status["steps"][name]["state"] = "skipped"
            self.status.update(state=stop.state, message=str(stop))
        except Exception as exc:                       # a bug or a full disk: say so, never hang "running"
            self.step(current, "failed", "unexpected error: %s" % exc)
            self.status.update(state="failed", message="Unexpected error during %s: %s" % (current, exc))
        self.status["finished"] = round(self.clock())
        self.save()
        return self.status




class RagnarUpdater(Updater):
    """Update Ragnar, keeping the Heimdallr patch (see the module notes)."""

    def readiness_ragnar(self) -> dict:
        try:
            channel = updates.patch_channel_state(self.cfg, self.ragnar_dir)
        except (OSError, ValueError, TypeError) as exc:
            return {"ok": False, "problems": [str(exc)], "patch_file": None, "local": []}
        if channel:
            installed = channel.get("installed") or {}
            if not installed.get("path"):
                return {"ok": False, "problems": ["The installed patch for channel %s is not in its catalog." % channel["channel"]],
                        "patch_file": None, "local": []}
            return updates.ragnar_readiness(self.ragnar_dir, source_file=self.source_file,
                                            run=lambda cmd: self.run(cmd), home=self.home, owner=self.owner,
                                            patch_file=installed["path"])
        return updates.ragnar_readiness(self.ragnar_dir, source_file=self.source_file,
                                        run=lambda cmd: self.run(cmd), home=self.home, owner=self.owner)

    def check(self) -> dict:                                  # type: ignore[override]
        rd = self.ragnar_dir
        ready = self.readiness_ragnar()
        self.status["ragnar_ready"] = {"ok": ready["ok"], "problems": ready["problems"]}
        if not ready["ok"]:
            raise Stop("; ".join(ready["problems"]), "refused")
        try:
            latest = updates.parse_manifest(self.fetch(updates.MANIFEST_URL))
        except ValueError as exc:
            raise Stop(str(exc))
        except Exception as exc:
            raise Stop("couldn't reach GitHub: %s" % (getattr(exc, "reason", None) or exc))
        try:
            patch_channel = updates.patch_channel_state(self.cfg, rd)
        except (OSError, ValueError, TypeError) as exc:
            raise Stop(str(exc), "refused")
        if patch_channel:
            latest["patch"] = patch_channel["latest"]["version"]
        code, branch = self.git(rd, "rev-parse", "--abbrev-ref", "HEAD")
        code2, head = self.git(rd, "rev-parse", "HEAD")
        if code or code2:
            raise Stop("git can't read Ragnar's folder: %s" % _tail(branch + head, 2))
        branch, head = branch.strip(), head.strip()
        code, out = self.git(rd, "fetch", "origin", branch, timeout=300)
        if code:
            raise Stop("Couldn't fetch Ragnar from its repository: %s" % _tail(out, 2))
        code, target = self.git(rd, "rev-parse", "origin/" + branch)
        target = target.strip()
        if code or not target:
            raise Stop("origin/%s isn't there after fetching" % branch)
        installed_patch = (patch_channel.get("installed") or {}).get("version") if patch_channel else updates.patch_version(rd)
        installed = {"bridge": self.installed_bridge(), "patch": installed_patch}
        want_bridge = updates.compare(installed["bridge"], latest["bridge"]) == "update"
        want_patch = updates.compare(installed["patch"], latest["patch"]) == "update"
        self.status.update(installed=dict(installed, ragnar=head[:7]),
                           latest={"bridge": latest["bridge"], "patch": latest["patch"], "ragnar": target[:7]})
        if target == head and not want_bridge and not want_patch:
            raise Stop("Ragnar is up to date (%s on %s). Ready for Ragnar updates from the tab." % (head[:7], branch),
                       "nothing")
        if target != head and self.git(rd, "merge-base", "--is-ancestor", head, target)[0] != 0:
            raise Stop("Ragnar's folder has commits of its own that %s doesn't have (or is ahead of it): update "
                       "it by hand" % ("origin/" + branch), "refused")
        # Local changes the new Ragnar doesn't touch stay as they are; ones it does would be lost or block
        code, out = self.git(rd, "diff", "--name-only", head, target)
        if code:
            raise Stop("git can't compare Ragnar %s and %s: %s" % (head[:7], target[:7], _tail(out, 2)))
        clash = sorted(set(ready["local"]) & {l.strip() for l in out.splitlines() if l.strip()})
        if clash:
            raise Stop("Ragnar %s changes file%s that also changed in Ragnar's folder (%s), so updating could lose "
                       "those changes. Nothing was changed. Commit or undo them (git -C %s status), or update by "
                       "hand." % (target[:7], "" if len(clash) == 1 else "s",
                                  ", ".join(clash[:5]) + (", ..." if len(clash) > 5 else ""), rd), "refused")
        plan = {"head": head, "target": target, "local": len(ready["local"]), "branch": branch, "old_patch": ready["patch_file"],
                "installed": installed, "latest": latest, "want_bridge": want_bridge, "want_patch": want_patch,
                "src": None, "patch_channel": patch_channel}
        if want_bridge or want_patch:
            sw = self.readiness(need_patch=False)
            if not sw["ok"]:
                raise Stop("Heimdallr %s has an update, which is installed in the same run, but: %s"
                           % ("software", "; ".join(sw["problems"])), "refused")
            plan["src"] = sw["src"]
        return plan

    def fits(self, patch: str, commit: str) -> Tuple[bool, str]:
        """Does ``patch`` apply to Ragnar at ``commit``? Checked in a scratch index; nothing changes."""
        rd = self.ragnar_dir
        code, gd = self.git(rd, "rev-parse", "--absolute-git-dir")
        if code:
            return False, _tail(gd, 2)
        idx = os.path.join(gd.strip(), "heimdallr-fit.index")
        try:
            code, out = self.run(["env", "GIT_INDEX_FILE=" + idx, "git", "-C", rd, "read-tree", commit],
                                 as_owner_of=rd)
            if code == 0:
                code, out = self.run(["env", "GIT_INDEX_FILE=" + idx, "git", "-C", rd, "apply", "--cached",
                                      "--check", patch], as_owner_of=rd)
            return code == 0, out
        finally:
            try:
                os.remove(idx)
            except OSError:
                pass

    def download(self, plan: dict) -> None:                   # type: ignore[override]
        if plan["want_bridge"] or (plan["want_patch"] and not plan.get("patch_channel")):
            self.pull_checkout(plan)
        if plan.get("patch_channel"):
            plan["new_patch"] = (plan["patch_channel"]["latest"]["path"] if plan["want_patch"]
                                 else plan["old_patch"])
        else:
            plan["new_patch"] = (os.path.join(plan["src"], "ragnar", PATCH_NAME) if plan["want_patch"]
                                 else plan["old_patch"])
        ok, out = self.fits(plan["new_patch"], plan["target"])
        if not ok:
            if plan.get("old_commit"):
                self.git(plan["src"], "reset", "--keep", plan["old_commit"])
            raise Stop("Ragnar %s changed code the Heimdallr patch %s edits, so updating would remove the Heimdallr "
                       "tab. Nothing was changed. Wait for a Heimdallr patch release that fits it (this card and the "
                       "software card will say), then update Ragnar. %s"
                       % (plan["target"][:7], plan["latest"]["patch"] if plan["want_patch"] else plan["installed"]["patch"],
                          _tail(out, 1)), "refused")
        code, _ = self.git(self.ragnar_dir, "diff", "--quiet", plan["head"], plan["target"], "--", "requirements.txt")
        plan["deps"] = code != 0

    def bridge(self, plan: dict) -> None:
        if plan["want_bridge"]:
            super().bridge(plan)
        else:
            self.step("bridge", "skipped", "bridge %s is already the latest" % plan["installed"]["bridge"])

    def _back(self, plan: dict, new_on: bool, moved: bool) -> None:
        """Undo the Ragnar step as far as it got: new patch off, old commit, old patch on."""
        rd = self.ragnar_dir
        if new_on:
            self.git(rd, "apply", "-R", plan["new_patch"])
        if moved:
            self.git(rd, "reset", "--keep", plan["head"])
        self.git(rd, "apply", plan.get("prev_patch") or plan["old_patch"])

    def ragnar(self, plan: dict) -> None:
        rd, old, new = self.ragnar_dir, plan["old_patch"], plan["new_patch"]
        self.step("ragnar", "running", "taking the patch off, updating Ragnar %s → %s, putting the patch back"
                  % (plan["head"][:7], plan["target"][:7]))
        code, out = self.git(rd, "apply", "-R", old)
        if code:
            raise Stop("Taking the patch off failed, and git changed nothing: %s" % _tail(out, 2), "rolled_back")
        code, out = self.git(rd, "merge", "--ff-only", plan["target"], timeout=300)
        if code:
            self._back(plan, new_on=False, moved=False)
            raise Stop("Ragnar didn't fast-forward to %s, so it was left on %s with the patch: %s"
                       % (plan["target"][:7], plan["head"][:7], _tail(out, 2)), "rolled_back")
        code, out = self.git(rd, "apply", new)
        if code:
            self._back(plan, new_on=False, moved=True)
            raise Stop("The patch didn't go on the new Ragnar, so Ragnar %s and the patch were put back: %s"
                       % (plan["head"][:7], _tail(out, 2)), "rolled_back")
        ok, out = self.compiles(Path(new).read_text(encoding="utf-8"))
        if not ok:
            self._back(plan, new_on=True, moved=True)
            raise Stop("The patched Python didn't compile on the new Ragnar, so Ragnar %s and the patch were put "
                       "back: %s" % (plan["head"][:7], _tail(out, 2)), "rolled_back")
        if new != old and not plan.get("patch_channel"):
            plan["prev_patch"] = old + ".prev"
            self.copy_as_owner(old, plan["prev_patch"])
            self.copy_as_owner(new, old)
        script = os.path.join(rd, "scripts", "post_update.sh")
        plan["warnings"] = []
        if os.path.isfile(script):
            cmd = ["bash", script, "--repo", rd, "--no-restart"] + (["--deps"] if plan["deps"] else [])
            code, out = self.run(cmd, cwd=rd, timeout=POST_UPDATE_TIMEOUT_S)
            if code:
                plan["warnings"].append("Ragnar's post_update.sh reported a problem (see %s/data/logs/"
                                        "post_update.log): %s" % (rd, _tail(out, 1)))
        self.run(["systemctl", "restart", "ragnar"], timeout=180)
        if self.wait_active("ragnar", RAGNAR_UP_S, RAGNAR_STEADY_S):
            self.step("ragnar", "ok", "Ragnar %s with patch %s; Ragnar restarted%s" % (
                plan["target"][:7], plan["latest"]["patch"] if plan["want_patch"] else plan["installed"]["patch"],
                (". " + " ".join(plan["warnings"])) if plan["warnings"] else ""))
            return
        if new != old:
            self.copy_as_owner(plan["prev_patch"], old)
        self._back(plan, new_on=True, moved=True)
        self.run(["systemctl", "restart", "ragnar"], timeout=180)
        raise Stop("Ragnar didn't stay up on %s, so Ragnar %s and its patch were put back and Ragnar restarted%s. "
                   "Check: journalctl -u ragnar -n 50" % (
                       plan["target"][:7], plan["head"][:7],
                       " (Python packages post_update.sh upgraded stay upgraded)" if plan["deps"] else ""),
                   "rolled_back")

    def update(self, request_at: Optional[float] = None, expected_commit: Optional[str] = None) -> dict:
        self.status = {"what": "ragnar", "started": round(self.clock()), "request_at": request_at,
                       "state": "running", "finished": None, "message": "", "steps": {}}
        for name in RAGNAR_STEPS:
            self.status["steps"][name] = {"state": "waiting", "msg": "", "ts": None}
        self.save()
        current = "check"
        try:
            self.step("check", "running", "checking Ragnar's newest commit, its folder and the applied patch")
            plan = self.check()
            if expected_commit and plan["target"] != expected_commit:
                raise Stop("The checked Ragnar revision changed after confirmation; review the update and confirm again.",
                           "refused")
            sw = [("bridge %s → %s" % (plan["installed"]["bridge"], plan["latest"]["bridge"])) if plan["want_bridge"] else "",
                  ("patch %s → %s" % (plan["installed"]["patch"], plan["latest"]["patch"])) if plan["want_patch"] else ""]
            self.step("check", "ok", "Ragnar %s → %s%s" % (plan["head"][:7], plan["target"][:7],
                                                          "".join(", " + x for x in sw if x)
                                                          + ("; %d locally changed file%s kept as they are"
                                                             % (plan["local"], "" if plan["local"] == 1 else "s")
                                                             if plan["local"] else "")))
            current = "download"
            self.step("download", "running", "checking that the patch fits Ragnar %s" % plan["target"][:7])
            self.download(plan)
            self.step("download", "ok", "the patch fits Ragnar %s%s" % (
                plan["target"][:7], "; requirements changed" if plan["deps"] else ""))
            current = "bridge"
            self.bridge(plan)
            current = "ragnar"
            self.ragnar(plan)
            self.status.update(state="done", message="Updated: Ragnar %s%s." % (
                plan["target"][:7], "".join(", " + x for x in sw if x)))
        except Stop as stop:
            self.step(current, "ok" if stop.state == "nothing" else "failed", str(stop))
            for name in RAGNAR_STEPS[RAGNAR_STEPS.index(current) + 1:]:
                self.status["steps"][name]["state"] = "skipped"
            self.status.update(state=stop.state, message=str(stop))
        except Exception as exc:
            self.step(current, "failed", "unexpected error: %s" % exc)
            self.status.update(state="failed", message="Unexpected error during %s: %s" % (current, exc))
        self.status["finished"] = round(self.clock())
        self.save()
        return self.status


def _hhmm(ts: float) -> str:
    return time.strftime("%H:%M", time.localtime(ts))


class FirmwareUpdater(Updater):
    """Flash the sensor with the latest firmware release (see the module notes)."""

    def __init__(self, cfg: dict, esptool_dir: str = updates.ESPTOOL_DIR, firmware_dir: str = FIRMWARE_DIR,
                 read_status: Optional[Callable[[], object]] = None,
                 serial_of: Callable[[str], Optional[str]] = serial_link.usb_serial,
                 write_finding: Optional[Callable[[dict], None]] = None, **kw) -> None:
        super().__init__(cfg, **kw)
        self.esptool_dir = esptool_dir
        self.firmware_dir = firmware_dir
        self.read_status = read_status or (lambda: updates._read_json(cfg.get("status_file")))
        self.serial_of = serial_of
        self.write_finding = write_finding or self._write_finding
        self._bridge_stopped = False

    # -- plumbing ----------------------------------------------------------------

    def esptool(self, plan: dict, *args: str) -> Result:
        return self.run([plan["esptool"], "--chip", firmware.CHIP, "--port", plan["device"],
                         "--before", "default-reset"] + list(args), timeout=ESPTOOL_TIMEOUT_S)

    def stop_bridge(self) -> None:
        self._bridge_stopped = True
        self.run(["systemctl", "stop", "heimdallr-bridge"], timeout=60)

    def start_bridge(self) -> None:
        self.run(["systemctl", "start", "heimdallr-bridge"], timeout=60)
        self._bridge_stopped = False

    def wait_sensor(self, version: Optional[str], since: float) -> bool:
        """Has the bridge connected to the sensor, running ``version``, since ``since``?"""
        end = since + SENSOR_UP_S
        while True:
            st = self.read_status()
            if (isinstance(st, dict) and st.get("state") == "connected" and st.get("fw_version") == version
                    and isinstance(st.get("connected_since"), (int, float)) and st["connected_since"] >= since - 2):
                return True
            if self.clock() >= end:
                return False
            self.sleep(3)

    def _write_finding(self, finding: dict) -> None:
        from .outputs import JsonlWriter
        path = self.cfg.get("watchtower_log")
        if not path:
            return
        w = JsonlWriter(path)
        try:
            w.write(finding)
        finally:
            w.close()

    # -- the steps ---------------------------------------------------------------

    def check(self) -> dict:                                  # type: ignore[override]
        try:
            latest = updates.parse_manifest(self.fetch(updates.MANIFEST_URL))
        except ValueError as exc:
            raise Stop(str(exc))
        except Exception as exc:
            raise Stop("couldn't reach GitHub: %s" % (getattr(exc, "reason", None) or exc))
        sensor = updates.sensor_of(self.read_status())
        installed = sensor["fw_version"] if isinstance(sensor["fw_version"], str) else None
        self.status.update(installed={"firmware": installed}, latest={"firmware": latest["firmware"]})
        ready = updates.firmware_readiness(sensor, latest, self.esptool_dir)
        self.status["fw_ready"] = {"ok": ready["ok"], "problems": ready["problems"]}
        state = updates.compare(installed, latest["firmware"])
        if state in ("current", "ahead"):
            raise Stop("Already up to date: firmware %s.%s" % (
                installed, " Ready for firmware updates from the tab." if ready["ok"] else
                " Firmware updates from the tab aren't possible right now: " + "; ".join(ready["problems"])),
                "nothing")
        if not ready["ok"]:
            raise Stop("; ".join(ready["problems"]), "refused")
        device = str(ready["device"])
        serial = self.serial_of(device)
        if not serial:
            raise Stop("Can't read the USB serial number of %s, so it can't be told apart from another board: "
                       "use the web flasher" % device, "refused")
        exe = updates.esptool_path(self.esptool_dir)
        return {"installed": installed, "latest": latest["firmware"], "sha256": latest["firmware_sha256"],
                "device": device, "serial": serial, "esptool": exe}

    def download(self, plan: dict) -> None:                   # type: ignore[override]
        url = updates.FIRMWARE_URL.format(v=plan["latest"])
        try:
            data = self.fetch(url, max_bytes=firmware.APP_SIZE, timeout=120)
        except Exception as exc:
            raise Stop("Couldn't download firmware %s: %s" % (plan["latest"], getattr(exc, "reason", None) or exc))
        if hashlib.sha256(data).hexdigest() != plan["sha256"]:
            raise Stop("The downloaded firmware doesn't match the checksum in release.json, so nothing was "
                       "flashed. Try again later; if it keeps happening, use the web flasher and tell the project")
        try:
            info = firmware.app_info(data)
        except ValueError as exc:
            raise Stop("The downloaded file isn't Heimdallr firmware for the ESP32-C5 (%s): nothing was flashed"
                       % exc)
        if info["version"] != plan["latest"]:
            raise Stop("The downloaded firmware says it's %s, not %s: nothing was flashed"
                       % (info["version"], plan["latest"]))
        os.makedirs(self.firmware_dir, exist_ok=True)
        plan["new_image"] = os.path.join(self.firmware_dir, "heimdallr-%s-app.bin" % plan["latest"])
        with open(plan["new_image"], "wb") as fh:
            fh.write(data)

    def backup(self, plan: dict) -> None:
        self.stop_bridge()
        plan["paused_at"] = self.clock()
        self.sleep(2)
        if self.serial_of(plan["device"]) != plan["serial"]:
            raise Stop("The sensor isn't on %s any more (it was unplugged or moved): nothing was flashed"
                       % plan["device"], "refused")
        path = os.path.join(self.firmware_dir, "previous-app.bin")
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
        code, out = self.esptool(plan, "--after", "no-reset", "read-flash", hex(firmware.APP_OFFSET),
                                 hex(firmware.APP_SIZE), path)
        if code:
            raise Stop("Couldn't read the sensor's firmware to keep a copy, so nothing was written: %s"
                       % _tail(out, 3), "refused")
        try:
            info = firmware.app_info(Path(path).read_bytes())
        except (OSError, ValueError) as exc:
            raise Stop("The copy of the sensor's firmware doesn't look right (%s), so nothing was written" % exc,
                       "refused")
        if plan["installed"] and info["version"] != plan["installed"]:
            raise Stop("The copy of the sensor's firmware says %s, but the sensor said %s: nothing was written"
                       % (info["version"], plan["installed"]), "refused")
        plan["old_image"] = path

    def flash(self, plan: dict) -> None:
        code, out = self.esptool(plan, "--after", "hard-reset", "write-flash", hex(firmware.APP_OFFSET),
                                 plan["new_image"])
        if code:
            self.restore(plan, "Writing firmware %s failed (%s)" % (plan["latest"], _tail(out, 2)))

    def verify(self, plan: dict) -> None:
        since = self.clock()
        self.start_bridge()
        if self.wait_sensor(plan["latest"], since):
            plan["resumed_at"] = self.clock()
            return
        self.stop_bridge()
        self.restore(plan, "The sensor didn't come back with firmware %s within %d s" % (plan["latest"], SENSOR_UP_S))

    def restore(self, plan: dict, why: str) -> None:
        """Write the copy back; always raises Stop."""
        code, out = self.esptool(plan, "--after", "hard-reset", "write-flash", hex(firmware.APP_OFFSET),
                                 plan["old_image"])
        since = self.clock()
        self.start_bridge()
        if code == 0 and self.wait_sensor(plan["installed"], since):
            plan["resumed_at"] = self.clock()
            raise Stop("%s, so firmware %s was put back and the sensor is running it again." % (why, plan["installed"]),
                       "rolled_back")
        raise Stop("%s, and putting firmware %s back didn't work either (%s). The sensor needs the web flasher: "
                   "plug it into a computer and install Heimdallr from %s (its bootloader wasn't touched). A copy "
                   "of the old firmware is in %s." % (why, plan["installed"], _tail(out, 1) or "it didn't answer",
                                                       "https://babular-24365.github.io/heimdallr/flasher/",
                                                       plan["old_image"]), "failed")

    def paused_finding(self, plan: dict) -> dict:
        start, end = plan["paused_at"], plan.get("resumed_at") or self.clock()
        mins = max(1, int(round((end - start) / 60)))
        back = "" if plan.get("resumed_at") else " The sensor isn't answering yet."
        return {
            "ts": round(self.clock(), 3),
            "severity": "low",
            "detector": "sensor_paused",
            "summary": ("Heimdallr wasn't watching Wi-Fi from %s to %s (about %d min) while the sensor's firmware "
                        "was updated from %s to %s (%s). Attacks in that time weren't seen.%s If nobody here "
                        "started this update, find out who can reach Ragnar's web page."
                        % (_hhmm(start), _hhmm(end), mins, plan["installed"] or "?", plan["latest"],
                           self.status.get("state") or "?", back)),
            "src": "heimdallr",
            "target": plan["device"],
            "module": "heimdallr:sensor",
        }

    # -- the whole update --------------------------------------------------------

    def update(self, request_at: Optional[float] = None) -> dict:
        self.status = {"what": "firmware", "started": round(self.clock()), "request_at": request_at,
                       "state": "running", "finished": None, "message": "", "steps": {}}
        for name in FW_STEPS:
            self.status["steps"][name] = {"state": "waiting", "msg": "", "ts": None}
        self.save()
        current, plan = "check", None
        try:
            self.step("check", "running", "checking versions, the sensor and esptool")
            plan = self.check()
            self.step("check", "ok", "firmware %s → %s on %s" % (plan["installed"], plan["latest"], plan["device"]))
            current = "download"
            self.step("download", "running", "downloading firmware %s" % plan["latest"])
            self.download(plan)
            self.step("download", "ok", "firmware %s downloaded; checksum and image checked" % plan["latest"])
            current = "backup"
            self.step("backup", "running", "stopping the bridge and keeping a copy of firmware %s" % plan["installed"])
            self.backup(plan)
            self.step("backup", "ok", "copy of firmware %s kept" % plan["installed"])
            current = "flash"
            self.step("flash", "running", "writing firmware %s (about a minute)" % plan["latest"])
            self.flash(plan)
            self.step("flash", "ok", "firmware %s written and checked" % plan["latest"])
            current = "verify"
            self.step("verify", "running", "starting the bridge and waiting for the sensor")
            self.verify(plan)
            self.step("verify", "ok", "the sensor is running firmware %s" % plan["latest"])
            self.status.update(state="done", message="Updated: firmware %s." % plan["latest"])
        except Stop as stop:
            self.step(current, "ok" if stop.state == "nothing" else "failed", str(stop))
            for name in FW_STEPS[FW_STEPS.index(current) + 1:]:
                self.status["steps"][name]["state"] = "skipped"
            self.status.update(state=stop.state, message=str(stop))
        except Exception as exc:
            self.step(current, "failed", "unexpected error: %s" % exc)
            self.status.update(state="failed", message="Unexpected error during %s: %s" % (current, exc))
        finally:
            if self._bridge_stopped:                  # never leave the bridge stopped
                self.start_bridge()
        if plan and plan.get("paused_at"):
            try:
                self.write_finding(self.paused_finding(plan))
            except Exception as exc:
                self.echo("couldn't log the pause: %s" % exc)
        self.status["finished"] = round(self.clock())
        self.save()
        return self.status


class SensorRecovery(Updater):
    """Run under the same exclusive service lock as firmware flashing."""

    def update(self, request_at):
        self.status = {"what": "recovery", "started": round(self.clock()), "request_at": request_at,
                       "state": "running", "steps": {}}
        stage = "usb"
        try:
            self.step(stage, "running")
            if type(request_at) not in (float, int) or not -5 <= self.clock() - request_at <= 120:
                raise Stop("Recovery request expired. Please try again.")
            before = updates._read_json(self.cfg.get("status_file"))
            if isinstance(before, dict) and before.get("state") == "connected":
                heard = before.get("last_heard")
                if type(heard) in (int, float) and 0 <= self.clock() - heard <= 35:
                    self.step(stage, "ok", "Fresh reports are already arriving.")
                    self.status.update(state="nothing", message="Sensor already connected.")
                    self.status["finished"] = round(self.clock())
                    self.save()
                    return self.status
            port = self.cfg.get("port")
            present = os.path.exists(port) if port else bool(serial_link.candidates())
            self.step(stage, "ok", "USB candidate detected." if present else "No sensor port yet. Rescanning.")
            stage = "restart"
            self.step(stage, "running")
            since = round(self.clock())
            rc, _ = self.run(["systemctl", "restart", "heimdallr-bridge"], timeout=60)
            if rc:
                raise Stop("Bridge restart failed. Check the Bridge service on the Pi.")
            self.step(stage, "ok")
            stage = "connect"
            self.step(stage, "running", "The Bridge can reset a known silent sensor over USB.")
            for _ in range(46):
                st = updates._read_json(self.cfg.get("status_file"))
                if isinstance(st, dict) and st.get("state") == "connected":
                    start, heard = st.get("connected_since"), st.get("last_heard")
                    if type(start) in (int, float) and start >= since:
                        if stage == "connect":
                            self.step(stage, "ok")
                            stage = "verify"
                            self.step(stage, "running")
                        if type(heard) in (int, float) and heard > start and 0 <= self.clock() - heard <= 35:
                            self.step(stage, "ok")
                            self.status.update(state="done", message="Sensor connected and reporting.")
                            break
                self.sleep(2)
            else:
                raise Stop("No fresh sensor reports. Unplug the sensor for five seconds, "
                                  "reconnect with a USB data cable and retry.")
        except Exception as exc:
            msg = str(exc) if isinstance(exc, Stop) else "Recovery failed. Check USB and the Bridge service."
            self.step(stage, "failed", msg)
            self.status.update(state="failed", message=msg)
        self.status["finished"] = round(self.clock())
        self.save()
        return self.status


def _lock(path: str):
    try:
        import fcntl
    except ImportError:
        return True
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fh = open(path, "w")
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fh
    except OSError:
        return None


def read_request(path: str = REQUEST_PATH) -> Dict[str, object]:
    """Remove the tab's request (so the path unit doesn't fire again).
    Returns {"found", "at", "what"}; what is "software", "firmware", "recovery" or "ragnar"."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = None
    try:
        os.remove(path)
    except FileNotFoundError:
        return {"found": False, "at": None, "what": "software"}
    data = data if isinstance(data, dict) else {}
    at = data.get("at")
    expected = data.get("expected_commit")
    result = {"found": True, "at": at if isinstance(at, (int, float)) and not isinstance(at, bool) else None,
              "what": data.get("what") if data.get("what") in ("firmware", "ragnar", "recovery") else "software"}
    if isinstance(expected, str) and re.fullmatch(r"[0-9a-f]{40}", expected):
        result["expected_commit"] = expected
    return result


def take_request(path: str = REQUEST_PATH) -> Tuple[bool, Optional[float]]:
    req = read_request(path)
    return bool(req["found"]), req["at"]                                     # type: ignore[return-value]


def main(cfg: dict, from_request: bool = False, firmware: bool = False, ragnar: bool = False) -> int:
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("run with sudo: the update writes /opt/heimdallr and Ragnar's folder, opens the sensor's port "
              "and restarts the services")
        return 2
    request_at = None
    expected_commit = None
    if from_request:
        req = read_request()
        if not req["found"]:
            return 0
        request_at = req["at"]
        firmware = req["what"] == "firmware"
        ragnar = req["what"] == "ragnar"
        expected_commit = req.get("expected_commit") if isinstance(req.get("expected_commit"), str) else None
    lock = _lock(LOCK_PATH)
    if lock is None:
        print("another update is running")
        return 1
    if from_request and req.get("what") == "recovery":
        status = SensorRecovery(cfg, echo=print).update(request_at)
    elif ragnar:
        print("Heimdallr update: Ragnar, keeping the Heimdallr patch")
        status = RagnarUpdater(cfg, echo=print).update(request_at, expected_commit=expected_commit)
    elif firmware:
        print("Heimdallr update: sensor firmware")
        status = FirmwareUpdater(cfg, echo=print).update(request_at)
    else:
        print("Heimdallr update: bridge and Ragnar patch")
        status = Updater(cfg, echo=print).update(request_at)
    print(status["message"])
    return 0 if status["state"] in ("done", "nothing") else 1
