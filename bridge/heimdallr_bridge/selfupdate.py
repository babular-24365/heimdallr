"""One-click update of the bridge and the Ragnar patch.

    sudo python3 -m heimdallr_bridge --update     # what the tab's Update button runs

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

Firmware isn't updated here: the sensor is flashed from a computer.

The tab writes /var/lib/heimdallr/update-request.json; heimdallr-update.path
sees it and starts heimdallr-update.service, which runs this as root, outside
the bridge's sandbox (it has to write /opt/heimdallr and Ragnar's folder, and
restart both services). Progress goes to /var/lib/heimdallr/update-status.json.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from . import updates

REQUEST_PATH = "/var/lib/heimdallr/update-request.json"
STATUS_PATH = "/var/lib/heimdallr/update-status.json"
SOURCE_FILE = "/opt/heimdallr/source"
INSTALL_DIR = "/opt/heimdallr/bridge"
BACKUP_DIR = "/var/lib/heimdallr/rollback"
LOCK_PATH = "/run/lock/heimdallr-update.lock"
PATCH_NAME = "heimdallr-nodes.patch"
RAGNAR_UP_S = 90            # Ragnar must be active within this long after a restart ...
RAGNAR_STEADY_S = 15        # ... and still active, without restarting, this long after that
BRIDGE_UP_S = 30
STEPS = ("check", "download", "bridge", "patch")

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


def owner_of(path: str) -> Optional[Tuple[str, str]]:
    """(user, home) owning ``path`` when it isn't us; None to run commands as we are."""
    try:
        import pwd
        uid = os.stat(path).st_uid
        if uid == os.geteuid():
            return None
        pw = pwd.getpwuid(uid)
        return pw.pw_name, pw.pw_dir
    except (ImportError, KeyError, OSError, AttributeError):
        return None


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
        return self.run(["git", "-C", repo] + list(args), as_owner_of=repo, timeout=timeout)

    def save(self) -> None:
        if self.status_path:
            updates.save(self.status_path, self.status)

    def step(self, name: str, state: str, msg: str = "") -> None:
        steps = self.status.setdefault("steps", {})
        steps[name] = {"state": state, "msg": msg, "ts": round(self.clock())}
        self.echo("%-9s %-8s %s" % (name, state, msg))
        self.save()

    # -- the steps ---------------------------------------------------------------

    def source_dir(self) -> str:
        try:
            src = Path(self.source_file).read_text(encoding="utf-8").strip()
        except OSError:
            raise Stop("Don't know which folder the bridge was installed from (%s is missing): run "
                       "install.sh once from your Heimdallr checkout, or update by hand" % self.source_file,
                       "refused")
        if not src or not os.path.isdir(os.path.join(src, ".git")):
            raise Stop("%s isn't a git checkout, so it can't be updated with git pull: update by hand" % (src or "?"),
                       "refused")
        return src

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
        if not (want_bridge or want_patch):
            raise Stop("Already up to date: bridge %s, patch %s" % (installed["bridge"], installed["patch"]),
                       "nothing")
        src = self.source_dir()
        code, out = self.git(src, "rev-parse", "--abbrev-ref", "HEAD")
        if code or out.strip() != "main":
            raise Stop("%s is on %r, not main: update by hand" % (src, out.strip() or "?"), "refused")
        code, out = self.git(src, "status", "--porcelain", "--untracked-files=no")
        if code or out.strip():
            raise Stop("%s has local changes, so git pull could clash: update by hand (git status shows them)"
                       % src, "refused")
        who = self.owner(src)
        old_patch = os.path.join(self.home or (who[1] if who else os.path.expanduser("~")), PATCH_NAME)
        if want_patch:
            if installed["patch"] is None:
                raise Stop("The patch isn't applied: put it back by hand first (README, \"When updating the "
                           "Ragnar service\")", "refused")
            if not os.path.isfile(old_patch):
                raise Stop("%s is missing, and it's needed to take the applied patch off: update by hand"
                           % old_patch, "refused")
            code, out = self.git(self.ragnar_dir, "apply", "-R", "--check", old_patch)
            if code:
                raise Stop("The applied patch doesn't come off cleanly with %s (it's probably a different "
                           "version): update by hand. %s" % (old_patch, _tail(out, 2)), "refused")
        return {"src": src, "old_patch": old_patch, "installed": installed, "latest": latest,
                "want_bridge": want_bridge, "want_patch": want_patch}

    def installed_bridge(self) -> Optional[str]:
        try:
            text = Path(self.install_dir, "heimdallr_bridge", "__init__.py").read_text(encoding="utf-8")
        except OSError:
            return None
        m = _VER_RE.search(text)
        return m.group(1) if m else None

    def download(self, plan: dict) -> None:
        src = plan["src"]
        code, old = self.git(src, "rev-parse", "HEAD")
        if code:
            raise Stop("git rev-parse failed in %s: %s" % (src, _tail(old, 2)))
        plan["old_commit"] = old.strip()
        code, out = self.git(src, "pull", "--ff-only", "origin", "main", timeout=300)
        if code:
            raise Stop("git pull failed in %s: %s" % (src, _tail(out, 3)))
        try:
            got = self.tree_versions(src)
            for part in ("bridge", "patch"):
                if got[part] != plan["latest"][part]:
                    raise Stop("The downloaded %s is %s, not %s as release.json says: try again in a few "
                               "minutes" % (part, got[part], plan["latest"][part]))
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
        code, out = self.run(["bash", "install.sh"], cwd=os.path.join(plan["src"], "bridge"), timeout=300)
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


def take_request(path: str = REQUEST_PATH) -> Tuple[bool, Optional[float]]:
    """Remove the tab's request (so the path unit doesn't fire again); its time."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = None
    try:
        os.remove(path)
    except FileNotFoundError:
        return False, None
    at = data.get("at") if isinstance(data, dict) else None
    return True, at if isinstance(at, (int, float)) else None


def main(cfg: dict, from_request: bool = False) -> int:
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("run with sudo: the update writes /opt/heimdallr and Ragnar's folder and restarts both services")
        return 2
    request_at = None
    if from_request:
        found, request_at = take_request()
        if not found:
            return 0
    lock = _lock(LOCK_PATH)
    if lock is None:
        print("another update is running")
        return 1
    print("Heimdallr update: bridge and Ragnar patch (firmware is flashed from a computer)")
    status = Updater(cfg, echo=print).update(request_at)
    print(status["message"])
    return 0 if status["state"] in ("done", "nothing") else 1
