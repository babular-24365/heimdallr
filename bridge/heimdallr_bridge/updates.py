"""Update check: is a newer bridge, Ragnar patch or sensor firmware out?

    python3 -m heimdallr_bridge --check-updates     # check now, print what to run

This only checks. Nothing is downloaded or installed apart from one small file,
``release.json`` from the Heimdallr repository, which lists the latest versions,
the oldest Ragnar commit the latest patch fits and the checksum of the latest
firmware's app image. The address is fixed here; nothing a user or a web page
sends can change it. Since 0.18.0 each check also asks Ragnar's own GitHub
repository (the https ``origin`` of Ragnar's clone) for the newest commit on
its branch, with ``git ls-remote``: one read-only request that changes nothing.

The service checks once a minute after it starts and then every 6 hours, unless
``check_updates`` is false in the config. The Ragnar tab's "Check for updates"
button sets ``update_check_request`` in the config, which the service answers
with a check whether automatic checks are on or off. Each check is saved to
``updates.json``, which the tab and ``--report`` read.
"""

from __future__ import annotations

import json
import hashlib
import logging
import os
import re
import subprocess
import threading
import time
import urllib.request
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from . import __version__, firmware

log = logging.getLogger("heimdallr.updates")

MANIFEST_URL = "https://raw.githubusercontent.com/babular-24365/heimdallr/main/release.json"
CHECK_EVERY_S = 6 * 3600
FIRST_CHECK_S = 60          # after the service starts: time for the sensor to say its firmware version
MIN_GAP_S = 20              # a button pressed again within this many seconds is answered by the last check
RETRY_S = 15 * 60           # after a failed automatic check
TIMEOUT_S = 15
MAX_BYTES = 64 * 1024
PARTS = ("bridge", "patch", "firmware")
SOURCE_FILE = "/opt/heimdallr/source"                     # install.sh: the checkout it was run from
UPDATE_UNIT = "/etc/systemd/system/heimdallr-update.path"  # install.sh: one-click updates are installed
PATCH_NAME = "heimdallr-nodes.patch"                      # the applied patch's copy, in the checkout owner's home
ESPTOOL_DIR = "/opt/heimdallr/esptool"                     # install.sh: esptool in its own venv, for firmware updates
ESPTOOL_VERSION = "5.7.0"                                  # keep in step with ESPTOOL_VER in install.sh
FIRMWARE_URL = ("https://github.com/babular-24365/heimdallr/releases/download/fw-{v}/"
                "heimdallr-{v}-app.bin")                   # the app image the web flasher writes, from the CI release

_VER_RE = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_PATCH_VER_RE = re.compile(r"^VERSION = '([^']+)'", re.MULTILINE)

Runner = Callable[[Sequence[str]], Optional[int]]
Fetcher = Callable[[str], bytes]


def version_tuple(v: object) -> Optional[tuple]:
    if not isinstance(v, str) or not _VER_RE.match(v):
        return None
    return tuple(int(x) for x in v.split("."))


def compare(installed: object, latest: object) -> str:
    """'current', 'update' (a newer one is out), 'ahead' (newer than the
    latest release: a test build) or 'unknown'."""
    a, b = version_tuple(installed), version_tuple(latest)
    if a is None or b is None:
        return "unknown"
    return "current" if a == b else ("update" if a < b else "ahead")


def parse_manifest(data: bytes) -> Dict[str, str]:
    """The manifest's versions, checked strictly. Raises ValueError."""
    if len(data) > MAX_BYTES:
        raise ValueError("release.json is too big")
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ValueError("release.json is not valid JSON")
    if not isinstance(doc, dict) or doc.get("schema") != 1:
        raise ValueError("release.json has a format this bridge doesn't know; update the bridge by hand")
    out = {}
    for part in PARTS:
        if version_tuple(doc.get(part)) is None:
            raise ValueError("release.json has no valid %s version" % part)
        out[part] = doc[part]
    if not isinstance(doc.get("ragnar_min"), str) or not _SHA_RE.match(doc["ragnar_min"]):
        raise ValueError("release.json has no valid ragnar_min commit")
    out["ragnar_min"] = doc["ragnar_min"]
    # Bridge 0.17.0+: the SHA-256 of the latest firmware's app image. Without it
    # the firmware can't be flashed from here (the web flasher still works).
    sha = doc.get("firmware_sha256")
    if isinstance(sha, str) and _SHA256_RE.match(sha):
        out["firmware_sha256"] = sha
    return out


def fetch(url: str = MANIFEST_URL, max_bytes: int = MAX_BYTES, timeout: float = TIMEOUT_S) -> bytes:
    """GET a fixed GitHub address (release.json, or a firmware image whose name
    is built from a checked version number). Reads at most ``max_bytes`` + 1."""
    req = urllib.request.Request(url, headers={"User-Agent": "heimdallr-bridge/%s" % __version__,
                                               "Cache-Control": "no-cache"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:     # nosec: fixed https URL
        return resp.read(max_bytes + 1)


def _git_rc(cmd: Sequence[str]) -> Optional[int]:
    try:
        return subprocess.run(list(cmd), capture_output=True, timeout=10).returncode
    except (OSError, subprocess.SubprocessError):
        return None


def _git_out(cmd: Sequence[str]) -> Optional[str]:
    try:
        out = subprocess.run(list(cmd), capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.strip() if out.returncode == 0 else None


def _git(ragnar_dir: str) -> List[str]:
    # Run as root against a repository owned by the ragnar user: trust this one
    # folder for these read-only calls, as --report does.
    return ["git", "-c", "safe.directory=" + ragnar_dir, "-c", "core.fileMode=false", "-C", ragnar_dir]


def ragnar_state(ragnar_dir: str, ragnar_min: str, rc: Runner = _git_rc,
                 out: Callable[[Sequence[str]], Optional[str]] = _git_out) -> Dict[str, object]:
    """The Ragnar commit and whether it includes ``ragnar_min`` (None: can't tell).
    A commit Ragnar's clone doesn't have yet means Ragnar is older than it."""
    if not ragnar_dir:
        return {"commit": None, "has_min": None}
    head = out(_git(ragnar_dir) + ["rev-parse", "--short", "HEAD"])
    if not head:
        return {"commit": None, "has_min": None}
    code = rc(_git(ragnar_dir) + ["merge-base", "--is-ancestor", ragnar_min, "HEAD"])
    return {"commit": head, "has_min": None if code is None else code == 0}


def _ls_remote(url: str, branch: str) -> Optional[str]:
    try:
        p = subprocess.run(["git", "ls-remote", url, "refs/heads/" + branch], capture_output=True, text=True,
                           timeout=TIMEOUT_S, env=dict(os.environ, GIT_TERMINAL_PROMPT="0"))
    except (OSError, subprocess.SubprocessError):
        return None
    return p.stdout if p.returncode == 0 else None


def ragnar_upstream(ragnar_dir: str, rc: Runner = _git_rc,
                    out: Callable[[Sequence[str]], Optional[str]] = _git_out,
                    ls_remote: Callable[[str, str], Optional[str]] = _ls_remote) -> Dict[str, object]:
    """The newest commit on Ragnar's branch upstream, and whether this Ragnar has it.
    state: current / update / ahead / unknown. Read-only: one ``git ls-remote``."""
    res: Dict[str, object] = {"branch": None, "latest": None, "state": "unknown", "error": None}
    if not ragnar_dir:
        return res
    branch = (out(_git(ragnar_dir) + ["rev-parse", "--abbrev-ref", "HEAD"]) or "").strip()
    url = (out(_git(ragnar_dir) + ["config", "--get", "remote.origin.url"]) or "").strip()
    head = (out(_git(ragnar_dir) + ["rev-parse", "HEAD"]) or "").strip()
    if not branch or branch == "HEAD" or not head:
        res["error"] = "Ragnar's folder isn't on a branch"
        return res
    res["branch"] = branch
    if not url.startswith("https://"):
        res["error"] = "Ragnar's origin isn't an https address, so it isn't checked"
        return res
    text = ls_remote(url, branch)
    sha = (text or "").split()[0] if (text or "").strip() else ""
    if not _SHA_RE.match(sha):
        res["error"] = "couldn't ask Ragnar's repository for its newest commit"
        return res
    res["latest"] = sha
    if sha == head:
        res["state"] = "current"
    elif rc(_git(ragnar_dir) + ["merge-base", "--is-ancestor", sha, "HEAD"]) == 0:
        res["state"] = "ahead"
    else:
        res["state"] = "update"                 # a commit this clone doesn't have, or one after HEAD
    return res


def patch_paths(patch_text: str) -> List[str]:
    """The files a patch changes or adds."""
    found = re.findall(r"^(?:\+\+\+ b|--- a)/(\S+)$", patch_text, re.MULTILINE)
    return sorted(set(found))


def patch_version(ragnar_dir: str) -> Optional[str]:
    """The applied patch's version; '' if it's applied but too old to say; None if not applied."""
    if not ragnar_dir:
        return None
    try:
        text = Path(ragnar_dir, "heimdallr_view.py").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    m = _PATCH_VER_RE.search(text)
    return m.group(1) if m else ""


def owner_of(path: str) -> Optional[Tuple[str, str]]:
    """(user, home) owning ``path`` when it isn't us; None when it's us or unknown."""
    try:
        import pwd
        uid = os.stat(path).st_uid
        if uid == os.geteuid():
            return None
        pw = pwd.getpwuid(uid)
        return pw.pw_name, pw.pw_dir
    except (ImportError, KeyError, OSError, AttributeError):
        return None


def _run_both(cmd: Sequence[str]) -> Tuple[int, str]:
    try:
        p = subprocess.run(list(cmd), capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, str(exc)
    return p.returncode, ((p.stdout or "") + (p.stderr or "")).strip()


def readiness(ragnar_dir: str, source_file: str = SOURCE_FILE, run: Callable[[Sequence[str]], Tuple[int, str]] = _run_both,
              home: Optional[str] = None, owner: Callable[[str], Optional[Tuple[str, str]]] = owner_of,
              need_patch: bool = True) -> Dict[str, object]:
    """Could a one-click update run now? Read-only: the same checks the updater
    makes before it changes anything, so the card can say what's in the way
    before anyone presses Update. Returns {"ok", "problems", "src", "patch_file"}."""
    problems: List[str] = []
    out: Dict[str, object] = {"ok": False, "problems": problems, "src": None, "patch_file": None}
    try:
        src = Path(source_file).read_text(encoding="utf-8").strip()
    except OSError:
        src = ""
    if not src:
        problems.append("Don't know which folder the bridge was installed from: run install.sh once from your "
                        "Heimdallr checkout (cd ~/heimdallr/bridge && sudo bash install.sh)")
        return out
    out["src"] = src
    if not os.path.isdir(os.path.join(src, ".git")):
        problems.append("%s isn't a git checkout, so it can't be updated with git pull: update by hand" % src)
        return out

    def git(repo: str, *args: str) -> Tuple[int, str]:
        # Read-only, as whoever we are: trust this one folder for these calls, and
        # never let git refresh the index (the bridge's sandbox can't write there).
        return run(["git", "-c", "safe.directory=" + repo, "-c", "core.fileMode=false", "--no-optional-locks",
                    "-C", repo] + list(args))

    code, branch = git(src, "rev-parse", "--abbrev-ref", "HEAD")
    if code:
        problems.append("git can't read %s: %s" % (src, branch.splitlines()[-1] if branch else "?"))
        return out
    if branch.strip() != "main":
        problems.append("%s is on %r, not main: switch back with git -C %s checkout main"
                        % (src, branch.strip(), src))
    code, changes = git(src, "status", "--porcelain", "--untracked-files=no")
    if code or changes.strip():
        problems.append("%s has local changes, so git pull could clash: see git -C %s status, then commit, "
                        "stash or undo them" % (src, src))
    if need_patch:
        who = owner(src)
        patch_file = os.path.join(home or (who[1] if who else os.path.expanduser("~")), PATCH_NAME)
        out["patch_file"] = patch_file
        if patch_version(ragnar_dir) is None:
            problems.append("The Ragnar patch isn't applied: put it back by hand first (README, \"When updating "
                            "the Ragnar service\")")
        elif not os.path.isfile(patch_file):
            problems.append("%s is missing, and it's needed to take the applied patch off: copy the version "
                            "you applied there" % patch_file)
        else:
            code, msg = git(ragnar_dir, "apply", "-R", "--check", patch_file)
            if code:
                last = [l for l in msg.splitlines() if l.strip()][-1:] or ["?"]
                problems.append("The applied patch doesn't come off cleanly with %s (it's probably a different "
                                "version): update by hand. git said: %s" % (patch_file, last[0][:200]))
    out["ok"] = not problems
    return out


def ragnar_readiness(ragnar_dir: str, source_file: str = SOURCE_FILE,
                     run: Callable[[Sequence[str]], Tuple[int, str]] = _run_both, home: Optional[str] = None,
                     owner: Callable[[str], Optional[Tuple[str, str]]] = owner_of,
                     patch_file: Optional[str] = None) -> Dict[str, object]:
    """Could the Update Ragnar button run now? Read-only, like readiness():
    Ragnar's folder is a git checkout on a branch, the patch is applied and
    comes off cleanly with ~/heimdallr-nodes.patch. Other changes in the
    folder (Ragnar writes its own config and databases there) don't block it:
    they're listed in "local", and the update checks them against the files
    the new Ragnar changes. Returns {"ok", "problems", "patch_file", "local"}."""
    problems: List[str] = []
    local: List[str] = []
    out: Dict[str, object] = {"ok": False, "problems": problems, "patch_file": None, "local": local}

    def git(*args: str) -> Tuple[int, str]:
        # core.fileMode=false: Ragnar's installer runs chmod -R 755 on the whole folder,
        # which git would otherwise report as ~1000 changed files
        return run(["git", "-c", "safe.directory=" + ragnar_dir, "-c", "core.fileMode=false",
                    "--no-optional-locks", "-C", ragnar_dir] + list(args))

    if not ragnar_dir or not os.path.isdir(os.path.join(ragnar_dir, ".git")):
        problems.append("Ragnar's folder (%s) isn't a git checkout, so it can't be updated from here"
                        % (ragnar_dir or "ragnar_dir"))
        return out
    code, branch = git("rev-parse", "--abbrev-ref", "HEAD")
    if code or branch.strip() in ("", "HEAD"):
        problems.append("Ragnar's folder isn't on a branch: update it from Ragnar's own Config tab or by hand")
        return out
    if not home:
        try:
            src = Path(source_file).read_text(encoding="utf-8").strip()
        except OSError:
            src = ""
        who = owner(src) if src else None
        who = who or owner(ragnar_dir)
        home = who[1] if who else os.path.expanduser("~")
    channel_patch = bool(patch_file)
    patch_file = patch_file or os.path.join(home, PATCH_NAME)
    out["patch_file"] = patch_file
    if not channel_patch and patch_version(ragnar_dir) is None:
        problems.append("The Ragnar patch isn't applied: put it back by hand first (README, \"When updating "
                        "the Ragnar service\")")
        return out
    try:
        patch_text = Path(patch_file).read_text(encoding="utf-8", errors="replace")
    except OSError:
        problems.append("%s is missing, and it's needed to take the patch off and put it back: copy the "
                        "version you applied there" % patch_file)
        return out
    code, msg = git("apply", "-R", "--check", patch_file)
    if code:
        last = [l for l in msg.splitlines() if l.strip()][-1:] or ["?"]
        problems.append("The applied patch doesn't come off cleanly with %s (it's probably a different "
                        "version): update by hand. git said: %s" % (patch_file, last[0][:200]))
    ours = set(patch_paths(patch_text))
    code, status = git("status", "--porcelain", "--untracked-files=all")
    if code:
        problems.append("git can't read Ragnar's folder: %s" % (status.splitlines()[-1:] or ["?"])[0][:200])
    else:
        for line in status.splitlines():
            # "XY path"; the runner strips the output, so the first line may have lost its leading space
            m = re.match(r"^\s*\S{1,2}\s+(.+)$", line)
            path = m.group(1).split(" -> ")[-1].strip().strip('"') if m else ""
            if path and path not in ours:
                local.append(path)
    out["ok"] = not problems
    return out


def patch_channel_state(cfg: dict, ragnar_dir: str) -> Optional[dict]:
    """Resolve an explicitly configured non-default patch channel.

    The default ``ragnar-os`` channel continues to use release.json and
    heimdallr-nodes.patch. Other channels use a checksum-verified local catalog
    installed by that integration's installer. The channel name must match the
    catalog, preventing one integration's updater from selecting another's patch.
    """
    channel = cfg.get("patch_channel", "ragnar-os")
    if channel == "ragnar-os":
        return None
    catalog_name = cfg.get("patch_catalog_file")
    if not isinstance(channel, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,63}", channel):
        raise ValueError("Configured patch channel name is invalid.")
    if not isinstance(catalog_name, str) or not catalog_name:
        raise ValueError("The selected patch channel has no catalog configured.")
    catalog_path = Path(catalog_name).resolve()
    doc = _read_json(str(catalog_path))
    if doc.get("schema") != 1 or doc.get("channel") != channel or not isinstance(doc.get("releases"), list):
        raise ValueError("The selected patch catalog is missing, invalid, or belongs to another channel.")
    root = catalog_path.parent
    releases = []
    for row in doc["releases"]:
        if not isinstance(row, dict):
            continue
        version = row.get("version")
        relative = row.get("patch")
        digest = row.get("sha256")
        if (not isinstance(version, str) or not re.fullmatch(r"\d+\.\d+\.\d+", version)
                or not isinstance(relative, str) or Path(relative).is_absolute()
                or ".." in Path(relative).parts or not isinstance(digest, str)
                or not re.fullmatch(r"[0-9a-f]{64}", digest)):
            continue
        patch_path = (root / relative).resolve()
        if root not in patch_path.parents or not patch_path.is_file():
            continue
        try:
            if hashlib.sha256(patch_path.read_bytes()).hexdigest() != digest:
                continue
        except OSError:
            continue
        releases.append((tuple(int(part) for part in version.split(".")), row, patch_path))
    if not releases:
        raise ValueError("The selected patch channel has no valid, checksum-verified releases.")
    releases.sort(key=lambda item: item[0])
    installed = None
    for _sort, row, patch_path in releases:
        if ragnar_dir and _git_rc(_git(ragnar_dir) + ["apply", "--reverse", "--check", str(patch_path)]) == 0:
            installed = {"version": row["version"], "path": str(patch_path)}
    latest = releases[-1]
    return {"channel": channel, "installed": installed,
            "latest": {"version": latest[1]["version"], "path": str(latest[2])}}


def esptool_path(esptool_dir: str = ESPTOOL_DIR) -> Optional[str]:
    """The esptool install.sh put in its own venv, if it's there."""
    exe = os.path.join(esptool_dir, "bin", "esptool")
    return exe if os.path.isfile(exe) and os.access(exe, os.X_OK) else None


def firmware_readiness(sensor: Optional[dict], latest: Optional[dict] = None,
                       esptool_dir: str = ESPTOOL_DIR) -> Dict[str, object]:
    """Could the sensor be flashed from here now? Read-only. ``sensor``: the
    bridge's status (state, device, chip, fw_version). ``latest``: release.json,
    when an update is out (its firmware checksum is needed then). Returns
    {"ok", "problems", "device"}."""
    problems: List[str] = []
    sensor = sensor if isinstance(sensor, dict) else {}
    device = sensor.get("device") if isinstance(sensor.get("device"), str) else None
    if esptool_path(esptool_dir) is None:
        problems.append("esptool isn't installed, so the sensor can't be flashed from here: run "
                        "cd ~/heimdallr/bridge && sudo bash install.sh (it needs internet), or use the web flasher")
    if sensor.get("state") != "connected" or not device:
        problems.append("The sensor isn't connected to the bridge right now: plug it in, wait a minute, then "
                        "check again")
    elif sensor.get("chip") not in (None, firmware.CHIP):
        problems.append("The sensor says it's an %s; only the XIAO ESP32-C5 can be flashed from here"
                        % str(sensor.get("chip"))[:20])
    if isinstance(latest, dict) and compare(sensor.get("fw_version"), latest.get("firmware")) == "update" \
            and not latest.get("firmware_sha256"):
        problems.append("release.json has no checksum for firmware %s, so it can't be flashed from here: use "
                        "the web flasher" % latest.get("firmware"))
    return {"ok": not problems, "problems": problems, "device": device}


def _read_json(path: Optional[str]) -> object:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8")) if path else None
    except (OSError, ValueError):
        return None


def check(cfg: dict, fw_version: Optional[str], now: Optional[float] = None, fetcher: Fetcher = fetch,
          rc: Runner = _git_rc, out=_git_out, previous: object = None,
          ready: Optional[Callable[[str], dict]] = None, sensor: Optional[dict] = None,
          fw_ready: Optional[Callable[..., dict]] = None,
          upstream: Optional[Callable[[str], dict]] = None,
          ragnar_ready: Optional[Callable[[str], dict]] = None) -> dict:
    """One check. Never raises: a failure is reported in the result, and the
    last good answer from ``previous`` is kept with the time it was got."""
    now = time.time() if now is None else now
    ragnar_dir = cfg.get("ragnar_dir") or ""
    selected_channel = None
    channel_error = None
    if cfg.get("patch_channel", "ragnar-os") != "ragnar-os":
        try:
            selected_channel = patch_channel_state(cfg, ragnar_dir)
        except (OSError, ValueError, TypeError) as exc:
            channel_error = str(exc)
    result = {
        "checked": round(now),
        "ok": False,
        "error": None,
        "installed": {"bridge": __version__, "patch": (selected_channel.get("installed", {}).get("version")
                                                              if selected_channel else patch_version(ragnar_dir)),
                      "firmware": fw_version if isinstance(fw_version, str) else None},
        "ragnar": {"commit": None, "has_min": None},
        "latest": None,
        "latest_checked": None,
    }
    if cfg.get("patch_channel", "ragnar-os") != "ragnar-os":
        result["patch_channel"] = cfg.get("patch_channel")
        if channel_error:
            result["patch_channel_error"] = channel_error
        elif selected_channel:
            result["patch_latest"] = selected_channel["latest"]["version"]
    try:
        latest = parse_manifest(fetcher(MANIFEST_URL))
    except ValueError as exc:
        result["error"] = str(exc)
    except Exception as exc:                # network: DNS, TLS, timeouts, HTTP errors
        result["error"] = "couldn't reach GitHub: %s" % (getattr(exc, "reason", None) or exc)
    else:
        result.update(ok=True, latest=latest, latest_checked=round(now))
        if selected_channel:
            latest["patch"] = selected_channel["latest"]["version"]
        elif channel_error:
            result["error"] = channel_error
            result["ok"] = False
    if not result["ok"] and isinstance(previous, dict) and isinstance(previous.get("latest"), dict):
        result["latest"] = previous["latest"]
        result["latest_checked"] = previous.get("latest_checked")
    if isinstance(result["latest"], dict):
        result["ragnar"] = ragnar_state(ragnar_dir, result["latest"].get("ragnar_min") or "", rc, out)
    # Bridge 0.18.0+: is a newer Ragnar out (read-only ls-remote), and could Update Ragnar run?
    unit = os.path.exists(UPDATE_UNIT)
    if upstream is None and unit:
        upstream = lambda d: ragnar_upstream(d, rc, out)
    if upstream is not None:
        try:
            up = upstream(ragnar_dir)
            result["ragnar"].update({"branch": up.get("branch"), "latest": up.get("latest"),
                                     "state": up.get("state"), "error": up.get("error")})
        except Exception as exc:
            result["ragnar"].update({"state": "unknown", "error": "couldn't check: %s" % exc})
    if ragnar_ready is None and unit:
        if selected_channel:
            installed_patch = selected_channel.get("installed") or {}
            ragnar_ready = (lambda d: ragnar_readiness(d, patch_file=installed_patch["path"])) if installed_patch.get("path") else (
                lambda d: {"ok": False, "problems": ["The installed patch for channel %s is not in its catalog." % selected_channel["channel"]]})
        else:
            ragnar_ready = ragnar_readiness
    if ragnar_ready is not None:
        try:
            r = ragnar_ready(ragnar_dir)
            result["ragnar_ready"] = {"ok": bool(r.get("ok")),
                                      "problems": [str(p) for p in r.get("problems") or []][:5]}
        except Exception as exc:
            result["ragnar_ready"] = {"ok": False, "problems": ["couldn't check: %s" % exc]}
    # One-click updates: only where install.sh set them up (bridge 0.16.0+).
    if ready is None and os.path.exists(UPDATE_UNIT):
        ready = readiness
    if ready is not None:
        try:
            r = ready(ragnar_dir)
            result["ready"] = {"ok": bool(r.get("ok")), "problems": [str(p) for p in r.get("problems") or []][:5]}
        except Exception as exc:            # never let this break the version check
            result["ready"] = {"ok": False, "problems": ["couldn't check: %s" % exc]}
    # Bridge 0.17.0+: could the firmware card's Update button flash the sensor?
    if fw_ready is None and os.path.exists(UPDATE_UNIT):
        fw_ready = firmware_readiness
    if fw_ready is not None:
        try:
            s = dict(sensor) if isinstance(sensor, dict) else {}
            s.setdefault("fw_version", result["installed"]["firmware"])
            r = fw_ready(s, result["latest"])
            result["fw_ready"] = {"ok": bool(r.get("ok")),
                                  "problems": [str(p) for p in r.get("problems") or []][:5]}
        except Exception as exc:
            result["fw_ready"] = {"ok": False, "problems": ["couldn't check: %s" % exc]}
    return result


def save(path: Optional[str], result: dict) -> None:
    if not path:
        return
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)
            fh.write("\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except OSError as exc:
        log.warning("cannot save the update check to %s: %s", path, exc)


def states(result: dict) -> Dict[str, str]:
    """Per part: current / update / ahead / unknown, plus for the patch:
    missing (not applied) and needs_ragnar (the latest patch needs a newer Ragnar)."""
    inst = result.get("installed") or {}
    latest = result.get("latest") or {}
    out = {p: compare(inst.get(p), latest.get(p)) for p in PARTS}
    if inst.get("patch") is None:
        out["patch"] = "missing"
    if out["patch"] in ("update", "missing") and (result.get("ragnar") or {}).get("has_min") is False:
        out["patch"] = "needs_ragnar"
    return out


def _ago(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 90:
        return "just now"
    if seconds < 5400:
        return "%d min ago" % round(seconds / 60)
    if seconds < 172800:
        return "%d h ago" % round(seconds / 3600)
    return "%d days ago" % round(seconds / 86400)


def describe(result: dict, ragnar_dir: str, now: Optional[float] = None) -> List[str]:
    """What the check found, with the commands to run, for --check-updates."""
    now = time.time() if now is None else now
    lines: List[str] = []
    add = lines.append
    if not result.get("ok"):
        add("Update check failed: %s" % result.get("error"))
        if not result.get("latest"):
            return lines
        add("Showing the last answer, from %s." % _ago(now - (result.get("latest_checked") or 0)))
        add("")
    inst = result.get("installed") or {}
    latest = result["latest"]
    st = states(result)
    word = {"current": "up to date", "update": "UPDATE AVAILABLE", "ahead": "newer than the latest release",
            "unknown": "can't tell", "missing": "NOT APPLIED", "needs_ragnar": "NEEDS A NEWER RAGNAR FIRST"}
    shown = {"bridge": inst.get("bridge"), "patch": inst.get("patch"), "firmware": inst.get("firmware")}
    if shown["patch"] == "":
        shown["patch"] = "applied (very old)"
    for part, label in (("bridge", "Bridge"), ("patch", "Ragnar patch"), ("firmware", "Sensor firmware")):
        add("  %-16s %-20s latest %-8s %s" % (label + ":", shown[part] or "not known", latest[part], word[st[part]]))
    rg = result.get("ragnar") or {}
    rg_word = {"current": "up to date", "update": "UPDATE AVAILABLE", "ahead": "newer than its branch"}.get(
        rg.get("state") or "", "")
    add("  %-16s %-20s %s" % ("Ragnar:", rg.get("commit") or "not found at the configured ragnar_dir",
                               ("latest %-8s %s" % (str(rg.get("latest") or "")[:7], rg_word)) if rg_word else
                               (rg.get("error") or "")))

    software = st["bridge"] == "update" or st["patch"] in ("update", "missing")
    if st["patch"] == "needs_ragnar":
        add("")
        add("The latest patch needs Ragnar %s or newer. Update Ragnar first, taking the current patch off" %
            latest["ragnar_min"][:7])
        add("and putting it back as the README says (\"When updating the Ragnar service\"), then check again.")
        software = software or st["bridge"] == "update"
    if software:
        add("")
        add("To update, on the Pi:")
        add("  cd ~/heimdallr && git pull")
        if st["bridge"] == "update":
            add("  cd bridge && sudo bash install.sh")
        if st["patch"] == "update":
            add("Then swap the Ragnar patch as the README says (\"Updating Heimdallr\", step 2), in %s." %
                (ragnar_dir or "Ragnar's folder"))
        elif st["patch"] == "missing":
            add("The patch isn't applied, so the Heimdallr tab is missing. If Ragnar was just updated, put it")
            add("back as the README says (\"When updating the Ragnar service\", step 4), in %s." %
                (ragnar_dir or "Ragnar's folder"))
    fw_ready = result.get("fw_ready")
    if st["firmware"] == "update":
        add("")
        if isinstance(fw_ready, dict) and fw_ready.get("ok"):
            add("Sensor firmware: press Update on the tab's Firmware card, or run")
            add("  cd /opt/heimdallr/bridge && sudo python3 -m heimdallr_bridge --update-firmware")
            add("Or flash the XIAO from a computer with the web flasher,")
        else:
            add("Sensor firmware: flash the XIAO from a computer with the web flasher,")
        add("  https://babular-24365.github.io/heimdallr/flasher/")
        add("leaving \"Erase everything first\" unticked so it keeps its settings.")
    if not software and st["firmware"] != "update" and st["patch"] != "needs_ragnar":
        add("")
        add("Everything is up to date.")
    ready = result.get("ready")
    if isinstance(ready, dict):
        add("")
        if ready.get("ok"):
            add("One-click updates: ready (the Update button, or sudo python3 -m heimdallr_bridge --update).")
        else:
            add("One-click updates: not possible right now:")
            for p in ready.get("problems") or []:
                add("  - %s" % p)
    rr = result.get("ragnar_ready")
    if rg.get("state") == "update":
        add("")
        add("Ragnar: a newer commit is out. Press Update Ragnar on the tab's Ragnar card, or run")
        add("  cd /opt/heimdallr/bridge && sudo python3 -m heimdallr_bridge --update-ragnar")
        add("It takes the patch off, updates Ragnar, puts the patch back and restarts Ragnar, and")
        add("first checks that the patch fits the new Ragnar. Ragnar's own Update button can drop the patch.")
    if isinstance(rr, dict):
        if rr.get("ok"):
            add("Ragnar updates from the tab: ready.")
        else:
            add("Ragnar updates from the tab: not possible right now:")
            for p in rr.get("problems") or []:
                add("  - %s" % p)
    if isinstance(fw_ready, dict):
        if fw_ready.get("ok"):
            add("Firmware updates from the tab: ready.")
        else:
            add("Firmware updates from the tab: not possible right now:")
            for p in fw_ready.get("problems") or []:
                add("  - %s" % p)
    return lines


def sensor_of(status: object) -> Dict[str, object]:
    """The bridge status fields the firmware checks need."""
    status = status if isinstance(status, dict) else {}
    return {k: status.get(k) for k in ("state", "device", "chip", "fw_version")}


def main(cfg: dict) -> int:
    status = _read_json(cfg.get("status_file"))
    fw = status.get("fw_version") if isinstance(status, dict) else None
    path = cfg.get("updates_file")
    result = check(cfg, fw, previous=_read_json(path), sensor=sensor_of(status))
    if os.access(os.path.dirname(path or "") or ".", os.W_OK):
        save(path, result)
    print("Heimdallr update check (nothing is installed)")
    print("")
    print("\n".join(describe(result, cfg.get("ragnar_dir") or "")))
    return 0 if result["ok"] else 1


class UpdateChecker:
    """Runs checks in the background for the service: at start, every 6 hours
    while ``check_updates`` is on, and whenever the tab asks."""

    def __init__(self, path: Optional[str], clock: Callable[[], float] = time.time,
                 checker: Callable[..., dict] = check) -> None:
        self.path = path
        self.clock = clock
        self.checker = checker
        self._thread: Optional[threading.Thread] = None
        self._started = clock()
        last = _read_json(path)
        self._last = last.get("checked") if isinstance(last, dict) and isinstance(last.get("checked"), (int, float)) else 0
        self._next_auto = self._started + FIRST_CHECK_S

    def busy(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def due(self, cfg: dict) -> bool:
        now = self.clock()
        req = cfg.get("update_check_request")
        at = req.get("at") if isinstance(req, dict) else None
        if isinstance(at, (int, float)) and at > self._last and now - self._last >= MIN_GAP_S:
            return True                     # the tab's button: checked even with automatic checks off
        return cfg.get("check_updates", True) is not False and now >= self._next_auto

    def poll(self, cfg: dict, fw_version: Optional[str], sensor: Optional[dict] = None) -> bool:
        """Start a check if one is due; True if it started."""
        if self.busy() or not self.due(cfg):
            return False
        now = self.clock()
        self._last = now
        self._next_auto = now + CHECK_EVERY_S
        self._thread = threading.Thread(target=self._run, args=(dict(cfg), fw_version, sensor), daemon=True,
                                        name="heimdallr-updates")
        self._thread.start()
        return True

    def _run(self, cfg: dict, fw_version: Optional[str], sensor: Optional[dict] = None) -> None:
        result = self.checker(cfg, fw_version, now=self.clock(), previous=_read_json(self.path), sensor=sensor)
        save(self.path, result)
        if result.get("ok"):
            st = states(result)
            log.info("update check: %s", ", ".join("%s %s" % (p, st[p]) for p in PARTS))
        else:
            self._next_auto = min(self._next_auto, self.clock() + RETRY_S)
            log.info("update check failed: %s", result.get("error"))
