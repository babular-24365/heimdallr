"""Update check: is a newer bridge, Ragnar patch or sensor firmware out?

    python3 -m heimdallr_bridge --check-updates     # check now, print what to run

This only checks. Nothing is downloaded or installed apart from one small file,
``release.json`` from the Heimdallr repository, which lists the latest versions
and the oldest Ragnar commit the latest patch fits. The address is fixed here;
nothing a user or a web page sends can change it.

The service checks once a minute after it starts and then every 6 hours, unless
``check_updates`` is false in the config. The Ragnar tab's "Check for updates"
button sets ``update_check_request`` in the config, which the service answers
with a check whether automatic checks are on or off. Each check is saved to
``updates.json``, which the tab and ``--report`` read.
"""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import threading
import time
import urllib.request
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence

from . import __version__

log = logging.getLogger("heimdallr.updates")

MANIFEST_URL = "https://raw.githubusercontent.com/babular-24365/heimdallr/main/release.json"
CHECK_EVERY_S = 6 * 3600
FIRST_CHECK_S = 60          # after the service starts: time for the sensor to say its firmware version
MIN_GAP_S = 20              # a button pressed again within this many seconds is answered by the last check
RETRY_S = 15 * 60           # after a failed automatic check
TIMEOUT_S = 15
MAX_BYTES = 64 * 1024
PARTS = ("bridge", "patch", "firmware")

_VER_RE = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}$")
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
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
    return out


def fetch(url: str = MANIFEST_URL) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "heimdallr-bridge/%s" % __version__,
                                               "Cache-Control": "no-cache"})
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp:     # nosec: fixed https URL
        return resp.read(MAX_BYTES + 1)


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
    return ["git", "-c", "safe.directory=" + ragnar_dir, "-C", ragnar_dir]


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


def _read_json(path: Optional[str]) -> object:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8")) if path else None
    except (OSError, ValueError):
        return None


def check(cfg: dict, fw_version: Optional[str], now: Optional[float] = None, fetcher: Fetcher = fetch,
          rc: Runner = _git_rc, out=_git_out, previous: object = None) -> dict:
    """One check. Never raises: a failure is reported in the result, and the
    last good answer from ``previous`` is kept with the time it was got."""
    now = time.time() if now is None else now
    ragnar_dir = cfg.get("ragnar_dir") or ""
    result = {
        "checked": round(now),
        "ok": False,
        "error": None,
        "installed": {"bridge": __version__, "patch": patch_version(ragnar_dir),
                      "firmware": fw_version if isinstance(fw_version, str) else None},
        "ragnar": {"commit": None, "has_min": None},
        "latest": None,
        "latest_checked": None,
    }
    try:
        latest = parse_manifest(fetcher(MANIFEST_URL))
    except ValueError as exc:
        result["error"] = str(exc)
    except Exception as exc:                # network: DNS, TLS, timeouts, HTTP errors
        result["error"] = "couldn't reach GitHub: %s" % (getattr(exc, "reason", None) or exc)
    else:
        result.update(ok=True, latest=latest, latest_checked=round(now))
    if not result["ok"] and isinstance(previous, dict) and isinstance(previous.get("latest"), dict):
        result["latest"] = previous["latest"]
        result["latest_checked"] = previous.get("latest_checked")
    if isinstance(result["latest"], dict):
        result["ragnar"] = ragnar_state(ragnar_dir, result["latest"].get("ragnar_min") or "", rc, out)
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
    add("  %-16s %s" % ("Ragnar:", rg.get("commit") or "not found at the configured ragnar_dir"))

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
    if st["firmware"] == "update":
        add("")
        add("Sensor firmware: flash the XIAO from a computer with the web flasher,")
        add("  https://babular-24365.github.io/heimdallr/flasher/")
        add("leaving \"Erase everything first\" unticked so it keeps its settings.")
    if not software and st["firmware"] != "update" and st["patch"] != "needs_ragnar":
        add("")
        add("Everything is up to date.")
    return lines


def main(cfg: dict) -> int:
    status = _read_json(cfg.get("status_file"))
    fw = status.get("fw_version") if isinstance(status, dict) else None
    path = cfg.get("updates_file")
    result = check(cfg, fw, previous=_read_json(path))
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

    def poll(self, cfg: dict, fw_version: Optional[str]) -> bool:
        """Start a check if one is due; True if it started."""
        if self.busy() or not self.due(cfg):
            return False
        now = self.clock()
        self._last = now
        self._next_auto = now + CHECK_EVERY_S
        self._thread = threading.Thread(target=self._run, args=(dict(cfg), fw_version), daemon=True,
                                        name="heimdallr-updates")
        self._thread.start()
        return True

    def _run(self, cfg: dict, fw_version: Optional[str]) -> None:
        result = self.checker(cfg, fw_version, now=self.clock(), previous=_read_json(self.path))
        save(self.path, result)
        if result.get("ok"):
            st = states(result)
            log.info("update check: %s", ", ".join("%s %s" % (p, st[p]) for p in PARTS))
        else:
            self._next_auto = min(self._next_auto, self.clock() + RETRY_S)
            log.info("update check failed: %s", result.get("error"))
