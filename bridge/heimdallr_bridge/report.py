"""A privacy-safe setup report for testers and bug reports.

    python3 -m heimdallr_bridge --report             # counts, versions, settings
    python3 -m heimdallr_bridge --report --with-log  # plus the bridge log, masked

The default report contains **no** MAC addresses, network names, IP addresses,
hostnames or device names: only versions, settings and counts, so it is safe to
paste as it is. ``--with-log`` adds the last lines of the bridge's journal with
MACs, IPs and every network and device name Heimdallr or Ragnar knows replaced
by placeholders (MAC-1, IP-1, NAME-1, ...). That masking is best-effort, so the
report asks for a quick look before sharing.
"""

from __future__ import annotations

import json
import os
import platform
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence

from . import __version__
from .aps import band

Runner = Callable[[Sequence[str]], Optional[str]]

MAC_RE = re.compile(r"\b[0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5}\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PMF_WORD = {0: "off", 1: "optional", 2: "required"}


def _run(cmd: Sequence[str]) -> Optional[str]:
    try:
        out = subprocess.run(list(cmd), capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.strip() if out.returncode == 0 else None


def _read_json(path: Optional[str]) -> object:
    if not path:
        return None
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _read_text(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip("\x00\n ")
    except OSError:
        return ""


def _tail_jsonl(path: Optional[str], max_bytes: int = 2 * 1024 * 1024) -> List[dict]:
    if not path:
        return []
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - max_bytes))
            lines = fh.read().decode("utf-8", errors="replace").splitlines()
    except OSError:
        return []
    if size > max_bytes and lines:
        lines = lines[1:]
    out = []
    for line in lines:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict):
            out.append(rec)
    return out


def _counts(c: Counter) -> str:
    return ", ".join("%s %d" % (k, n) for k, n in sorted(c.items(), key=lambda kv: (-kv[1], str(kv[0])))) or "none"


# -- system ---------------------------------------------------------------------

def _os_name(os_release: str) -> str:
    for line in _read_text(os_release).splitlines():
        if line.startswith("PRETTY_NAME="):
            return line.split("=", 1)[1].strip('"')
    return platform.platform()


def usb_serial_devices(sys_root: str = "/sys/class/tty") -> List[str]:
    """'ttyACM0 303a:1001 USB JTAG/serial debug unit' for each USB serial port.
    Vendor/product IDs and product names only: never serial numbers."""
    base = Path(sys_root)
    if not base.is_dir():
        return []
    out = []
    for tty in sorted(base.iterdir()):
        if not (tty.name.startswith("ttyACM") or tty.name.startswith("ttyUSB")):
            continue
        try:
            node = (tty / "device").resolve()
        except OSError:
            continue
        for _ in range(6):
            if (node / "idVendor").is_file():
                vid = _read_text(str(node / "idVendor"))
                pid = _read_text(str(node / "idProduct"))
                product = _read_text(str(node / "product")) or "?"
                out.append("%s %s:%s %s" % (tty.name, vid, pid, product[:40]))
                break
            if node.parent == node:
                break
            node = node.parent
    return out


def _update_line(cfg: dict, now: float) -> str:
    from .updates import states
    auto = "" if cfg.get("check_updates", True) is not False else " (automatic checks off)"
    last = _read_json(cfg.get("updates_file"))
    if not isinstance(last, dict) or not isinstance(last.get("checked"), (int, float)):
        return "not run yet" + auto
    age = now - last["checked"]
    when = "within the hour" if age < 3600 else "%d h ago" % (age // 3600)
    if not isinstance(last.get("latest"), dict):
        return "failed %s: %s%s" % (when, last.get("error") or "?", auto)
    latest = last["latest"]
    st = states(last)
    behind = [p for p in ("bridge", "patch", "firmware") if st[p] in ("update", "missing", "needs_ragnar")]
    text = "latest bridge %s, patch %s, firmware %s; %s" % (
        latest.get("bridge"), latest.get("patch"), latest.get("firmware"),
        ("update: " + ", ".join(behind)) if behind else "up to date")
    if not last.get("ok"):
        text += "; last check failed %s" % when
    else:
        text += " (checked %s)" % when
    return text + auto


# -- the report -------------------------------------------------------------------

def build_report(cfg: dict, now: Optional[float] = None, run: Runner = _run,
                 sys_root: str = "/sys/class/tty", os_release: str = "/etc/os-release",
                 model_path: str = "/proc/device-tree/model") -> str:
    now = time.time() if now is None else now
    lines: List[str] = []
    add = lines.append

    add("Heimdallr report (counts and versions only: safe to share as it is)")
    add("Generated: %s" % time.strftime("%Y-%m-%d %H:%M", time.localtime(now)))
    add("")
    add("System")
    add("  Bridge:          %s (Python %s)" % (__version__, platform.python_version()))
    add("  Device:          %s" % (_read_text(model_path) or platform.machine()))
    add("  OS:              %s" % _os_name(os_release))
    service = run(["systemctl", "is-active", "heimdallr-bridge"])
    add("  Bridge service:  %s" % (service or "unknown (not installed, or no systemd)"))
    ragnar_dir = cfg.get("ragnar_dir") or ""
    # Under sudo, git refuses a repository owned by another user ("dubious
    # ownership"); trust this one folder for this read-only call only.
    ragnar = run(["git", "-c", "safe.directory=" + ragnar_dir, "-C", ragnar_dir,
                  "log", "-1", "--format=%h %cs"]) if ragnar_dir else None
    add("  Ragnar:          %s" % (ragnar or "not found at the configured ragnar_dir"))
    view = _read_text(str(Path(ragnar_dir, "heimdallr_view.py"))) if ragnar_dir else ""
    if view:
        m = re.search(r"^VERSION = '([^']+)'", view, re.MULTILINE)
        add("  Ragnar patch:    %s" % ("%s applied" % m.group(1) if m else "applied (before 0.5.0)"))
    else:
        add("  Ragnar patch:    not applied")
    usb = usb_serial_devices(sys_root)
    add("  USB serial:      %s" % ("; ".join(usb) if usb else "none found"))
    add("  Update check:    %s" % _update_line(cfg, now))

    status = _read_json(cfg.get("status_file"))
    status = status if isinstance(status, dict) else {}
    hb = status.get("heartbeat") if isinstance(status.get("heartbeat"), dict) else {}
    add("")
    add("Sensor")
    if status:
        heard = status.get("last_heard")
        age = "%ds ago" % (now - heard) if isinstance(heard, (int, float)) else "never"
        add("  State:           %s, last heard %s" % (status.get("state") or "?", age))
        stuck = status.get("sensor_stuck")
        if isinstance(stuck, dict) and status.get("state") == "searching":
            add("  NOT ANSWERING:   plugged in, silent for %s s after %s remote reset(s); replug it"
                % (stuck.get("silent_s", "?"), stuck.get("resets", "?")))
        add("  Firmware:        %s on %s" % (status.get("fw_version") or "?", status.get("chip") or "?"))
        up = hb.get("up_ms")
        add("  Uptime:          %s" % ("%.1f h" % (up / 3600000.0) if isinstance(up, (int, float)) else "?"))
        add("  Since start:     %s mgmt frames, %s deauth/disassoc, %s dropped" % (
            hb.get("mgmt", "?"), hb.get("frames", "?"), hb.get("dropped", "?")))
        focus = status.get("focus_channels")
        add("  Listening:       %s" % ("focused on %d of your channel(s)" % len(focus) if focus
                                       else "hopping %s channel(s)" % hb.get("n_channels", "?")))
        if focus:
            sweep = status.get("sweep_s")
            if sweep is None:
                add("  Sweep:           not in this firmware (0.5.0 or later): other channels go unheard")
            elif sweep:
                add("  Sweep:           one other channel every %d s, %s visit(s) so far" % (sweep, hb.get("sweeps", "?")))
            else:
                add("  Sweep:           off: other channels go unheard")
        deep = status.get("deep") if isinstance(status.get("deep"), dict) else {}
        if deep.get("supported"):
            hs = status.get("handshakes") if isinstance(status.get("handshakes"), dict) else {}
            add("  Handshakes:      %s data frames checked, %s handshake messages (%s dropped), %s full handshakes" % (
                hb.get("data", "?"), hb.get("eap", "?"), hb.get("eap_dropped", "?"), hs.get("full_handshakes", "?")))
            add("  PMKIDs:          %s first messages with a PMKID, %s unanswered" % (
                hs.get("pmkid_m1", "?"), hs.get("unanswered", "?")))
        elif status.get("fw_version"):
            add("  Handshakes:      not in this firmware (0.7.0 or later)")
    else:
        add("  No status file yet: the bridge hasn't run, or can't write %s" % cfg.get("status_file"))

    alerts = cfg.get("alerts") or {}
    add("")
    add("Settings")
    add("  Alert profile:   %s" % alerts.get("profile", "?"))
    add("  Your networks:   %d" % len(cfg.get("own_ssids") or []))
    add("  Trusted/untrusted by hand: %d / %d" % (len(cfg.get("trusted_bssids") or []),
                                                  len(cfg.get("distrusted_bssids") or [])))
    add("  Channel focus:   %s" % (("on, sweep " + ("on" if cfg.get("focus_sweep", True) else "off"))
                                     if cfg.get("focus_own_channels") else "off"))
    add("  Handshake watch: %s" % ("on" if cfg.get("watch_handshakes", True) else "off"))
    add("  Leak check:      %s" % ("on" if cfg.get("pnl_check") else "off"))
    add("  Watch/ignore/known entries: %d / %d / %d" % (len(alerts.get("watch") or []),
                                                       len(alerts.get("ignore") or []),
                                                       len(cfg.get("known") or {})))

    aps = _read_json(cfg.get("aps_file"))
    aps = aps if isinstance(aps, dict) else {}
    vals = [a for a in aps.values() if isinstance(a, dict)]
    trust = _read_json(cfg.get("trust_file"))
    learned = trust.get("learned") if isinstance(trust, dict) and isinstance(trust.get("learned"), dict) else {}
    own = set(cfg.get("own_ssids") or [])
    own_radios = [b for b, a in aps.items() if isinstance(a, dict) and a.get("ssid") in own]
    trusted = set(learned) | {b.lower() for b in cfg.get("trusted_bssids") or [] if isinstance(b, str)}
    add("")
    add("Access points heard")
    add("  Radios:          %d (%s)" % (len(vals), _counts(Counter(band(a.get("ch")) for a in vals))))
    add("  Security:        %s" % _counts(Counter(a.get("sec") or "?" for a in vals)))
    add("  PMF:             %s" % _counts(Counter(PMF_WORD.get(a.get("pmf"), "?") for a in vals)))
    week = [c for a in vals for c in (a.get("sec_changes") or [])
            if isinstance(c, dict) and isinstance(c.get("ts"), (int, float)) and c["ts"] >= now - 7 * 86400]
    if week:
        add("  Security changed: %d time(s) on %d radio(s) in 7 days" % (
            len(week), sum(1 for a in vals if any(c in week for c in (a.get("sec_changes") or [])))))
    add("  Hidden:          %d" % sum(1 for a in vals if a.get("hidden")))
    if any("wps" in a for a in vals):
        add("  WPS on:          %d, TKIP allowed: %d, 802.11r: %d" % (
            sum(1 for a in vals if (a.get("wps") or 0) > 0), sum(1 for a in vals if a.get("tkip")),
            sum(1 for a in vals if a.get("ft"))))
    else:
        add("  WPS/TKIP:        not reported by this firmware (0.5.0 or later)")
    add("  Your radios:     %d (%d trusted)" % (len(own_radios), sum(1 for b in own_radios if b in trusted)))

    clients = _read_json(cfg.get("clients_file"))
    clients = clients if isinstance(clients, dict) else {}
    state = Counter()
    for c in clients.values():
        if not isinstance(c, dict):
            continue
        ap_pmf = (aps.get(c.get("bssid")) or {}).get("pmf")
        if not c.get("rsn"):
            state["open/WPA"] += 1
        elif (c.get("pmf") or 0) >= 1:
            state["ready"] += 1
        elif ap_pmf == 0:
            state["unknown"] += 1
        else:
            state["would lose Wi-Fi"] += 1
    add("")
    add("Devices")
    add("  Seen joining:    %d (%s)" % (len(clients), _counts(state)))
    add("  Private address: %d" % sum(1 for c in clients.values() if isinstance(c, dict) and c.get("match") == "private"))
    tl = _read_json(cfg.get("timeline_file"))
    tl = tl if isinstance(tl, dict) else {}
    kinds = Counter(e.get("kind") for d in tl.values() if isinstance(d, dict)
                    for e in d.get("events") or [] if isinstance(e, dict))
    add("  Timeline:        %d device(s), events: %s" % (len(tl), _counts(kinds)))

    findings = [f for f in _tail_jsonl(cfg.get("watchtower_log")) if isinstance(f.get("ts"), (int, float))]
    add("")
    add("Findings")
    for label, span in (("Last 24 h", 86400), ("Last 7 days", 7 * 86400)):
        recent = [f for f in findings if f["ts"] >= now - span and f.get("detector") != "heimdallr_test"]
        add("  %-16s %d (%s)" % (label + ":", len(recent), _counts(Counter(f.get("severity") or "?" for f in recent))))
        if recent:
            add("    by detector:   %s" % _counts(Counter(f.get("detector") or "?" for f in recent)))
    return "\n".join(lines)


# -- the masked log -------------------------------------------------------------

def known_names(cfg: dict, directory=None) -> List[str]:
    """Every network and device name Heimdallr or Ragnar knows, longest first,
    so masking replaces 'Office WiFi 5G' before 'Office WiFi'."""
    names = set(cfg.get("own_ssids") or [])
    aps = _read_json(cfg.get("aps_file"))
    for a in (aps.values() if isinstance(aps, dict) else []):
        if isinstance(a, dict) and a.get("ssid"):
            names.add(a["ssid"])
    for path in (cfg.get("clients_file"), cfg.get("timeline_file")):
        data = _read_json(path)
        for c in (data.values() if isinstance(data, dict) else []):
            if isinstance(c, dict):
                names.update(v for v in (c.get("name"), c.get("ssid")) if v)
                identity = c.get("identity")
                if isinstance(identity, dict):
                    for field in ("display_name", "hostname"):
                        value = identity.get(field)
                        if isinstance(value, str):
                            names.add(value)
                names.update(n for n in c.get("networks") or [] if isinstance(n, str))
    for v in (cfg.get("known") or {}).values():
        if isinstance(v, str):
            names.add(v)
    if directory is not None:
        try:
            for d in directory.devices():
                names.update(v for v in (d.name, d.hostname, d.label, d.network) if v)
        except Exception:
            pass
    # Very short names would mask ordinary words; skip them.
    return sorted((n for n in names if isinstance(n, str) and len(n.strip()) >= 3), key=len, reverse=True)


def mask(text: str, names: Iterable[str]) -> str:
    seen: Dict[str, str] = {}

    def token(kind: str, value: str) -> str:
        key = kind + ":" + value.lower()
        if key not in seen:
            seen[key] = "%s-%d" % (kind, sum(1 for k in seen if k.startswith(kind + ":")) + 1)
        return seen[key]

    text = MAC_RE.sub(lambda m: token("MAC", m.group(0).replace("-", ":")), text)
    text = IP_RE.sub(lambda m: token("IP", m.group(0)), text)
    for name in names:
        text = re.sub(re.escape(name), lambda m, n=name: token("NAME", n), text, flags=re.IGNORECASE)
    return text


def log_tail(cfg: dict, run: Runner = _run, lines: int = 50, directory=None) -> str:
    raw = run(["journalctl", "-u", "heimdallr-bridge", "-n", str(lines), "--no-pager", "-o", "short-iso"])
    if raw is None:
        return "Bridge log: not available (needs systemd and permission to read the journal; try with sudo)."
    body = mask(raw, known_names(cfg, directory))
    return ("Bridge log, last %d lines (MACs, IPs and known names masked as MAC-n, IP-n, NAME-n;\n"
            "masking is best-effort: please glance over it before sharing)\n%s" % (lines, body))


def main(cfg: dict, with_log: bool = False, directory=None) -> int:
    print(build_report(cfg))
    if with_log:
        print()
        print(log_tail(cfg, directory=directory))
    return 0
