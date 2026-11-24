"""Label MAC addresses with the devices Ragnar already knows. Read-only.

Sources, all on the Ragnar Pi:

* Ragnar's per-network SQLite databases, ``<ragnar>/data/networks/<slug>/db/<slug>.db``,
  table ``hosts`` (mac, ip, hostname, vendor, status, last_seen). This is the
  list behind Ragnar's network view. Opened with ``mode=ro``; Ragnar runs the
  databases in WAL mode, so reading never blocks its scanner.
* ``<ragnar>/data/asset_meta.json``: names (labels) you assign in Ragnar's Asset
  Inventory, keyed by MAC. A label wins over the hostname.
* Optional ``known`` entries from Heimdallr's own config: MAC or MAC-prefix to
  name. Useful for AP radios (BSSIDs), which Ragnar never sees directly.

Ragnar only sees devices on networks the Pi is connected to, so clients on a
separate guest network/VLAN won't be found. Those that use private (randomized)
addresses are labelled as such.

Usage on the Pi::

    python3 -m heimdallr_bridge.ragnar_devices list
    python3 -m heimdallr_bridge.ragnar_devices lookup aa:bb:cc:dd:ee:ff
    python3 -m heimdallr_bridge.ragnar_devices annotate capture.jsonl
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional

DEFAULT_RAGNAR_DIR = "/home/ragnar/Ragnar"
BROADCAST = "ff:ff:ff:ff:ff:ff"
_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_EMPTY = {"", "unknown", "none", "null", "n/a"}


# --------------------------------------------------------------------------- MAC helpers

def norm_mac(value: object) -> Optional[str]:
    """Lowercase, colon-separated MAC, or None if it isn't one."""
    if not isinstance(value, str):
        return None
    mac = value.strip().lower().replace("-", ":")
    return mac if _MAC_RE.match(mac) else None


def norm_prefix(value: object) -> Optional[str]:
    """A MAC prefix of 1-6 bytes, e.g. 'f0:9f:c2' or 'f0:9f:c2:10:3a'."""
    if not isinstance(value, str):
        return None
    p = value.strip().lower().replace("-", ":").rstrip(":")
    return p if re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){0,5}$", p) else None


def is_group(mac: str) -> bool:
    """Multicast/broadcast address (I/G bit set)."""
    return bool(int(mac[:2], 16) & 0x01)


def is_private(mac: str) -> bool:
    """Locally administered address: phones' private/randomized MACs, and
    the extra BSSIDs APs make for additional SSIDs."""
    return bool(int(mac[:2], 16) & 0x02)


def is_placeholder(mac: str) -> bool:
    """Ragnar's stand-ins for hosts without a real MAC (00:00:... )."""
    return mac.startswith("00:00:")


def family_key(mac: str) -> str:
    """First five bytes with the locally-administered bit cleared.

    An AP's BSSIDs usually differ from its device MAC only in the last byte,
    and extra-SSID BSSIDs often set the locally-administered bit, so this groups
    an AP's radios with the device Ragnar knows. A heuristic, reported as "near".
    """
    first = int(mac[:2], 16) & ~0x02
    return "%02x%s" % (first, mac[2:14])


# --------------------------------------------------------------------------- data

@dataclass
class Device:
    mac: str
    name: str                 # best display name
    ip: str = ""
    hostname: str = ""
    vendor: str = ""
    label: str = ""           # from Ragnar's Asset Inventory
    network: str = ""         # SSID / network the device was seen on
    status: str = ""
    last_seen: str = ""
    source: str = "ragnar"    # ragnar | config


@dataclass
class Match:
    mac: str
    kind: str                 # exact | config | near | broadcast | private | unknown | invalid
    label: str                # short text for display
    device: Optional[Device] = None

    def to_dict(self) -> dict:
        d = {"mac": self.mac, "match": self.kind, "label": self.label}
        if self.device is not None:
            dev = self.device
            for key in ("name", "ip", "hostname", "vendor", "network"):
                val = getattr(dev, key)
                if val:
                    d[key] = val
        return d


def _clean(value: object) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    return "" if text.lower() in _EMPTY else text


def _best_name(label: str, hostname: str, vendor: str, ip: str, mac: str) -> str:
    for candidate in (label, hostname):
        if candidate:
            return candidate
    if vendor and ip:
        return "%s device (%s)" % (vendor, ip)
    return vendor or ip or mac


# --------------------------------------------------------------------------- directory

class DeviceDirectory:
    """MAC -> device lookups backed by Ragnar's data. Reloads at most every
    ``refresh_s`` seconds; never writes anything."""

    def __init__(
        self,
        ragnar_dir: str = DEFAULT_RAGNAR_DIR,
        known: Optional[Dict[str, str]] = None,
        refresh_s: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.ragnar_dir = Path(ragnar_dir)
        self.refresh_s = refresh_s
        self._clock = clock
        self._loaded_at: Optional[float] = None
        self._by_mac: Dict[str, Device] = {}
        self._by_family: Dict[str, Device] = {}
        self._known: List[tuple] = []  # (prefix, name), longest prefix first
        self.warnings: List[str] = []
        for key, name in (known or {}).items():
            prefix = norm_prefix(key)
            if prefix and isinstance(name, str) and name.strip():
                self._known.append((prefix, name.strip()))
        self._known.sort(key=lambda kv: len(kv[0]), reverse=True)

    # -- loading -----------------------------------------------------------

    def refresh(self, force: bool = False) -> None:
        now = self._clock()
        if not force and self._loaded_at is not None and now - self._loaded_at < self.refresh_s:
            return
        warnings: List[str] = []
        devices = self._load_hosts(warnings)
        labels = self._load_labels(warnings)

        by_mac: Dict[str, Device] = {}
        for dev in devices:
            dev.label = labels.get(dev.mac, "")
            dev.name = _best_name(dev.label, dev.hostname, dev.vendor, dev.ip, dev.mac)
            current = by_mac.get(dev.mac)
            if current is None or _prefer(dev, current):
                by_mac[dev.mac] = dev

        # Labelled devices that Ragnar's databases don't (or no longer) list.
        for mac, label in labels.items():
            if mac not in by_mac:
                by_mac[mac] = Device(mac=mac, name=label, label=label, source="ragnar")

        by_family: Dict[str, Device] = {}
        for dev in by_mac.values():
            by_family.setdefault(family_key(dev.mac), dev)

        self._by_mac, self._by_family = by_mac, by_family
        self.warnings = warnings
        self._loaded_at = now

    def _network_dbs(self) -> Iterable[tuple]:
        base = self.ragnar_dir / "data" / "networks"
        if not base.is_dir():
            return []
        found = []
        for db in sorted(base.glob("*/db/*.db")):
            net_dir = db.parent.parent
            name = net_dir.name
            ssid_file = net_dir / "ssid.txt"
            try:
                ssid = ssid_file.read_text(encoding="utf-8").strip()
                if ssid:
                    name = ssid
            except OSError:
                pass
            found.append((db, name))
        return found

    def _load_hosts(self, warnings: List[str]) -> List[Device]:
        dbs = list(self._network_dbs())
        if not dbs:
            warnings.append("no Ragnar network databases under %s" % (self.ragnar_dir / "data" / "networks"))
        devices: List[Device] = []
        for path, network in dbs:
            try:
                devices.extend(_read_hosts(path, network))
            except sqlite3.Error as exc:
                warnings.append("could not read %s: %s" % (path, exc))
        return devices

    def _load_labels(self, warnings: List[str]) -> Dict[str, str]:
        path = self.ragnar_dir / "data" / "asset_meta.json"
        if not path.is_file():
            return {}
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            warnings.append("could not read %s: %s" % (path, exc))
            return {}
        labels: Dict[str, str] = {}
        if isinstance(raw, dict):
            for key, meta in raw.items():
                mac = norm_mac(key)
                if mac and isinstance(meta, dict):
                    label = _clean(meta.get("label"))
                    if label:
                        labels[mac] = label
        return labels

    # -- lookups -----------------------------------------------------------

    def devices(self) -> List[Device]:
        self.refresh()
        return sorted(self._by_mac.values(), key=lambda d: (d.network, d.name.lower()))

    def lookup(self, value: object) -> Match:
        self.refresh()
        mac = norm_mac(value)
        if mac is None:
            return Match(mac=str(value), kind="invalid", label=str(value))
        if mac == BROADCAST:
            return Match(mac=mac, kind="broadcast", label="everyone (broadcast)")

        dev = self._by_mac.get(mac)
        if dev is not None:
            return Match(mac=mac, kind="exact", label=dev.name, device=dev)

        for prefix, name in self._known:
            if mac.startswith(prefix):
                return Match(mac=mac, kind="config", label=name,
                             device=Device(mac=mac, name=name, source="config"))

        if not is_group(mac):
            near = self._by_family.get(family_key(mac))
            if near is not None:
                return Match(mac=mac, kind="near", label="%s (likely a radio of this device)" % near.name,
                             device=near)

        if is_group(mac):
            return Match(mac=mac, kind="unknown", label="group address")
        if is_private(mac):
            return Match(mac=mac, kind="private", label="private (randomized) address")
        return Match(mac=mac, kind="unknown", label="unknown device")

    def annotate(self, record: dict) -> dict:
        """Adds ``<field>_who`` entries to a Heimdallr ``df`` record."""
        out = dict(record)
        for key in ("src", "dst", "bssid"):
            if key in record:
                out[key + "_who"] = self.lookup(record[key]).to_dict()
        return out


def _prefer(new: Device, old: Device) -> bool:
    """When a MAC appears in several network databases, keep the live, newest one."""
    new_alive = new.status in ("alive", "up")
    old_alive = old.status in ("alive", "up")
    if new_alive != old_alive:
        return new_alive
    return (new.last_seen or "") > (old.last_seen or "")


def _read_hosts(path: Path, network: str) -> List[Device]:
    uri = path.resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5)
    try:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(hosts)")}
        if "mac" not in cols:
            return []
        wanted = [c for c in ("mac", "ip", "hostname", "vendor", "status", "last_seen") if c in cols]
        rows = conn.execute("SELECT %s FROM hosts" % ", ".join(wanted)).fetchall()
    finally:
        conn.close()

    devices = []
    for row in rows:
        rec = dict(zip(wanted, row))
        mac = norm_mac(rec.get("mac"))
        if mac is None or is_placeholder(mac) or is_group(mac):
            continue
        devices.append(Device(
            mac=mac,
            name="",
            ip=_clean(rec.get("ip")),
            hostname=_clean(rec.get("hostname")),
            vendor=_clean(rec.get("vendor")),
            network=network,
            status=_clean(rec.get("status")),
            last_seen=_clean(rec.get("last_seen")),
        ))
    return devices


# --------------------------------------------------------------------------- CLI

def _load_config(path: Optional[str]) -> dict:
    if not path:
        return {}
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _iter_records(source: str) -> Iterable[dict]:
    fh = sys.stdin if source == "-" else open(source, encoding="utf-8", errors="replace")
    try:
        for line in fh:
            line = line.strip()
            brace = line.find("{")
            if brace < 0:
                continue  # boot text and other non-JSON lines
            try:
                rec = json.loads(line[brace:])
            except ValueError:
                continue
            if isinstance(rec, dict):
                yield rec
    finally:
        if fh is not sys.stdin:
            fh.close()


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="ragnar_devices", description=__doc__.split("\n\n")[0])
    ap.add_argument("--ragnar-dir", help="Ragnar install directory (default %s)" % DEFAULT_RAGNAR_DIR)
    ap.add_argument("--config", help="Heimdallr config JSON (uses ragnar_dir and known)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="list the devices Ragnar knows")
    p_lookup = sub.add_parser("lookup", help="look up one or more MACs")
    p_lookup.add_argument("macs", nargs="+")
    p_ann = sub.add_parser("annotate", help="label the df lines of a Heimdallr capture")
    p_ann.add_argument("file", nargs="?", default="-", help="capture file, or - for stdin")
    args = ap.parse_args(argv)

    cfg = _load_config(args.config)
    ragnar_dir = args.ragnar_dir or cfg.get("ragnar_dir") or DEFAULT_RAGNAR_DIR
    directory = DeviceDirectory(ragnar_dir, known=cfg.get("known"))
    directory.refresh(force=True)
    for w in directory.warnings:
        print("warning: " + w, file=sys.stderr)

    if args.cmd == "list":
        for dev in directory.devices():
            print("%-17s  %-15s  %-24s  %s" % (dev.mac, dev.ip or "-", dev.network or "-", dev.name))
    elif args.cmd == "lookup":
        for mac in args.macs:
            print(json.dumps(directory.lookup(mac).to_dict()))
    elif args.cmd == "annotate":
        for rec in _iter_records(args.file):
            if rec.get("t") == "df":
                print(json.dumps(directory.annotate(rec)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
