"""Devices seen joining or roaming, with their own PMF support ("PMF readiness").

When a device joins or roams to an AP it says whether it supports Protected
Management Frames (the sensor reports these as ``{"t":"sta",...}``). Kept here,
saved across restarts in ``/var/lib/heimdallr/clients.json`` and named from
Ragnar, this answers "which devices would lose Wi-Fi if PMF were required?".

Readiness of one device:

* ``ready``: supports PMF (or requires it).
* ``at_risk``: joined with WPA2/WPA3 but doesn't support PMF; it would be
  refused if the network required PMF.
* ``not_applicable``: joined an open or old-WPA network, where PMF doesn't apply.
* ``unknown``: joined an AP that has PMF turned off. Some devices only offer PMF
  when the AP does, so this can't be judged; set the network to PMF "optional".

List the report::

    python3 -m heimdallr_bridge.clients [--file /var/lib/heimdallr/clients.json]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Callable, Dict, Optional

FORGET_AFTER_S = 30 * 24 * 3600
READINESS_TEXT = {
    "ready": "ready",
    "at_risk": "would lose Wi-Fi",
    "not_applicable": "open/WPA network",
    "unknown": "unknown (AP has PMF off)",
}


def readiness(client: dict, ap_pmf: Optional[int] = None) -> str:
    if not client.get("rsn"):
        return "not_applicable"
    if (client.get("pmf") or 0) >= 1:
        return "ready"
    if ap_pmf == 0:
        return "unknown"
    return "at_risk"


class ClientBook:
    def __init__(self, path: Optional[str] = None, clock: Callable[[], float] = time.time,
                 save_every_s: float = 30.0) -> None:
        self.path = Path(path) if path else None
        self._clock = clock
        self.save_every_s = save_every_s
        self._clients: Dict[str, dict] = {}
        self._dirty = False
        self._saved_at = 0.0

    def __len__(self) -> int:
        return len(self._clients)

    def get(self, mac: str) -> Optional[dict]:
        return self._clients.get((mac or "").lower())

    def all(self) -> Dict[str, dict]:
        return dict(self._clients)

    def learn(self, rec: dict, who: Optional[dict] = None, node: str = "") -> bool:
        """Store a ``sta`` record. Returns True when the device is new or its
        PMF support or security changed."""
        mac = (rec.get("mac") or "").lower()
        if len(mac) != 17:
            return False
        now = round(self._clock())
        old = self._clients.get(mac)
        c = dict(old) if old else {"first_seen": now, "joins": 0, "roams": 0, "networks": []}
        for key in ("ssid", "bssid", "rsn", "pmf", "sec", "rssi", "ch"):
            if key in rec:
                c[key] = rec[key]
        c["roams" if rec.get("sub") == "reassoc" else "joins"] = \
            c.get("roams" if rec.get("sub") == "reassoc" else "joins", 0) + 1
        ssid = rec.get("ssid")
        if ssid and ssid not in c["networks"]:
            c["networks"] = (c["networks"] + [ssid])[-8:]
        if who:
            c["match"] = who.get("match")
            if who.get("match") in ("exact", "config", "near", "ap"):
                c["name"] = who.get("label") or c.get("name")   # only names Ragnar or config know
        c["last_seen"] = now
        if node:
            c["node"] = node
        changed = old is None or any(old.get(k) != c.get(k) for k in ("rsn", "pmf", "sec"))
        self._clients[mac] = c
        self._dirty = True
        return changed

    # -- persistence -------------------------------------------------------------

    def update_identity(self, mac: str, identity: Optional[dict], inventory_class: str,
                        *, suppress_legacy: bool = False) -> None:
        """Refresh local inventory without counting another wireless observation."""
        client = self.get(mac)
        if client is None or (client.get("identity") == identity
                              and client.get("inventory_class") == inventory_class
                              and client.get("suppress_legacy_name", False) == suppress_legacy):
            return
        client["inventory_class"] = inventory_class
        if suppress_legacy:
            client["suppress_legacy_name"] = True
        else:
            client.pop("suppress_legacy_name", None)
        if identity is None:
            client.pop("identity", None)
        else:
            client["identity"] = identity
        self._dirty = True

    def clear(self) -> None:
        """Forget everything (Start fresh)."""
        self._clients = {}
        self._dirty = True

    def load(self) -> "ClientBook":
        if self.path is None or not self.path.is_file():
            return self
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return self
        cutoff = self._clock() - FORGET_AFTER_S
        if isinstance(data, dict):
            for mac, c in data.items():
                if isinstance(c, dict) and (c.get("last_seen") or 0) >= cutoff:
                    self._clients[mac.lower()] = c
        return self

    def save(self, force: bool = False) -> None:
        if self.path is None or not self._dirty:
            return
        now = self._clock()
        if not force and now - self._saved_at < self.save_every_s:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(self._clients, indent=1, sort_keys=True, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.path)
        self._dirty = False
        self._saved_at = now


def _client_name(client: dict) -> str:
    identity = client.get("identity")
    if isinstance(identity, dict) and identity.get("schema") == 1:
        name = identity.get("display_name")
        if isinstance(name, str) and name:
            return "".join(ch for ch in name if ch.isprintable())
    if client.get("inventory_class") == "managed" or client.get("suppress_legacy_name"):
        return ""  # Never bypass a source restriction with an old label.
    return client.get("name") or ""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="heimdallr_bridge.clients",
                                 description="PMF readiness of devices Heimdallr has seen joining")
    ap.add_argument("--file", default="/var/lib/heimdallr/clients.json")
    ap.add_argument("--aps", default="/var/lib/heimdallr/aps.json", help="learned APs, to spot APs with PMF off")
    args = ap.parse_args(argv)
    book = ClientBook(args.file).load()
    if not len(book):
        print("no devices seen joining yet (%s)" % args.file, file=sys.stderr)
        return 0
    try:
        aps = json.loads(Path(args.aps).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        aps = {}
    by_net: Dict[str, list] = defaultdict(list)
    for mac, c in book.all().items():
        ap_pmf = (aps.get(c.get("bssid") or "") or {}).get("pmf")
        by_net[c.get("ssid") or "(hidden)"].append((readiness(c, ap_pmf), mac, c))
    order = {"at_risk": 0, "unknown": 1, "ready": 2, "not_applicable": 3}
    for net in sorted(by_net, key=str.lower):
        rows = sorted(by_net[net], key=lambda r: (order[r[0]], (_client_name(r[2]) or r[1]).lower()))
        risk = sum(1 for r in rows if r[0] == "at_risk")
        print("%s: %d devices, %d would lose Wi-Fi if PMF were required" % (net, len(rows), risk))
        for state, mac, c in rows:
            print("  %-26s %s  %-10s %s" % (READINESS_TEXT[state], mac, c.get("sec", "?"), _client_name(c)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
