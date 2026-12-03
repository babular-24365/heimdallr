"""AP radios learned from the sensor's beacon reports.

The sensor reports each AP radio (BSSID) it hears with its network name,
channel and security (``{"t":"ap",...}``). This keeps them, saved across
restarts in ``/var/lib/heimdallr/aps.json``, so deauth senders and BSSIDs get a
name with no configuration::

    "Office WiFi AP (5 GHz, ch 36)"

List what has been learned::

    python3 -m heimdallr_bridge.aps [--file /var/lib/heimdallr/aps.json]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional

FIELDS = ("ssid", "hidden", "ch", "sec", "pmf", "rssi", "wps", "wps_locked", "tkip", "ft")   # wps..ft: firmware 0.5.0+
BASELINE = ("rssi_avg", "rssi_dev", "rssi_n")   # firmware 0.4.0+: the radio's signal baseline
FORGET_AFTER_S = 30 * 24 * 3600     # drop radios not heard for 30 days
MAX_RESTARTS = 5                    # restarts kept per radio
MAX_SEC_CHANGES = 5                 # security changes kept per radio
PMF_TEXT = {0: "no PMF", 1: "PMF optional", 2: "PMF required"}


def band(ch: object) -> str:
    if not isinstance(ch, int) or ch <= 0:
        return "?"
    return "2.4 GHz" if ch <= 14 else "5 GHz"


def describe(ap: dict) -> str:
    """'Office WiFi AP (5 GHz, ch 36)' or 'hidden network AP (2.4 GHz, ch 6)'."""
    name = ap.get("ssid") or "hidden network"
    return "%s AP (%s, ch %s)" % (name, band(ap.get("ch")), ap.get("ch"))


class ApBook:
    def __init__(self, path: Optional[str] = None, clock: Callable[[], float] = time.time,
                 save_every_s: float = 30.0) -> None:
        self.path = Path(path) if path else None
        self._clock = clock
        self.save_every_s = save_every_s
        self._aps: Dict[str, dict] = {}
        self._dirty = False
        self._saved_at = 0.0

    def __len__(self) -> int:
        return len(self._aps)

    def get(self, mac: str) -> Optional[dict]:
        return self._aps.get((mac or "").lower())

    def all(self) -> Dict[str, dict]:
        return dict(self._aps)

    def learn(self, rec: dict, node: str = "") -> bool:
        """Store an ``ap`` record. Returns True when the radio is new or its
        name, channel or security changed.

        Firmware 0.4.0+ adds ``age_ms`` (how long ago the radio was last heard,
        so ``last_seen`` is exact even in a table dump), a signal baseline, and
        two kinds of record: ``why: gone`` (the radio stopped beaconing) and
        ``why: back`` with ``down_ms`` (heard again after that). A gone radio
        keeps ``gone_since`` until it's back; each return is kept in
        ``restarts`` as ``{"down", "up"}`` (wall times, the last few).

        Every change of security (``sec``) or PMF on a radio already known is
        kept in ``sec_changes`` as ``{"ts", "sec": [was, now], "pmf": [was,
        now]}``, upgrades too, so a grade that moves can be explained (bridge
        0.14.1). Downgrades of your own radios are also findings."""
        bssid = (rec.get("bssid") or "").lower()
        if len(bssid) != 17:
            return False
        why = rec.get("why")
        now = round(self._clock())
        old = self._aps.get(bssid)
        if why in ("gone", "dump_gone") and old is None:
            return False                    # nothing to mark: don't learn a silent radio
        new = dict(old) if old else {"first_seen": now}
        age = rec.get("age_ms")
        heard = now - age / 1000.0 if isinstance(age, (int, float)) and age >= 0 else now
        if why in ("gone", "dump_gone"):
            new.setdefault("gone_since", round(heard))
            new["last_seen"] = max(old.get("last_seen") or 0, round(heard))
            self._aps[bssid] = new
            self._dirty = True
            return False
        for key in FIELDS:
            if key in rec:
                new[key] = rec[key]
        for key in BASELINE:
            if rec.get(key) is not None:
                new[key] = rec[key]
        if old and old.get("ssid") and not rec.get("ssid"):
            new["ssid"] = old["ssid"]       # keep a hidden network's revealed name
        if old and any(k in rec and old.get(k) is not None and rec[k] is not None and old[k] != rec[k]
                       for k in ("sec", "pmf")):
            changes = list(new.get("sec_changes") or [])
            changes.append({"ts": now, "sec": [old.get("sec"), new.get("sec")],
                            "pmf": [old.get("pmf"), new.get("pmf")]})
            new["sec_changes"] = changes[-MAX_SEC_CHANGES:]
        down = rec.get("down_ms")
        if why == "back" and isinstance(down, (int, float)) and down > 0:
            restarts = list(new.get("restarts") or [])
            restarts.append({"down": round(now - down / 1000.0), "up": now})
            new["restarts"] = restarts[-MAX_RESTARTS:]
        new.pop("gone_since", None)
        new["last_seen"] = round(heard)
        if node:
            new["node"] = node
        changed = old is None or any(old.get(k) != new.get(k) for k in ("ssid", "hidden", "ch", "sec", "pmf", "wps", "tkip", "ft"))
        self._aps[bssid] = new
        self._dirty = True
        return changed

    def note(self, bssid: str, key: str, value: object) -> None:
        """Record something learned about a known radio from other frames (for
        example ``pmkid``: when it last put a PMKID in a handshake)."""
        ap = self._aps.get((bssid or "").lower())
        if ap is not None and ap.get(key) != value:
            ap[key] = value
            self._dirty = True

    def clear(self) -> None:
        """Forget everything (Start fresh)."""
        self._aps = {}
        self._dirty = True

    def forget_before(self, cutoff: float) -> List[str]:
        """Forget radios last heard before ``cutoff`` (wall time); returns their
        BSSIDs. The node re-reports a radio it still hears at least every 10
        minutes, so a radio still on air comes back by itself."""
        gone = [b for b, ap in self._aps.items() if (ap.get("last_seen") or 0) < cutoff]
        for b in gone:
            del self._aps[b]
        if gone:
            self._dirty = True
        return gone

    # -- persistence -------------------------------------------------------------

    def load(self) -> "ApBook":
        if self.path is None or not self.path.is_file():
            return self
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return self
        cutoff = self._clock() - FORGET_AFTER_S
        if isinstance(data, dict):
            for bssid, ap in data.items():
                if isinstance(ap, dict) and (ap.get("last_seen") or 0) >= cutoff:
                    self._aps[bssid.lower()] = ap
        return self

    def save(self, force: bool = False) -> None:
        if self.path is None or not self._dirty:
            return
        now = self._clock()
        if not force and now - self._saved_at < self.save_every_s:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(self._aps, indent=1, sort_keys=True, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.path)
        self._dirty = False
        self._saved_at = now


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="heimdallr_bridge.aps", description="List AP radios Heimdallr has learned")
    ap.add_argument("--file", default="/var/lib/heimdallr/aps.json")
    args = ap.parse_args(argv)
    book = ApBook(args.file).load()
    if not len(book):
        print("no APs learned yet (%s)" % args.file, file=sys.stderr)
        return 0
    rows = sorted(book.all().items(), key=lambda kv: ((kv[1].get("ssid") or "~").lower(), kv[1].get("ch") or 0, kv[0]))
    for bssid, a in rows:
        print("%s  %-24s  %-7s ch %-3s  %-10s  %-12s  %s dBm" % (
            bssid, (a.get("ssid") or "(hidden)")[:24], band(a.get("ch")), a.get("ch"),
            a.get("sec", "?"), PMF_TEXT.get(a.get("pmf"), "?"), a.get("rssi")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
