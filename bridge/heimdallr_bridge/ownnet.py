"""Your own networks: which AP radios are yours, and evil-twin alerts.

You name your networks (SSIDs) in the config (``own_ssids``, set from the
Heimdallr Nodes Settings in Ragnar). Radios broadcasting one of them are then
sorted into trusted and not:

* **Learning.** When a network is added, every radio already known to broadcast
  it is trusted, and so is any heard during the next ``learn_s`` (15 minutes).
* **Same AP.** A new radio whose address matches a trusted radio in its first
  five bytes (ignoring the locally-administered bit) is almost always another
  radio of the same AP, for example after adding a network in the controller.
  It's trusted automatically, with a ``low`` finding so it stays visible. An
  attacker could copy such an address, so this is a convenience, not a proof.
* **Anything else** broadcasting your network name is an **evil twin**
  candidate: a ``high`` finding, repeated every ``realert_s`` while it's still
  heard and not trusted. A genuinely new AP of yours is trusted with the
  Trust button (``trusted_bssids`` in the config).

Learned trust is kept in ``/var/lib/heimdallr/trusted.json``; manual trust
lives in the config. Removing a network forgets its learned radios.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional

from .aps import band

LEARN_S = 15 * 60
REALERT_S = 60 * 60


def family(mac: str) -> str:
    first = int(mac[:2], 16) & ~0x02
    return "%02x%s" % (first, mac[2:14])


def _macs(values: Iterable[object]) -> List[str]:
    out = []
    for v in values or []:
        if isinstance(v, str) and len(v.strip()) == 17:
            out.append(v.strip().lower().replace("-", ":"))
    return out


class OwnNetworks:
    def __init__(self, path: Optional[str] = None, clock: Callable[[], float] = time.time,
                 learn_s: float = LEARN_S, realert_s: float = REALERT_S) -> None:
        self.path = Path(path) if path else None
        self._clock = clock
        self.learn_s = learn_s
        self.realert_s = realert_s
        self.ssids: List[str] = []
        self.manual: List[str] = []
        self.distrusted: List[str] = []           # radios you marked as not yours
        self._learned: Dict[str, dict] = {}       # bssid -> {ssid, how, since}
        self._learn_until: Dict[str, float] = {}  # ssid -> end of learning window
        self._alerted: Dict[str, float] = {}      # bssid -> last evil-twin alert
        self.restore_channels: Optional[List[int]] = None   # node plan before channel focus
        self._dirty = False

    def mark_dirty(self) -> None:
        self._dirty = True

    # -- config --------------------------------------------------------------------

    def configure(self, own_ssids: Iterable[object], trusted_bssids: Iterable[object],
                  known_aps: Optional[Dict[str, dict]] = None,
                  distrusted_bssids: Iterable[object] = ()) -> None:
        """Apply the configured networks. A newly added network trusts the radios
        already known to broadcast it and opens a learning window."""
        now = self._clock()
        ssids = [s for s in (own_ssids or []) if isinstance(s, str) and s.strip()]
        for ssid in ssids:
            if ssid not in self.ssids and ssid not in self._learn_until:
                self._learn_until[ssid] = now + self.learn_s
                for bssid, ap in (known_aps or {}).items():
                    if ap.get("ssid") == ssid and bssid not in self._learned                             and bssid not in _macs(distrusted_bssids):
                        self._learned[bssid] = {"ssid": ssid, "how": "learned", "since": round(now)}
                self._dirty = True
        removed = [s for s in self._learn_until if s not in ssids]
        for ssid in removed:
            del self._learn_until[ssid]
        if removed or any(v["ssid"] not in ssids for v in self._learned.values()):
            self._learned = {b: v for b, v in self._learned.items() if v["ssid"] in ssids}
            self._dirty = True
        self.ssids = ssids
        self.distrusted = _macs(distrusted_bssids)
        self.manual = [b for b in _macs(trusted_bssids) if b not in self.distrusted]
        if any(b in self._learned for b in self.distrusted):
            self._learned = {b: v for b, v in self._learned.items() if b not in self.distrusted}
            self._dirty = True

    # -- queries -------------------------------------------------------------------

    def is_own(self, ap: Optional[dict]) -> bool:
        return bool(ap) and ap.get("ssid") in self.ssids

    def is_trusted(self, bssid: str) -> bool:
        b = (bssid or "").lower()
        return b not in self.distrusted and (b in self.manual or b in self._learned)

    def trusted(self) -> Dict[str, dict]:
        out = dict(self._learned)
        for b in self.manual:
            out.setdefault(b, {"ssid": None, "how": "manual"})
        return out

    def learning(self) -> Dict[str, float]:
        now = self._clock()
        return {s: round(t - now) for s, t in self._learn_until.items() if t > now}

    # -- the check -----------------------------------------------------------------

    def check(self, rec: dict) -> Optional[dict]:
        """Look at one ``ap`` record. Returns None, or
        ``{"kind": "evil_twin" | "same_ap", ...}`` describing what to report."""
        ssid = rec.get("ssid")
        bssid = (rec.get("bssid") or "").lower()
        if not ssid or ssid not in self.ssids or len(bssid) != 17 or self.is_trusted(bssid):
            return None
        now = self._clock()
        if bssid in self.distrusted:
            pass                                     # marked as not yours: always a twin
        elif now < self._learn_until.get(ssid, 0):
            self._learned[bssid] = {"ssid": ssid, "how": "learned", "since": round(now)}
            self._dirty = True
            return None
        fam = family(bssid)
        for b in ([] if bssid in self.distrusted else list(self.manual) + list(self._learned)):
            if family(b) == fam:
                self._learned[bssid] = {"ssid": ssid, "how": "same_ap", "since": round(now), "like": b}
                self._dirty = True
                return {"kind": "same_ap", "like": b}
        last = self._alerted.get(bssid)
        if last is not None and now - last < self.realert_s:
            return None
        self._alerted[bssid] = now
        return {"kind": "evil_twin"}

    def channels(self, aps: Dict[str, dict]) -> List[int]:
        """Channels your trusted radios use, for focusing the sensor."""
        chans = set()
        for b in self.trusted():
            ch = (aps.get(b) or {}).get("ch")
            if isinstance(ch, int) and ch > 0:
                chans.add(ch)
        return sorted(chans)

    # -- persistence ---------------------------------------------------------------

    def load(self) -> "OwnNetworks":
        if self.path is None or not self.path.is_file():
            return self
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return self
        if isinstance(data, dict):
            self._learned = {k.lower(): v for k, v in (data.get("learned") or {}).items() if isinstance(v, dict)}
            self._learn_until = {k: float(v) for k, v in (data.get("learn_until") or {}).items()}
            rc = data.get("restore_channels")
            self.restore_channels = [c for c in rc if isinstance(c, int)] if isinstance(rc, list) else None
            self.ssids = sorted({v.get("ssid") for v in self._learned.values() if v.get("ssid")} |
                                set(self._learn_until))
        return self

    def save(self) -> None:
        if self.path is None or not self._dirty:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps({"learned": self._learned, "learn_until": self._learn_until,
                                   "restore_channels": self.restore_channels},
                                  indent=1, sort_keys=True, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.path)
        self._dirty = False


def finding_text(kind: str, rec: dict, own_sec: Optional[str] = None, like: str = "") -> str:
    ssid, bssid = rec.get("ssid"), rec.get("bssid")
    where = "ch %s (%s), %s dBm" % (rec.get("ch"), band(rec.get("ch")), rec.get("rssi"))
    if kind == "same_ap":
        return ("New radio %s broadcasting your network '%s' on %s, trusted automatically "
                "as another radio of the AP at %s" % (bssid, ssid, where, like))
    sec = rec.get("sec") or "?"
    text = "Unknown AP broadcasting your network '%s': %s on %s, security %s" % (ssid, bssid, where, sec)
    if own_sec and sec != own_sec:
        text += " (yours uses %s)" % own_sec
    return text + ". If it's a new AP of yours, trust it in Heimdallr settings."
