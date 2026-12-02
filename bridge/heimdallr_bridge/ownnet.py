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

Trusted radios are also watched for **setting changes** (the sensor reports
an AP again when its channel, security or PMF changes):

* **Clone.** A radio that flips back to settings it had within the last
  ``flip_s`` (10 minutes) is almost certainly two transmitters sharing one
  address: your AP and something copying it. ``high``.
* **Downgrade.** Weaker security or PMF than before (PMF required -> optional,
  WPA3 -> WPA2, anything -> open). Either the AP was reconfigured or something
  is impersonating it. ``high``.
* **Upgrade or other change** of security/PMF: ``low``. A channel change on
  its own is normal (auto channel, DFS) and isn't reported.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from .aps import PMF_TEXT, band

LEARN_S = 15 * 60
REALERT_S = 60 * 60
FLIP_S = 10 * 60

# How strong each security type is; unlisted ("other") is never compared.
SEC_RANK = {"open": 0, "wep": 1, "wpa": 2, "owe": 2, "wpa2": 3, "wpa2/wpa3": 4, "wpa3": 5, "enterprise": 5}

Profile = Tuple[Optional[str], Optional[int], Optional[int]]     # (sec, pmf, ch)


def profile_text(sec: Optional[str], pmf: Optional[int], ch: Optional[int] = None) -> str:
    text = "%s, %s" % (sec or "?", PMF_TEXT.get(pmf, "PMF ?"))
    return text + (" on ch %s" % ch if ch is not None else "")


def weaker(old: Profile, new: Profile) -> bool:
    """True when ``new`` offers less protection than ``old`` (security or PMF)."""
    o, n = SEC_RANK.get(old[0] or ""), SEC_RANK.get(new[0] or "")
    if o is not None and n is not None and n < o:
        return True
    return isinstance(old[1], int) and isinstance(new[1], int) and new[1] < old[1]


def weaker_extras(old: dict, rec: dict) -> List[str]:
    """Weakenings beyond security and PMF (firmware 0.5.0+): WPS or TKIP
    turned on. Only when the old record had the field, so moving from older
    firmware (no field) to 0.5.0 never reads as a change. WPS going between
    "on" and "accepting a device now" isn't a settings change."""
    out = []
    if old.get("wps") == 0 and isinstance(rec.get("wps"), int) and rec["wps"] > 0:
        out.append("WPS turned on")
    if old.get("tkip") is False and rec.get("tkip") is True:
        out.append("TKIP allowed again")
    return out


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
                 learn_s: float = LEARN_S, realert_s: float = REALERT_S, flip_s: float = FLIP_S) -> None:
        self.path = Path(path) if path else None
        self._clock = clock
        self.learn_s = learn_s
        self.realert_s = realert_s
        self.flip_s = flip_s
        self._history: Dict[str, List[Tuple[float, Profile]]] = {}   # bssid -> recent settings
        self.ssids: List[str] = []
        self.manual: List[str] = []
        self.distrusted: List[str] = []           # radios you marked as not yours
        self._learned: Dict[str, dict] = {}       # bssid -> {ssid, how, since}
        self._learn_until: Dict[str, float] = {}  # ssid -> end of learning window
        self._alerted: Dict[str, float] = {}      # bssid -> last evil-twin alert
        self.restore_channels: Optional[List[int]] = None   # node plan before channel focus
        self.fresh_at: float = 0.0                # the last Start fresh request carried out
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

    def start_fresh(self, at: float) -> None:
        """Start fresh: forget the learned radios and reopen the learning window
        for every network of yours, so your radios are learned again as they're
        heard instead of raising evil-twin alerts. Your Trust / Untrust choices
        stay. ``at`` is remembered so the same request isn't carried out twice."""
        now = self._clock()
        self._learned = {}
        self._history = {}
        self._alerted = {}
        self._learn_until = {s: now + self.learn_s for s in self.ssids}
        self.fresh_at = float(at)
        self._dirty = True

    # -- queries -------------------------------------------------------------------

    def is_own(self, ap: Optional[dict]) -> bool:
        return bool(ap) and ap.get("ssid") in self.ssids

    def is_trusted(self, bssid: str) -> bool:
        b = (bssid or "").lower()
        return b not in self.distrusted and (b in self.manual or b in self._learned)

    def known_ap(self, mac: str, ap: Optional[dict]) -> Optional[dict]:
        """``ap`` (the sensor's record for radio ``mac``) for the rules' neighbour
        and channel-bleed checks, or None for a radio that broadcasts one of
        your networks without being trusted, or that you marked as not yours:
        an evil-twin candidate is never judged as a harmless neighbour."""
        if not ap:
            return None
        b = (mac or "").lower()
        if self.is_trusted(b):
            return ap
        return None if self.is_own(ap) or b in self.distrusted else ap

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

    def check_change(self, rec: dict, old: Optional[dict]) -> Optional[dict]:
        """Compare an ``ap`` record from one of your trusted radios with what was
        known before. Returns None, or ``{"kind": "clone" | "downgrade" |
        "settings", "was": Profile, "now": Profile}``."""
        bssid = (rec.get("bssid") or "").lower()
        if not old or not self.is_own(rec) or not self.is_trusted(bssid):
            return None
        was: Profile = (old.get("sec"), old.get("pmf"), old.get("ch"))
        now_p: Profile = (rec.get("sec", was[0]), rec.get("pmf", was[1]), rec.get("ch", was[2]))
        extras = weaker_extras(old, rec)
        now = self._clock()
        if now_p == was:
            if not extras:
                return None
            key = "downgrade:" + bssid
            last = self._alerted.get(key)
            if last is not None and now - last < self.realert_s:
                return None
            self._alerted[key] = now
            return {"kind": "downgrade", "was": was, "now": now_p, "extras": extras}
        hist = [(t, p) for t, p in self._history.get(bssid, []) if now - t < self.flip_s]
        flipped_back = any(p == now_p for _, p in hist)
        hist = [(t, p) for t, p in hist if p not in (was, now_p)] + [(now, was), (now, now_p)]
        self._history[bssid] = hist[-8:]
        if flipped_back:
            kind = "clone"
        elif weaker(was, now_p) or extras:
            kind = "downgrade"
        elif was[:2] != now_p[:2]:
            kind = "settings"
        else:
            return None                              # channel change only: normal
        if kind != "settings":
            key = kind + ":" + bssid
            last = self._alerted.get(key)
            if last is not None and now - last < self.realert_s:
                return None
            self._alerted[key] = now
        out = {"kind": kind, "was": was, "now": now_p}
        if extras and kind == "downgrade":
            out["extras"] = extras
        return out

    def profile(self, ssid: str, aps: Dict[str, dict]) -> Optional[Tuple[Optional[str], Optional[int]]]:
        """The (security, PMF) most of your trusted radios use for ``ssid``."""
        seen: Dict[tuple, int] = {}
        for b in self.trusted():
            ap = aps.get(b) or {}
            if ap.get("ssid") == ssid and ap.get("sec"):
                key = (ap.get("sec"), ap.get("pmf"))
                seen[key] = seen.get(key, 0) + 1
        return max(seen, key=lambda k: seen[k]) if seen else None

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
            self.fresh_at = float(data.get("fresh_at") or 0)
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
                                   "restore_channels": self.restore_channels, "fresh_at": self.fresh_at},
                                  indent=1, sort_keys=True, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.path)
        self._dirty = False


def finding_text(kind: str, rec: dict, own: Optional[tuple] = None, like: str = "",
                 was: Optional[Profile] = None, now: Optional[Profile] = None,
                 extras: Optional[List[str]] = None) -> str:
    """``own`` is your network's usual (security, PMF); ``was``/``now`` are the
    radio's settings before and after, for clone/downgrade/settings."""
    ssid, bssid = rec.get("ssid"), rec.get("bssid")
    where = "ch %s (%s), %s dBm" % (rec.get("ch"), band(rec.get("ch")), rec.get("rssi"))
    if kind == "same_ap":
        return ("New radio %s broadcasting your network '%s' on %s, trusted automatically "
                "as another radio of the AP at %s" % (bssid, ssid, where, like))
    if kind == "clone":
        return ("Your AP radio %s ('%s') keeps switching between %s and %s: two transmitters "
                "are probably using its address, yours and an impersonator (or its settings "
                "were changed back and forth)" % (bssid, ssid, profile_text(*was), profile_text(*now)))
    if kind == "downgrade":
        what = []
        if weaker(was, now):
            what.append("%s (was %s)" % (profile_text(*now[:2]), profile_text(*was[:2])))
        what += extras or []
        tail = ("If nobody changed the AP's settings, something may be impersonating it"
                if weaker(was, now) else "If nobody changed the AP's settings, find out who did")
        return ("Your AP radio %s ('%s') now advertises weaker protection: %s. %s"
                % (bssid, ssid, "; ".join(what), tail))
    if kind == "settings":
        return ("Your AP radio %s ('%s') changed its security settings: %s (was %s)"
                % (bssid, ssid, profile_text(*now[:2]), profile_text(*was[:2])))
    sec, pmf = rec.get("sec") or "?", rec.get("pmf")
    text = "Unknown AP broadcasting your network '%s': %s on %s, %s" % (ssid, bssid, where, profile_text(sec, pmf))
    if own and (own[0] != sec or (pmf is not None and own[1] is not None and own[1] != pmf)):
        text += " (yours: %s)" % profile_text(*own)
    return text + (". If it's a new AP of yours, click Trust on it in Heimdallr Nodes > Access Points. "
                   "If you can't account for it, treat it as an impersonator.")
