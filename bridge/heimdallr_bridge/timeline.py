"""Per-device join / roam / disconnect timeline.

Answers "what happened to this device?": when it joined which AP, when it
roamed and from where, and when it was disconnected (by the AP or on its own)
with the reason in plain English. Built from the sensor's join reports
(``sta``) and deauth/disassoc frames (``df``); kept in
``/var/lib/heimdallr/timeline.json``.

Event kinds:

* ``join``: associated to an AP.
* ``roam``: reassociated to a different AP radio (``from`` is the previous one).
* ``kicked``: the AP (or something using its address) disconnected the device.
* ``left``: the device disconnected itself.
* ``handshake``: it finished the 4-way handshake (logged in), firmware 0.7.0+.
* ``handshake_incomplete``: a handshake stopped before message 3, which
  usually means a wrong password (the AP never sends message 3 then). Noted
  when the device starts again, when the AP disconnects it within
  ``HS_KICK_S``, or once nothing more has come for ``HS_STALL_S`` (many APs
  reject a wrong password silently, and the device moves on). Bridge 0.14.0.

A disconnect by the AP within ``EARLY_KICK_S`` of joining, before any
handshake was seen, gets a hint in its ``why`` (and ``early``): "often a
wrong password" for reasons 14, 15 and 23, "possibly" for reason 2, which is
also an ordinary expired session.

Identical disconnects within ``merge_s`` are merged into one event with a
count. The sensor hops channels, so it sees part of each device's story, not
all of it.

Print one device::

    python3 -m heimdallr_bridge.timeline [--file ...] aa:bb:cc:dd:ee:ff
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional

from .reasons import describe

PER_DEVICE = 40
MAX_DEVICES = 300
KEEP_S = 7 * 24 * 3600
MERGE_S = 60
NAMED = ("exact", "config", "near", "ap")
HS_KICK_S = 10          # a kick this soon after messages 1-2 ends that handshake
HS_STALL_S = 30         # no message 3 by then: that handshake stopped (checked on each heartbeat)
EARLY_KICK_S = 5        # a kick this soon after joining, with no handshake seen
EARLY_HINT = {
    14: ("likely", "right after joining: often a wrong password"),
    15: ("likely", "right after joining: often a wrong password"),
    23: ("likely", "right after joining: often a wrong username or password"),
    2: ("possible", "right after joining: possibly a wrong password"),
}


def _mac(v: object) -> str:
    v = (v or "").lower() if isinstance(v, str) else ""
    return v if len(v) == 17 else ""


def _order(e: dict) -> tuple:
    """Time order; within one second handshake notes come last (the sensor
    reports a join a moment after the frame, so its handshake can look
    earlier). Joins and disconnects keep their own order."""
    return int(e["ts"]), e.get("kind") in ("handshake", "handshake_incomplete"), e["ts"]


def _group(mac: str) -> bool:
    return bool(mac) and int(mac[:2], 16) & 1 == 1      # broadcast / multicast


class Timeline:
    def __init__(self, path: Optional[str] = None, clock: Callable[[], float] = time.time,
                 per_device: int = PER_DEVICE, max_devices: int = MAX_DEVICES,
                 keep_s: float = KEEP_S, merge_s: float = MERGE_S, save_every_s: float = 30.0) -> None:
        self.path = Path(path) if path else None
        self._clock = clock
        self.per_device = per_device
        self.max_devices = max_devices
        self.keep_s = keep_s
        self.merge_s = merge_s
        self.save_every_s = save_every_s
        self._dev: Dict[str, dict] = {}
        self._hs: Dict[str, dict] = {}          # device -> handshake in progress (not saved)
        self._dirty = False
        self._saved_at = 0.0

    def __len__(self) -> int:
        return len(self._dev)

    def get(self, mac: str) -> Optional[dict]:
        return self._dev.get(_mac(mac))

    def all(self) -> Dict[str, dict]:
        return dict(self._dev)

    # -- events ------------------------------------------------------------------

    def _add(self, mac: str, event: dict, who: Optional[dict] = None) -> dict:
        d = self._dev.get(mac)
        if d is None:
            if len(self._dev) >= self.max_devices:            # drop the quietest device
                oldest = min(self._dev, key=lambda m: self._dev[m].get("last_ts") or 0)
                del self._dev[oldest]
            d = self._dev[mac] = {"events": []}
        if who and who.get("match") in NAMED and who.get("label"):
            d["name"] = who["label"]
        ev = d["events"]
        last = ev[-1] if ev else None
        if (last and event["kind"] in ("kicked", "left", "handshake", "handshake_incomplete")
                and last["kind"] == event["kind"]
                and last.get("bssid") == event.get("bssid") and last.get("reason") == event.get("reason")
                and event["ts"] - last.get("last_ts", last["ts"]) <= self.merge_s):
            last["count"] = last.get("count", 1) + event.get("count", 1)
            last["last_ts"] = event["ts"]
            out = last
        else:
            ev.append(event)
            if last and _order(event) < _order(last):     # a note dated back (a handshake that stopped earlier)
                ev.sort(key=_order)
            del ev[:-self.per_device]
            out = event
        newest = ev[-1]
        d["last_ts"] = newest.get("last_ts", newest["ts"])
        d["last_kind"] = newest["kind"]
        self._dirty = True
        return out

    def on_sta(self, rec: dict, who: Optional[dict] = None, ts: Optional[float] = None) -> Optional[dict]:
        """A device joined (``assoc``) or roamed (``reassoc``)."""
        mac, bssid = _mac(rec.get("mac")), _mac(rec.get("bssid"))
        if not mac or not bssid:
            return None
        ts = round(ts if ts is not None else self._clock(), 3)
        prev = self.current_ap(mac)
        event = {"ts": ts, "kind": "join", "bssid": bssid, "ssid": rec.get("ssid") or "",
                 "ch": rec.get("ch"), "rssi": rec.get("rssi")}
        if prev and prev != bssid:
            event["from"] = prev
            if rec.get("sub") == "reassoc":
                event["kind"] = "roam"
        return self._add(mac, event, who)

    def on_frame(self, rec: dict, is_ap: Callable[[str], bool] = lambda m: False,
                 who: Optional[Callable[[str], Optional[dict]]] = None,
                 ts: Optional[float] = None) -> Optional[dict]:
        """A deauth/disassoc between one device and an AP. Broadcasts and frames
        between two unknown addresses are left to the alert rules."""
        src, dst, bssid = _mac(rec.get("src")), _mac(rec.get("dst")), _mac(rec.get("bssid"))
        if not src or not dst or _group(dst) or _group(src):
            return None
        if src == bssid or (bssid != dst and is_ap(src)):
            kind, mac, ap = "kicked", dst, src
        elif dst == bssid or is_ap(dst):
            kind, mac, ap = "left", src, dst
        else:
            return None
        reason = rec.get("reason")
        ts = round(ts if ts is not None else self._clock(), 3)
        event = {"ts": ts, "kind": kind, "bssid": ap, "sub": rec.get("sub"), "reason": reason,
                 "why": describe(reason, bool(rec.get("prot"))), "ch": rec.get("ch"),
                 "rssi": rec.get("rssi"), "count": int(rec.get("count") or 1)}
        if kind == "kicked" and not self._kick_ends_handshake(mac, ap, ts, rec):
            hint = EARLY_HINT.get(reason) if not rec.get("prot") else None
            last = ((self._dev.get(mac) or {}).get("events") or [None])[-1]
            pending = self._hs.get(mac)
            if (hint and last and last["kind"] in ("join", "roam") and last.get("bssid") == ap
                    and 0 <= ts - last["ts"] <= EARLY_KICK_S
                    and not (pending and pending["bssid"] == ap and 3 in pending["msgs"])):
                event["early"], text = hint
                event["why"] = "%s; %s" % (event["why"], text)
        return self._add(mac, event, who(mac) if who else None)

    def _kick_ends_handshake(self, mac: str, ap: str, ts: float, rec: dict) -> bool:
        """The AP disconnected a device whose handshake stopped after message 2:
        note it as incomplete (the device may never try again)."""
        hs = self._hs.get(mac)
        if not (hs and hs["bssid"] == ap and 2 in hs["msgs"] and 3 not in hs["msgs"]
                and 0 <= ts - hs["ts"] <= HS_KICK_S):
            return False
        del self._hs[mac]
        self._add(mac, {"ts": hs["ts"], "kind": "handshake_incomplete", "bssid": ap,
                        "msgs": sorted(hs["msgs"]), "ch": rec.get("ch"), "rssi": None})
        return True

    def on_eap(self, rec: dict, ts: Optional[float] = None) -> Optional[dict]:
        """A 4-way handshake message (an ``eap`` summary line). Message 4 ends
        a handshake; a new message 1 while one stopped short of message 3 notes
        that one as incomplete."""
        mac, bssid, msg = _mac(rec.get("sta")), _mac(rec.get("bssid")), rec.get("msg")
        if not mac or not bssid or not isinstance(msg, int) or not 1 <= msg <= 4:
            return None
        ts = round(ts if ts is not None else self._clock(), 3)
        hs = self._hs.get(mac)
        out = None
        if msg == 1:
            if hs and hs["bssid"] == bssid and 3 not in hs["msgs"] and 2 in hs["msgs"]:
                out = self._add(mac, {"ts": hs["ts"], "kind": "handshake_incomplete", "bssid": bssid,
                                      "msgs": sorted(hs["msgs"]), "ch": rec.get("ch"), "rssi": rec.get("rssi")})
            self._hs[mac] = {"ts": ts, "bssid": bssid, "msgs": {1}, "ch": rec.get("ch")}
            return out
        if hs is None or hs["bssid"] != bssid or ts - hs["ts"] > 10:
            hs = self._hs[mac] = {"ts": ts, "bssid": bssid, "msgs": set(), "ch": rec.get("ch")}
        hs["msgs"].add(msg)
        if msg == 4:
            del self._hs[mac]
            return self._add(mac, {"ts": ts, "kind": "handshake", "bssid": bssid, "ch": rec.get("ch"),
                                   "rssi": rec.get("rssi")})
        return None

    def expire(self, now: Optional[float] = None) -> List[dict]:
        """Note handshakes that stopped after message 2 and heard nothing more
        for ``HS_STALL_S``; forget ones that never got past message 1 (the
        sensor may simply have missed the rest)."""
        now = now if now is not None else self._clock()
        out = []
        for mac, hs in list(self._hs.items()):
            if now - hs["ts"] < HS_STALL_S:
                continue
            del self._hs[mac]
            if 2 in hs["msgs"] and 3 not in hs["msgs"]:
                out.append(self._add(mac, {"ts": hs["ts"], "kind": "handshake_incomplete", "bssid": hs["bssid"],
                                           "msgs": sorted(hs["msgs"]), "ch": hs.get("ch"), "rssi": None}))
        return out

    def current_ap(self, mac: str) -> Optional[str]:
        """The AP radio the device last joined or roamed to."""
        for e in reversed((self._dev.get(_mac(mac)) or {}).get("events", [])):
            if e["kind"] in ("join", "roam"):
                return e.get("bssid")
        return None

    # -- persistence -------------------------------------------------------------

    def clear(self) -> None:
        """Forget everything (Start fresh)."""
        self._dev = {}
        self._dirty = True

    def load(self) -> "Timeline":
        if self.path is None or not self.path.is_file():
            return self
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return self
        cutoff = self._clock() - self.keep_s
        if isinstance(data, dict):
            for mac, d in data.items():
                if not isinstance(d, dict) or not isinstance(d.get("events"), list):
                    continue
                ev = [e for e in d["events"] if isinstance(e, dict) and isinstance(e.get("ts"), (int, float))
                      and e["ts"] >= cutoff]
                ev.sort(key=_order)          # files from before notes were sorted in
                if ev:
                    self._dev[mac.lower()] = dict(d, events=ev[-self.per_device:])
        return self

    def save(self, force: bool = False) -> None:
        if self.path is None or not self._dirty:
            return
        now = self._clock()
        if not force and now - self._saved_at < self.save_every_s:
            return
        cutoff = now - self.keep_s
        for mac in list(self._dev):
            self._dev[mac]["events"] = [e for e in self._dev[mac]["events"] if e["ts"] >= cutoff]
            if not self._dev[mac]["events"]:
                del self._dev[mac]
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(self._dev, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.path)
        self._dirty = False
        self._saved_at = now


def event_text(e: dict, ap_name: Callable[[str], str] = lambda b: b) -> str:
    n = " (x%d)" % e["count"] if e.get("count", 1) > 1 else ""
    if e["kind"] == "join":
        text = "joined %s via %s" % (e.get("ssid") or "a hidden network", ap_name(e["bssid"]))
    elif e["kind"] == "roam":
        text = "roamed on %s to %s from %s" % (e.get("ssid") or "a hidden network",
                                               ap_name(e["bssid"]), ap_name(e.get("from", "?")))
    elif e["kind"] == "kicked":
        text = "disconnected by %s: %s%s" % (ap_name(e["bssid"]), e.get("why"), n)
    elif e["kind"] == "handshake":
        text = "logged in to %s (full handshake)%s" % (ap_name(e["bssid"]), n)
    elif e["kind"] == "handshake_incomplete":
        text = ("handshake with %s started but not finished (messages %s): usually a wrong password%s"
                % (ap_name(e["bssid"]), "-".join(str(m) for m in e.get("msgs") or []), n))
    elif e["kind"] == "left":
        text = "left %s: %s%s" % (ap_name(e["bssid"]), e.get("why"), n)
    else:                       # a kind this reader doesn't know (a newer bridge)
        text = "%s at %s%s" % (e["kind"], ap_name(e.get("bssid") or "?"), n)
    return text + (", %s dBm" % e["rssi"] if e.get("rssi") is not None else "")


def main(argv=None) -> int:
    try:
        return _main(argv)
    except BrokenPipeError:     # `| head` stopped reading
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0


def _main(argv=None) -> int:
    from .aps import ApBook, describe as ap_describe
    p = argparse.ArgumentParser(prog="heimdallr_bridge.timeline", description="One device's join/roam/disconnect history")
    p.add_argument("--file", default="/var/lib/heimdallr/timeline.json")
    p.add_argument("--aps", default="/var/lib/heimdallr/aps.json")
    p.add_argument("mac", nargs="?", help="device MAC; omit to list devices")
    args = p.parse_args(argv)
    tl = Timeline(args.file).load()
    aps = ApBook(args.aps).load()
    name = lambda b: ap_describe(aps.get(b)) if aps.get(b) else b
    if not args.mac:
        rows = sorted(tl.all().items(), key=lambda kv: -(kv[1].get("last_ts") or 0))
        for mac, d in rows:
            print("%s  %-28s  %3d events  last %s %s" % (
                mac, (d.get("name") or "")[:28], len(d["events"]), d.get("last_kind"),
                time.strftime("%Y-%m-%d %H:%M", time.localtime(d.get("last_ts") or 0))))
        return 0
    d = tl.get(args.mac)
    if not d:
        print("no events for %s" % args.mac, file=sys.stderr)
        return 1
    for e in d["events"]:
        print("%s  %s" % (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["ts"])), event_text(e, name)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
