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


def _mac(v: object) -> str:
    v = (v or "").lower() if isinstance(v, str) else ""
    return v if len(v) == 17 else ""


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
        if (last and event["kind"] in ("kicked", "left") and last["kind"] == event["kind"]
                and last.get("bssid") == event.get("bssid") and last.get("reason") == event.get("reason")
                and event["ts"] - last.get("last_ts", last["ts"]) <= self.merge_s):
            last["count"] = last.get("count", 1) + event.get("count", 1)
            last["last_ts"] = event["ts"]
            out = last
        else:
            ev.append(event)
            del ev[:-self.per_device]
            out = event
        d["last_ts"] = event["ts"]
        d["last_kind"] = event["kind"]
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
        return self._add(mac, event, who(mac) if who else None)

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
                ev = [e for e in d["events"] if isinstance(e, dict) and (e.get("ts") or 0) >= cutoff]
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
    else:
        text = "left %s: %s%s" % (ap_name(e["bssid"]), e.get("why"), n)
    return text + (", %s dBm" % e["rssi"] if e.get("rssi") is not None else "")


def main(argv=None) -> int:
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
