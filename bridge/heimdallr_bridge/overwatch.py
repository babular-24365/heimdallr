"""Overwatch: pin the sensor to an engagement's channel and tag what it hears.

An engagement tool (Overwatch) writes ``focus-request.json`` (path:
``focus_request_file``) while it runs an engagement:

    {"engagement_id": "eng-42", "channel": 44, "secs": 600, "bssid": "02:aa:00:00:00:01"}

The bridge reads it about once a second. A new or rewritten request sends the
sensor ``{"cmd": "focus", "ch": N, "secs": S}``: it stays on that channel for
S seconds whatever the traffic, overriding its channel plan and auto focus.
Rewrite the file to renew. ``{"off": true}``, or deleting the file, releases
the sensor at once; otherwise it returns to its plan when S runs out.

Every finding and frame-log line from an engagement's time gets its
``engagement_id`` and ``"overwatch": true`` (and its ``bssid`` as
``engagement_bssid``). A flood's end-of-flood summary is matched by when the
flood started, so it's tagged even when it lands after the release. The pin
is sent again if the sensor restarts or reconnects, or if a Wi-Fi Defense
deep scan or the sensor's own timer ends it while the engagement still runs.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from collections import deque
from typing import Callable, Deque, Dict, Optional

log = logging.getLogger("heimdallr.overwatch")

SECS_MIN, SECS_MAX = 10, 36000          # what the firmware's focus command takes
KEEP_ENDED = 20                         # engagements remembered after they end, for late summaries
ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
RESEND_MIN_S = 5                        # don't resend a pin with less than this left


def valid_channel(ch: object) -> bool:
    return isinstance(ch, int) and not isinstance(ch, bool) and (1 <= ch <= 14 or 32 <= ch <= 177)


def parse_request(text: str) -> Dict[str, object]:
    """Parse a fixed-channel focus, a bounded firmware sweep, or a release."""
    try:
        req = json.loads(text)
    except ValueError:
        raise ValueError("not valid JSON")
    if not isinstance(req, dict):
        raise ValueError("not a JSON object")
    if req.get("off") is True:
        return {"off": True}
    eid = req.get("engagement_id")
    if not isinstance(eid, str) or not ID_RE.match(eid):
        raise ValueError("engagement_id must be 1-64 letters, digits or . _ : -")
    secs = req.get("secs", 600)
    if not isinstance(secs, int) or isinstance(secs, bool) or not SECS_MIN <= secs <= SECS_MAX:
        raise ValueError("secs must be %d-%d" % (SECS_MIN, SECS_MAX))
    scan_s = req.get("scan_sweep_s")
    if scan_s is not None:
        if not isinstance(scan_s, int) or isinstance(scan_s, bool) or not 5 <= scan_s <= 3600:
            raise ValueError("scan_sweep_s must be 5-3600")
        ch = None
    else:
        ch = req.get("channel")
        if not valid_channel(ch):
            raise ValueError("channel must be a Wi-Fi channel number (1-14 or 32-177)")
    bssid = req.get("bssid")
    if bssid is not None:
        if not isinstance(bssid, str) or not MAC_RE.match(bssid.lower()):
            raise ValueError("bssid must be a MAC address like 02:aa:00:00:00:01")
        bssid = bssid.lower()
    return {"engagement_id": eid, "channel": ch, "scan_sweep_s": scan_s,
            "secs": secs, "bssid": bssid}


class FocusDesk:
    """Takes Overwatch focus requests and tags findings with their engagement."""

    def __init__(self, path: Optional[str], wall: Callable[[], float] = time.time) -> None:
        self.path = path
        self._wall = wall
        self._seen: Optional[tuple] = None          # (mtime, size) of the file last read
        self.active: Optional[dict] = None          # the engagement now running
        self.ended: Deque[dict] = deque(maxlen=KEEP_ENDED)
        self.status: Dict[str, object] = {"state": "idle"}
        self._restore_path = path + ".scan-restore.json" if path else None
        self._scan_restore = self._load_scan_restore()

    # -- the request file ----------------------------------------------------------

    def _stat(self) -> Optional[tuple]:
        try:
            st = os.stat(self.path) if self.path else None
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_size) if st else None

    def poll(self, send: Optional[Callable[[dict], None]], *,
             sweep_s: Optional[int] = None, focus_frames: Optional[int] = None) -> None:
        """Call about once a second. ``send`` is None while no sensor is connected."""
        now = self._wall()
        if self.active is not None and now >= self.active["until"]:
            self._release(send, "expired", now)
        if not self.path:
            return
        seen = self._stat()
        if seen == self._seen:
            return
        self._seen = seen
        if seen is None:                              # deleted: release
            if self.active is not None:
                self._release(send, "request file removed", now)
            elif self._scan_restore is not None:
                self._restore_scan(send)
            return
        try:
            with open(self.path, encoding="utf-8") as fh:
                req = parse_request(fh.read(4096))
        except OSError as exc:
            self._error("can't read %s: %s" % (self.path, exc))
            return
        except ValueError as exc:
            self._error("focus request ignored: %s" % exc)
            return
        if req.get("off"):
            if self.active is not None:
                self._release(send, "released", now)
            elif self._scan_restore is not None:
                self._restore_scan(send)
            return
        self._start(req, send, now, sweep_s=sweep_s, focus_frames=focus_frames)

    def _error(self, msg: str) -> None:
        log.warning("%s", msg)
        self.status = dict(self.status, error=msg)

    def _start(self, req: dict, send: Optional[Callable[[dict], None]], now: float, *,
               sweep_s: Optional[int], focus_frames: Optional[int]) -> None:
        if self.active is not None and self.active["engagement_id"] != req["engagement_id"]:
            self._release(send, "replaced by %s" % req["engagement_id"], now)
        scanning = req.get("scan_sweep_s") is not None
        if scanning and self._scan_restore is None:
            if not isinstance(sweep_s, int) or not isinstance(focus_frames, int):
                self._error("bounded sweep needs the sensor's current channel-sweep configuration")
                return
            self._scan_restore = {"sweep_s": sweep_s, "focus_frames": focus_frames}
            try:
                self._save_scan_restore()
            except OSError as exc:
                self._scan_restore = None
                self._error("can't save sweep recovery settings: %s" % exc)
                return
        elif not scanning and self.active is not None and self.active.get("mode") == "scan":
            self._restore_scan(send)
        if self.active is None:
            self.active = {"engagement_id": req["engagement_id"], "start": now}
        if scanning:
            self.active.update(mode="scan", channel=None, scan_sweep_s=req["scan_sweep_s"],
                               secs=req["secs"], bssid=req["bssid"],
                               until=now + req["secs"], renewed=now)
            log.info("overwatch engagement %s: bounded channel sweep every %d s for %d s",
                     req["engagement_id"], req["scan_sweep_s"], req["secs"])
        else:
            self.active.update(mode="focus", channel=req["channel"], scan_sweep_s=None,
                               secs=req["secs"], bssid=req["bssid"],
                               until=now + req["secs"], renewed=now)
            log.info("overwatch engagement %s: sensor pinned to ch %d for %d s",
                     req["engagement_id"], req["channel"], req["secs"])
        self._send_pin(send, now)
        self._status("active")

    def _send_pin(self, send: Optional[Callable[[dict], None]], now: float) -> bool:
        a = self.active
        if a is None or send is None:
            return False
        left = int(a["until"] - now)
        if left < RESEND_MIN_S:
            return False
        if a.get("mode") == "scan":
            send({"cmd": "focus", "off": True})
            send({"cmd": "set", "sweep_s": a["scan_sweep_s"], "focus_frames": 0})
            a["sent"] = now
            return True
        send({"cmd": "focus", "ch": a["channel"], "secs": max(SECS_MIN, min(SECS_MAX, left))})
        a["sent"] = now
        return True

    def _release(self, send: Optional[Callable[[dict], None]], why: str, now: float) -> None:
        if send is not None:
            send({"cmd": "focus", "off": True})
        if self.active is not None and self.active.get("mode") == "scan":
            self._restore_scan(send)
        log.info("overwatch engagement %s %s; sensor back on its plan", self.active["engagement_id"], why)
        self._end(why, now)

    def _load_scan_restore(self) -> Optional[dict]:
        if not self._restore_path:
            return None
        try:
            with open(self._restore_path, encoding="utf-8") as fh:
                value = json.load(fh)
            if isinstance(value, dict):
                return value
        except (OSError, ValueError):
            pass
        return None

    def _save_scan_restore(self) -> None:
        if not self._restore_path or self._scan_restore is None:
            return
        tmp = self._restore_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self._scan_restore, fh)
        os.replace(tmp, self._restore_path)

    def _restore_scan(self, send: Optional[Callable[[dict], None]]) -> None:
        if self._scan_restore is None or send is None:
            return
        send({"cmd": "set", **self._scan_restore})
        if self._restore_path:
            try:
                os.unlink(self._restore_path)
            except OSError:
                pass
        self._scan_restore = None

    def _end(self, why: str, now: float) -> None:
        a = self.active
        if a is None:
            return
        a["end"] = min(now, a["until"])
        a["ended_why"] = why
        self.ended.append(a)
        self.active = None
        self.status = {"state": "idle", "last": {"engagement_id": a["engagement_id"], "channel": a["channel"],
                                                  "start": round(a["start"], 3), "end": round(a["end"], 3),
                                                  "why": why}}

    def _status(self, state: str) -> None:
        a = self.active
        self.status = {"state": "scanning" if a.get("mode") == "scan" else state,
                       "mode": a.get("mode"), "engagement_id": a["engagement_id"],
                       "channel": a.get("channel"), "scan_sweep_s": a.get("scan_sweep_s"),
                       "secs": a["secs"], "bssid": a["bssid"], "start": round(a["start"], 3),
                       "until": round(a["until"], 3)}

    # -- the sensor ------------------------------------------------------------------

    def focus_bssid(self) -> Optional[str]:
        """The active engagement's target AP, if it gave one, for handshake detection."""
        a = self.active
        return a.get("bssid") if a is not None else None

    def reconnected(self, send: Optional[Callable[[dict], None]]) -> None:
        """The sensor restarted or reconnected: it forgot the pin."""
        if self.active is not None:
            self._send_pin(send, self._wall())
        elif self._scan_restore is not None:
            self._restore_scan(send)

    @property
    def scan_active(self) -> bool:
        return self.active is not None and self.active.get("mode") == "scan"

    def focus_record(self, rec: dict, send: Optional[Callable[[dict], None]]) -> None:
        """A ``focus`` line from the sensor. If the pin ended or moved while the
        engagement still runs (a deep scan took it, or the sensor's timer ran
        out first), put it back."""
        a = self.active
        if a is None:
            return
        if rec.get("on") is False or (rec.get("on") is True and rec.get("ch") != a["channel"]):
            if rec.get("on") is True and rec.get("why") == "capture":
                return                       # a deep scan has the radio; its end puts the pin back
            self._send_pin(send, self._wall())

    # -- tagging ---------------------------------------------------------------------

    def engagement_at(self, ts: object) -> Optional[dict]:
        if not isinstance(ts, (int, float)):
            return None
        a = self.active
        if a is not None and ts >= a["start"]:
            return a
        for e in reversed(self.ended):
            if e["start"] <= ts <= e["end"]:
                return e
        return None

    def tag(self, rec: dict) -> dict:
        """Adds the engagement to a finding or frame-log line from its time (a
        flood summary: when the flood started)."""
        when = rec.get("started") if rec.get("ended") is True else rec.get("ts")
        e = self.engagement_at(when)
        if e is not None:
            rec["engagement_id"] = e["engagement_id"]
            rec["overwatch"] = True
            if e.get("bssid"):
                rec["engagement_bssid"] = e["bssid"]
        return rec


class Tagged:
    """A findings writer that tags what it writes with the engagement."""

    def __init__(self, inner, desk: FocusDesk) -> None:
        self.inner = inner
        self.desk = desk

    def write(self, rec: dict) -> None:
        self.inner.write(self.desk.tag(rec))

    def close(self) -> None:
        self.inner.close()

    def __getattr__(self, name):
        return getattr(self.inner, name)
