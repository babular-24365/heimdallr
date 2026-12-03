"""Captures for Ragnar's Wi-Fi Defense tab (design section 12).

Ragnar writes ``capture-request.json`` ({"id", "seconds", "channel"}) into the
capture folder (``/run/heimdallr``, in memory). The bridge takes it, asks the
sensor for a capture, and writes every frame line to ``capture-<id>.jsonl.part``.
When the sensor's ``fdone`` line arrives, a final ``fdone`` line is added and the
file is renamed to ``capture-<id>.jsonl``: Ragnar reads it, then deletes it.

Anything that stops a capture (no sensor, old firmware, busy, a timeout, a
disconnect) still ends in a ``capture-<id>.jsonl`` with an ``fdone`` line that has
an ``error``, so Ragnar never waits for nothing.

Frame lines carry neighbours' addresses and network names, so they never go to
the frames log, the findings or ``aps.json``; only this folder, briefly.
"""

import json
import logging
import os
import re
import time
from typing import Callable, Optional

log = logging.getLogger("heimdallr.capture")

REQUEST = "capture-request.json"
ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,24}$")
SECS_MIN, SECS_MAX = 3, 120
GRACE_S = 10            # how long after the window the sensor's fdone may take
STALE_S = 600           # capture files Ragnar never collected are removed after this

# Keys a frame line may carry (anything else from the sensor is dropped).
FRAME_KEYS = ("t", "k", "s", "d", "b", "ch", "r", "ms", "p", "rc", "n", "ss", "sec")
# Handshake summaries during a deep capture (firmware 0.7.0+): never anything crackable.
EAP_KEYS = ("t", "msg", "pmkid", "sta", "bssid", "to_ap", "ch", "rssi")

NO_SENSOR = "The Heimdallr sensor isn't connected to the bridge."
OLD_FIRMWARE = "Update the Heimdallr sensor's firmware to 0.6.0 or newer to use it with Wi-Fi Defense."
BUSY = "Another Wi-Fi Defense capture is still running on the sensor."
TIMEOUT = "The sensor stopped answering during the capture."
GONE = "The sensor disconnected during the capture."


def final_path(directory: str, cap_id: str) -> str:
    return os.path.join(directory, "capture-%s.jsonl" % cap_id)


class CaptureDesk:
    """Takes Wi-Fi Defense capture requests and writes the sensor's frame lines."""

    def __init__(self, directory: Optional[str], clock: Callable[[], float] = time.monotonic,
                 wall: Callable[[], float] = time.time) -> None:
        self.dir = directory
        self._clock = clock
        self._wall = wall
        self.active: Optional[dict] = None
        self.last: Optional[dict] = None       # summary of the last capture, for status.json
        self._next_clean = 0.0

    # -- requests ----------------------------------------------------------------

    def _take_request(self) -> Optional[dict]:
        path = os.path.join(self.dir, REQUEST)
        try:
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
        except OSError:
            return None
        try:
            os.remove(path)
        except OSError:
            pass
        try:
            req = json.loads(text)
        except ValueError:
            log.warning("capture request isn't valid JSON; ignored")
            return None
        return req if isinstance(req, dict) else None

    def poll(self, send: Optional[Callable[[dict], None]], supported: bool) -> None:
        """Call often (about once a second). Starts requested captures, ends stuck ones."""
        if not self.dir or not os.path.isdir(self.dir):
            return
        if self.active is not None and self._clock() > self.active["deadline"]:
            self._finish(error=TIMEOUT)
            if send is not None:
                try:
                    send({"cmd": "capture", "off": True})
                except OSError:
                    pass
        self._clean()
        req = self._take_request()
        if req is None:
            return
        cap_id = req.get("id")
        if not isinstance(cap_id, str) or not ID_RE.match(cap_id):
            log.warning("capture request with a bad id; ignored")
            return
        secs = req.get("seconds")
        ch = req.get("channel") or 0
        deep = req.get("deep") is True
        if (not isinstance(secs, int) or isinstance(secs, bool) or not SECS_MIN <= secs <= SECS_MAX
                or not isinstance(ch, int) or isinstance(ch, bool) or not 0 <= ch <= 255):
            self._write_error(cap_id, "Capture length must be %d-%d s and the channel 0-255." % (SECS_MIN, SECS_MAX))
            return
        if self.active is not None:
            self._write_error(cap_id, BUSY)
            return
        if send is None:
            self._write_error(cap_id, NO_SENSOR)
            return
        if not supported:
            self._write_error(cap_id, OLD_FIRMWARE)
            return
        part = final_path(self.dir, cap_id) + ".part"
        try:
            fh = open(part, "w", encoding="utf-8")
        except OSError as exc:
            log.warning("can't write capture file: %s", exc)
            return
        self.active = {"id": cap_id, "secs": secs, "ch": ch, "fh": fh, "part": part, "lines": 0,
                       "started": False, "deadline": self._clock() + secs + GRACE_S, "at": round(self._wall()),
                       "deep": deep, "t0": self._clock()}
        log.info("Wi-Fi Defense capture %s: %d s, %s", cap_id, secs, "ch %d" % ch if ch else "channel plan")
        try:
            cmd = {"cmd": "capture", "s": secs, "ch": ch, "id": cap_id}
            if deep:
                cmd["deep"] = True
            send(cmd)
        except OSError:
            self._finish(error=GONE)

    # -- sensor lines ------------------------------------------------------------

    def handle(self, rec: dict) -> None:
        """An f, fstart or fdone line from the sensor."""
        a = self.active
        if a is None:
            return
        t = rec.get("t")
        if t == "f":
            a["fh"].write(json.dumps({k: rec[k] for k in FRAME_KEYS if k in rec}, separators=(",", ":")) + "\n")
            a["lines"] += 1
        elif t == "eap":
            if a["deep"] and a["started"]:
                line = {k: rec[k] for k in EAP_KEYS if k in rec}
                line["ms"] = int((self._clock() - a["t0"]) * 1000)
                a["fh"].write(json.dumps(line, separators=(",", ":")) + "\n")
                a["lines"] += 1
        elif t == "fstart" and rec.get("id") == a["id"]:
            a["started"] = True
            a["t0"] = self._clock()
            a["deep_info"] = {k: rec.get(k) for k in ("deep", "eapol", "probes") if k in rec}
        elif t == "fdone" and rec.get("id") == a["id"]:
            self._finish(done=rec)

    def node_error(self, msg: str) -> None:
        """An err line starting "capture:": the sensor refused the request."""
        if self.active is not None and not self.active["started"]:
            self._finish(error="The sensor refused the capture (%s)." % msg)

    def disconnected(self) -> None:
        if self.active is not None:
            self._finish(error=GONE)

    # -- files -------------------------------------------------------------------

    def _finish(self, done: Optional[dict] = None, error: Optional[str] = None) -> None:
        a = self.active
        self.active = None
        end = {"t": "fdone", "id": a["id"], "secs": a["secs"], "ch": a["ch"], "lines": a["lines"]}
        if done is not None:
            end.update({k: done.get(k) for k in ("dropped", "chs", "why") if k in done})
        if a.get("deep"):
            end["deep"] = dict(a.get("deep_info") or {}, asked=True)
        if error:
            end["error"] = error
        try:
            a["fh"].write(json.dumps(end) + "\n")
            a["fh"].close()
            os.replace(a["part"], final_path(self.dir, a["id"]))
        except OSError as exc:
            log.warning("can't finish capture file: %s", exc)
        self.last = dict(end, at=a["at"])
        self.last.pop("t", None)
        if error:
            log.warning("Wi-Fi Defense capture %s ended: %s", a["id"], error)
        else:
            log.info("Wi-Fi Defense capture %s done: %d lines, %s dropped", a["id"], a["lines"], end.get("dropped"))

    def _write_error(self, cap_id: str, error: str) -> None:
        path = final_path(self.dir, cap_id)
        try:
            with open(path + ".part", "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"t": "fdone", "id": cap_id, "lines": 0, "error": error}) + "\n")
            os.replace(path + ".part", path)
        except OSError as exc:
            log.warning("can't write capture file: %s", exc)
        log.info("Wi-Fi Defense capture %s not started: %s", cap_id, error)

    def _clean(self) -> None:
        now = self._clock()
        if now < self._next_clean:
            return
        self._next_clean = now + 60
        cutoff = self._wall() - STALE_S
        try:
            names = os.listdir(self.dir)
        except OSError:
            return
        for name in names:
            if not name.startswith("capture-") or name == REQUEST:
                continue
            if self.active is not None and name == os.path.basename(self.active["part"]):
                continue
            path = os.path.join(self.dir, name)
            try:
                if os.stat(path).st_mtime < cutoff:
                    os.remove(path)
            except OSError:
                pass
