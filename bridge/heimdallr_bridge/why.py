"""``--why``: why did deauths on a channel count as HIGH?

Reads the frame log and checks each deauth/disassoc against the same rule the
bridge uses to rate your own APs' stale-session bursts ``medium``
(``deauth_ap_stale``), sender by sender. A flood is rated lower only when every
frame in its 10 s window fits, so any frame listed under "doesn't fit" is
enough to make a flood around it HIGH.

Since bridge 0.13.2 each frame in the log carries the verdict the bridge
reached live (``fit``, ``why``, ``base``), so older frames are shown as judged
then, not against today's beacon signal (the sensor may have moved since).
Frames logged before that are checked against today's signal, and say so.

Read-only, and safe to share as it is: MAC addresses are shortened to their
last three bytes and no network names are printed.

    python3 -m heimdallr_bridge --why --ch 11 --since 10:00 --until 10:45
"""

from __future__ import annotations

import datetime as dt
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Callable, Dict, Iterable, Iterator, List, Optional

from . import __version__
from .aps import ApBook
from .ownnet import OwnNetworks
from .rules import BROADCAST, Rules, signal_offset

Out = Callable[[str], None]


def short(mac: Optional[str]) -> str:
    m = (mac or "").lower()
    return "..:" + m[-8:] if len(m) == 17 else (m or "?")


def parse_time(text: Optional[str], day: dt.date) -> Optional[float]:
    """'10:45' or '10:45:30' on ``day``, as a Unix time; None for None."""
    if not text:
        return None
    return dt.datetime.combine(day, dt.time.fromisoformat(text)).timestamp()


def frame_logs(path: str) -> List[Path]:
    """The frame log and its rotated copies, oldest first."""
    p = Path(path)
    olds = sorted(p.parent.glob(p.name + ".*"), key=lambda x: x.name, reverse=True)
    return [x for x in olds if x.suffix.lstrip(".").isdigit()] + ([p] if p.is_file() else [])


def read_frames(paths: Iterable[Path], t0: float, t1: float, ch: Optional[int]) -> Iterator[dict]:
    for path in paths:
        try:
            fh = path.open(encoding="utf-8", errors="replace")
        except OSError:
            continue
        with fh:
            for line in fh:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                ts = rec.get("ts")
                if rec.get("t") != "df" or not isinstance(ts, (int, float)) or not t0 <= ts <= t1:
                    continue
                if ch is not None and rec.get("ch") != ch:
                    continue
                yield rec


def explain(cfg: dict, frames: Iterable[dict], aps: ApBook, own: OwnNetworks, out: Out = print) -> int:
    """Print the breakdown for ``frames``. Returns how many frames don't fit."""

    def own_ap(mac: str, rssi: Optional[int]):
        return signal_offset(rssi, aps.get(mac)) if own.is_trusted(mac) else None

    rules = Rules(cfg.get("alerts") or {}, own_ap=own_ap, ap_info=lambda mac: own.known_ap(mac, aps.get(mac)))
    chans: Dict[object, Dict[str, dict]] = defaultdict(dict)
    for rec in frames:
        src = (rec.get("src") or "").lower()
        dst = (rec.get("dst") or "").lower()
        bssid = (rec.get("bssid") or "").lower()
        try:
            n = max(1, int(rec.get("count") or 1))
        except (TypeError, ValueError):
            n = 1
        reason = rec.get("reason") if isinstance(rec.get("reason"), int) else None
        if "fit" in rec and isinstance(rec.get("why"), str):
            fit, why, live = rec["fit"], rec["why"], True       # as the bridge judged it then
        else:
            fit, why = rules.stale_check(src, dst, bssid, reason, rec)
            live = False
        s = chans[rec.get("ch")].setdefault(src, {"n": 0, "reasons": Counter(), "why": Counter(),
                                                 "rssi": [], "bad": 0, "eg": {}, "base": [], "now": 0})
        if not live:
            s["now"] += n
        elif isinstance(rec.get("base"), (int, float)):
            s["base"].append(rec["base"])
        s["n"] += n
        s["reasons"]["hidden" if reason is None else str(reason)] += n
        if isinstance(rec.get("rssi"), int):
            s["rssi"].append(rec["rssi"])
        key = "signal too far off its beacons" if why.startswith("signal ") else why
        s["why"][key] += n
        if why.startswith("signal "):
            s["eg"].setdefault(key, "e.g. %s at %s dBm" % (why, rec.get("rssi")))
        if not fit:
            s["bad"] += n

    bad_total = 0
    older = sum(s["now"] for senders in chans.values() for s in senders.values())
    if not chans:
        out("No deauth/disassoc frames in that time.")
        return 0
    for ch in sorted(chans, key=lambda c: (not isinstance(c, int), c if isinstance(c, int) else 0)):
        senders = chans[ch]
        frames_n = sum(s["n"] for s in senders.values())
        bad = sum(s["bad"] for s in senders.values())
        bad_total += bad
        out("")
        out("ch %s: %d frame%s from %d sender%s; %d don't fit" % (
            ch, frames_n, "" if frames_n == 1 else "s", len(senders), "" if len(senders) == 1 else "s", bad))
        for src, s in sorted(senders.items(), key=lambda kv: -kv[1]["n"]):
            ap = aps.get(src)
            who = ("your radio" if own.is_trusted(src) else
                   "broadcast" if src == BROADCAST else
                   "an AP that isn't yours" if ap else "not a known AP (a device, or a spoofed address)")
            reasons = ", ".join("%s x%d" % (r, c) for r, c in sorted(s["reasons"].items(), key=lambda rc: -rc[1]))
            out("")
            out("  %s  %s  %d frame%s  reasons: %s" % (short(src), who, s["n"], "" if s["n"] == 1 else "s", reasons))
            if s["rssi"]:
                base = ""
                if s["base"]:
                    lo, hi = min(s["base"]), max(s["base"])
                    base = "; its beacons then %s dBm" % (("%g" % lo) if lo == hi else "%g..%g" % (lo, hi))
                    if s["now"]:
                        base += " (%d older frame%s checked against today's)" % (s["now"], "" if s["now"] == 1 else "s")
                elif ap and isinstance(ap.get("rssi_n"), int) and ap["rssi_n"] >= 5:
                    base = "; its beacons %s dBm +-%s (from %d)" % (ap.get("rssi_avg"), ap.get("rssi_dev"), ap["rssi_n"])
                elif ap and ap.get("rssi") is not None:
                    base = "; its last beacon %s dBm" % ap.get("rssi")
                out("    frames at %d..%d dBm%s" % (min(s["rssi"]), max(s["rssi"]), base))
            for why, c in s["why"].most_common():
                out("    %5d  %s" % (c, why))
                if why in s["eg"]:
                    out("           %s" % s["eg"][why])
    out("")
    if older:
        out("%d frame%s logged before bridge 0.13.2 %s checked against each radio's beacon signal as it is" % (
            older, "" if older == 1 else "s", "was" if older == 1 else "were"))
        out("now: if the sensor moved or restarted since, they may not match what the bridge decided then.")
        out("")
    if bad_total:
        out("A flood is rated lower only when every frame in its 10 s window fits, and at least half are at")
        out("the AP's own signal. Each frame that doesn't fit makes a flood around it HIGH. If a sender above is")
        out("your own AP or device, trust it in Heimdallr Nodes > Access Points; if you can't account for it,")
        out("treat it as a real attack.")
    else:
        out("Every frame fits: floods in this time are rated lower as your APs' stale sessions, as long as at")
        out("least half of each burst is at the AP's own signal.")
    return bad_total


def main(cfg: dict, ch: Optional[int] = None, since: Optional[str] = None, until: Optional[str] = None,
         date: Optional[str] = None, now: Optional[float] = None, out: Out = print) -> int:
    now = dt.datetime.now().timestamp() if now is None else now
    day = dt.date.fromisoformat(date) if date else dt.date.fromtimestamp(now)
    try:
        t1 = parse_time(until, day) if until else (now if not date else parse_time("23:59:59", day))
        t0 = parse_time(since, day) if since else t1 - 3600
    except ValueError as exc:
        out("Times are HH:MM (or HH:MM:SS) and the date YYYY-MM-DD: %s" % exc)
        return 2
    aps = ApBook(cfg.get("aps_file")).load()
    own = OwnNetworks(cfg.get("trust_file")).load()
    own.configure(cfg.get("own_ssids"), cfg.get("trusted_bssids"), aps.all(), cfg.get("distrusted_bssids") or [])
    out("Heimdallr --why (bridge %s; safe to share as it is: short MACs, no network names)" % __version__)
    out("Deauths %s, %s to %s, checked against the rule for your APs' stale sessions." % (
        "on ch %d" % ch if ch is not None else "on every channel",
        dt.datetime.fromtimestamp(t0).strftime("%Y-%m-%d %H:%M:%S"),
        dt.datetime.fromtimestamp(t1).strftime("%H:%M:%S")))
    explain(cfg, read_frames(frame_logs(cfg["frames_log"]), t0, t1, ch), aps, own, out)
    return 0
