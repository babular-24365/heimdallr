"""Decide which deauth/disassoc frames become Watchtower findings.

The node reports every frame it hears; this module applies a **profile**:

* ``alert`` (default): broadcast deauths, and floods from one sender or across a
  channel. Normal disconnects and roaming stay out of Watchtower.
* ``troubleshoot``: the alerts above, plus every disconnect as an ``info``
  finding with the devices named and the reason code in plain English. For
  chasing drop-outs and roaming problems.
* ``off``: nothing goes to Watchtower (the frame log still records everything).

``watch`` lists MACs (or prefixes) that are always reported, in any profile but
``off``; ``ignore`` lists MACs that never are. Thresholds count frames within a
sliding window (``window_s``).

A flood's first finding is written when it crosses the threshold, so its count
is only the start. The flood is followed until ``flood_end_s`` seconds pass with
no frames; then one more finding, of the same kind and severity, gives its full
size: every frame, how long it lasted, the busiest window and every device hit.
"""

from __future__ import annotations

import time
from collections import Counter, deque
from typing import Callable, Deque, Dict, Iterable, List, Optional, Tuple

from .reasons import describe

BROADCAST = "ff:ff:ff:ff:ff:ff"
PROFILES = ("off", "alert", "troubleshoot")
SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

DEFAULTS = {
    "profile": "alert",
    "window_s": 10,
    "flood_frames": 30,            # unicast frames from one sender in the window
    "channel_flood_frames": 60,    # frames on one channel in the window ...
    "channel_flood_senders": 3,    # ... from at least this many senders
    "broadcast_high_frames": 10,   # broadcast frames from one sender: medium below, high at/above
    "realert_s": 60,               # repeat a standing alert at most this often (escalations go at once)
    "flood_end_s": 30,             # a reported flood ends after this long without frames: one summary finding
    # An AP repeatedly removing clients for handshake/authentication reasons is
    # usually a wrong password or a security mismatch, not an attack: rate such a
    # flood lower so it shows in Watchtower without paging. Any other reason in
    # the window, a hidden (protected) reason, or a sender that isn't the BSSID
    # keeps the normal severity.
    "ap_handshake_reasons": [2, 15, 16, 17, 23],
    "ap_handshake_severity": "medium",
    # One of YOUR trusted APs turning away devices with stale sessions: reason
    # 2, 6 or 7 (a device sent data the AP no longer accepts: it woke from sleep,
    # came back in range after the AP dropped it as idle, or walked past and
    # roamed on). Seen every morning, after breaks and after lunch in a busy
    # office. Rated lower only when every frame in the window fits: from a
    # trusted radio of yours, as the AP itself, with one of these reasons (or an
    # ap_handshake_reasons one), no more than ap_stale_max_db off its beacons,
    # and the burst as a whole at its beacons' signal (at least half the frames
    # within the close margin). Protected (PMF) frames from your AP, or from a
    # device logging off it, fit too: they can't be forged so devices accept
    # them. Anything else in the window keeps the normal severity.
    "ap_stale_reasons": [2, 6, 7],
    "ap_stale_max_db": 10,
    "ap_stale_severity": "medium",
    # A NEIGHBOUR's AP (one the sensor hears beaconing that isn't yours) doing
    # the same, by the same test against its own beacons. A deauth under its
    # address can only disconnect its own devices: yours ignore deauths from an
    # AP they aren't joined to. Such frames don't make your APs' burst HIGH, and
    # a burst of only those is this severity. Off with ap_stale_reasons: [].
    "neighbour_stale_severity": "low",
    "troubleshoot_severity": "info",
    "watch_severity": "low",
    "watch": [],
    "ignore": [],
}

Lookup = Callable[[str], Optional[dict]]
# (sender MAC, frame RSSI) -> None when the sender isn't one of your trusted AP
# radios, else how its signal compares with its own beacons: the frame's
# offset in dB and the "close" margin (offset None when either is unknown).
OwnApCheck = Callable[[str, Optional[int]], Optional[Tuple[Optional[float], float]]]
# MAC -> the sensor's record for any AP radio it has heard beaconing (channel
# and signal baseline), or None. Used for neighbours' APs and channel bleed.
ApInfo = Callable[[str], Optional[dict]]

# Bleed: on 2.4 GHz a strong AP is also heard, much weaker, while the sensor is
# tuned a few channels away (6 and 11 overlap at their edges).
BLEED_MAX_CHANNELS = 5


def bled(rec: dict, ap: Optional[dict]) -> Optional[int]:
    """The AP's own channel when ``rec`` (heard while tuned to rec["ch"]) is
    plausibly that AP's frame bleeding over from a nearby 2.4 GHz channel:
    a different channel, at most BLEED_MAX_CHANNELS away, and weaker than its
    beacons. Else None."""
    if not isinstance(ap, dict):
        return None
    ch, home, rssi = rec.get("ch"), ap.get("ch"), rec.get("rssi")
    if not all(isinstance(x, int) for x in (ch, home, rssi)):
        return None
    if not (1 <= ch <= 14 and 1 <= home <= 14 and 0 < abs(ch - home) <= BLEED_MAX_CHANNELS):
        return None
    n, base = ap.get("rssi_n"), ap.get("rssi_avg")
    if not (isinstance(n, int) and n >= 5 and isinstance(base, (int, float))):
        base = ap.get("rssi")
    return home if isinstance(base, (int, float)) and rssi < base else None


def fit_kind(fit: object) -> str:
    """'close', 'near', 'any' or 'bleed' for a Window fit ('' when it doesn't
    fit); a neighbour's AP's fits are the same with an 'n:' prefix."""
    return fit.split(":")[-1] if isinstance(fit, str) else ""


def signal_offset(rssi: Optional[int], ap: Optional[dict]) -> Tuple[Optional[float], float]:
    """(how far a frame's signal is from an AP's beacons in dB, the "close"
    margin). Same margins as the Explain prompt's signal check: max(4, 2 x
    spread + 3) dB around its usual signal (from 5+ beacons), or 6 dB around
    its last beacon when there's no baseline yet. Offset None when unknown."""
    if not isinstance(rssi, int) or not isinstance(ap, dict):
        return None, 0.0
    n, avg, dev = ap.get("rssi_n"), ap.get("rssi_avg"), ap.get("rssi_dev")
    if isinstance(n, int) and n >= 5 and isinstance(avg, (int, float)) and isinstance(dev, (int, float)):
        return abs(rssi - avg), max(4.0, 2 * dev + 3)
    last = ap.get("rssi")
    if isinstance(last, (int, float)):
        return abs(rssi - last), 6.0
    return None, 0.0


def signal_matches(rssi: Optional[int], ap: Optional[dict]) -> bool:
    """True when a frame's signal matches an AP's beacons closely enough to say
    the AP itself sent it (within the "close" margin of signal_offset)."""
    off, margin = signal_offset(rssi, ap)
    return off is not None and off <= margin


def _prefixes(values: Iterable[object]) -> List[str]:
    out = []
    for v in values or []:
        if isinstance(v, str) and v.strip():
            out.append(v.strip().lower().replace("-", ":").rstrip(":"))
    return out


def _matches(mac: Optional[str], prefixes: List[str]) -> bool:
    return bool(mac) and any(mac.startswith(p) for p in prefixes)


class Window:
    """Frames seen for one key within the last ``span`` seconds."""

    def __init__(self, span: float) -> None:
        self.span = span
        self.items: Deque[Tuple[float, int, Optional[int], str, str, object]] = deque()

    def add(self, now: float, count: int, reason: Optional[int], target: str, sender: str,
            stale: object = False) -> None:
        """``stale``: how the frame fits an AP's stale-session deauth: False
        (it doesn't), "close" (at its beacons' signal), "near" (a few dB
        further off), "any" (protected; its signal isn't judged), each with an
        "n:" prefix for a neighbour's AP, or "bleed" (an AP's frame heard from
        a nearby channel: judged on its own channel, neutral here)."""
        self.items.append((now, count, reason, target, sender, stale))
        self.prune(now)

    def _judged(self) -> list:
        return [i for i in self.items if i[5] != "bleed"]

    def all_stale(self) -> bool:
        """Every frame in the window fits an AP's stale-session deauth (bleed
        aside, with at least one that isn't bleed), and the burst as a whole is
        at the beacons' signal: at least as many frames "close" as "near" (the
        median frame within the close margin)."""
        items = self._judged()
        if not items or not all(i[5] for i in items):
            return False
        close = sum(i[1] for i in items if fit_kind(i[5]) == "close")
        near = sum(i[1] for i in items if fit_kind(i[5]) == "near")
        return close >= near

    def neighbours_only(self) -> bool:
        """Every judged frame is from a neighbour's AP."""
        items = self._judged()
        return bool(items) and all(isinstance(i[5], str) and i[5].startswith("n:") for i in items)

    def neighbour_frames(self) -> int:
        return sum(i[1] for i in self._judged() if isinstance(i[5], str) and i[5].startswith("n:"))

    def own_senders(self) -> List[str]:
        """Senders with judged frames that aren't a neighbour's."""
        return sorted({i[4] for i in self._judged() if not (isinstance(i[5], str) and i[5].startswith("n:"))})

    def prune(self, now: float) -> None:
        while self.items and now - self.items[0][0] > self.span:
            self.items.popleft()

    @property
    def frames(self) -> int:
        return sum(i[1] for i in self.items)

    def reasons(self) -> Dict[str, int]:
        c: Counter = Counter()
        for _, n, reason, _, _, _ in self.items:
            c["hidden" if reason is None else str(reason)] += n
        return dict(c)

    def targets(self) -> List[str]:
        return sorted({i[3] for i in self.items})

    def senders(self) -> List[str]:
        return sorted({i[4] for i in self.items})


class Rules:
    def __init__(self, config: Optional[dict] = None, lookup: Optional[Lookup] = None,
                 node: str = "heimdallr", clock: Callable[[], float] = time.monotonic,
                 wall: Callable[[], float] = time.time, own_ap: Optional[OwnApCheck] = None,
                 ap_info: Optional[ApInfo] = None) -> None:
        self.cfg = dict(DEFAULTS)
        self.cfg.update({k: v for k, v in (config or {}).items() if k in DEFAULTS})
        if self.cfg["profile"] not in PROFILES:
            raise ValueError("profile must be one of %s" % ", ".join(PROFILES))
        self._handshake = {str(r) for r in self.cfg["ap_handshake_reasons"] or []}
        self._stale = {int(r) for r in self.cfg["ap_stale_reasons"] or [] if isinstance(r, int)}
        self._stale_also = {int(r) for r in self._handshake if r.lstrip("-").isdigit()} if self._stale else set()
        self.own_ap = own_ap
        self.ap_info = ap_info
        for key in ("troubleshoot_severity", "watch_severity", "ap_handshake_severity", "ap_stale_severity",
                    "neighbour_stale_severity"):
            if self.cfg[key] not in SEV_RANK:
                raise ValueError("%s must be one of %s" % (key, ", ".join(SEV_RANK)))
        self._calls = 0
        self._ts: Optional[float] = None
        self.lookup = lookup
        self.node = node
        self._clock = clock
        self._wall = wall
        self._watch = _prefixes(self.cfg["watch"])
        self._ignore = _prefixes(self.cfg["ignore"])
        self._windows: Dict[tuple, Window] = {}
        self._alerted: Dict[tuple, Tuple[float, int]] = {}  # key -> (time, severity rank)
        self._floods: Dict[tuple, dict] = {}                # key -> a reported flood still going

    # -- helpers -------------------------------------------------------------

    def _win(self, key: tuple) -> Window:
        w = self._windows.get(key)
        if w is None:
            w = self._windows[key] = Window(float(self.cfg["window_s"]))
        return w

    def _who(self, mac: Optional[str]) -> Optional[dict]:
        if not mac or self.lookup is None:
            return None
        try:
            return self.lookup(mac)
        except Exception:
            return None

    def _name(self, mac: Optional[str]) -> str:
        if not mac:
            return "?"
        if mac == BROADCAST:
            return "everyone (broadcast)"
        who = self._who(mac)
        if who and who.get("match") not in (None, "unknown", "invalid", "private"):
            return "%s [%s]" % (who.get("label") or mac, mac)
        if who and who.get("match") == "private":
            return "private address %s" % mac
        return mac

    def _forget(self, now: float) -> None:
        """Drop empty windows and old alert memory so state stays small."""
        for key in list(self._windows):
            self._windows[key].prune(now)
            if not self._windows[key].items:
                del self._windows[key]
        keep = float(self.cfg["realert_s"]) * 2
        for key in [k for k, (t, _) in self._alerted.items() if now - t > keep]:
            del self._alerted[key]

    def _own_signal(self, mac: str, rssi: object) -> Optional[Tuple[Optional[float], float]]:
        """None unless ``mac`` is one of your trusted AP radios; else its
        (signal offset, close margin) from the bridge."""
        if self.own_ap is None or not mac:
            return None
        try:
            got = self.own_ap(mac, rssi if isinstance(rssi, int) else None)
        except Exception:
            return None
        if not isinstance(got, tuple) or len(got) != 2:
            return None
        return got

    def _stale_fit(self, src: str, dst: str, bssid: str, reason: Optional[int], rec: dict) -> object:
        """How a unicast frame fits a trusted AP's stale-session deauth (see
        Window.add). False unless the stale check is on."""
        return self.stale_check(src, dst, bssid, reason, rec)[0]

    def stale_check(self, src: str, dst: str, bssid: str, reason: Optional[int],
                    rec: dict) -> Tuple[object, str]:
        """(how a frame fits a trusted AP's stale-session deauth, why), for the
        rules and for ``--why``. The fit is False, "close", "near" or "any"
        (see Window.add); the text says why in a few words."""
        if not self._stale:
            return False, "the stale-session check is off"
        if dst == BROADCAST:
            return False, "broadcast (never rated lower)"
        prot = bool(rec.get("prot")) and reason is None
        if src and src == bssid:
            ap = self._ap(src)
            own = self._own_signal(src, rec.get("rssi"))
            tag, who = "", ""
            if own is None:
                if not ap:
                    return False, "not one of your trusted radios"
                rssi = rec.get("rssi")
                own = signal_offset(rssi if isinstance(rssi, int) else None, ap)
                tag, who = "n:", " (a neighbour's AP)"
            if prot:
                return tag + "any", "fits%s: protected (PMF), signal not judged" % who
            if reason not in self._stale and reason not in self._stale_also:
                return False, "reason %s isn't a stale-session or handshake reason" % (
                    "missing" if reason is None else reason)
            off, margin = own
            if off is None:
                return False, "no signal to compare with its beacons"
            if off <= margin:
                return tag + "close", "fits%s: at its beacons' signal" % who
            limit = max(margin, float(self.cfg["ap_stale_max_db"]))
            if off <= limit:
                return tag + "near", "fits%s: a few dB off its beacons (allowed while half the burst is close)" % who
            home = bled(rec, ap)
            if home is not None:
                return "bleed", "heard from its own channel (ch %d), judged there" % home
            return False, "signal %g dB off its beacons (limit %g)" % (off, limit)
        if prot and bssid and dst == bssid:
            if self._own_signal(bssid, None) is not None:
                return "any", "fits: a device logging off your AP, protected"
            if self._ap(bssid):
                return "n:any", "fits (a neighbour's AP): a device logging off it, protected"
        if bssid and dst == bssid:
            return False, "sent by a device to the AP, not by the AP"
        return False, "not sent as the AP itself"

    def _ap(self, mac: str) -> Optional[dict]:
        """The sensor's record for the AP radio ``mac``, if it has heard it beacon."""
        if self.ap_info is None or not mac:
            return None
        try:
            got = self.ap_info(mac)
        except Exception:
            return None
        return got if isinstance(got, dict) else None

    def _due(self, key: tuple, severity: str, now: float) -> bool:
        rank = SEV_RANK[severity]
        last = self._alerted.get(key)
        if last is None or rank > last[1] or now - last[0] >= float(self.cfg["realert_s"]):
            self._alerted[key] = (now, rank)
            return True
        return False

    def _finding(self, rec: dict, severity: str, detector: str, summary: str,
                 src: str, target: str, extra: Optional[dict] = None) -> dict:
        f = {
            "ts": round(self._ts if self._ts is not None else self._wall(), 3),
            "severity": severity,
            "detector": detector,
            "summary": summary,
            "src": src,
            "target": target,
            "bssid": rec.get("bssid"),
            "module": "heimdallr:%s" % self.node,
            "sub": rec.get("sub"),
            "ch": rec.get("ch"),
            "rssi": rec.get("rssi"),
            "prot": rec.get("prot"),
        }
        for key, mac in (("src_who", src), ("target_who", target), ("bssid_who", rec.get("bssid"))):
            who = self._who(mac) if mac and mac != "multiple" else None
            if who:
                f[key] = who
        if extra:
            f.update(extra)
        return f

    # -- main ------------------------------------------------------------------

    def reset(self) -> None:
        """Forget all windows, alerts and floods (the node restarted; its clock
        did too). Call finish() first to keep the floods' summaries."""
        self._windows.clear()
        self._alerted.clear()
        self._floods.clear()

    # -- flood summaries -----------------------------------------------------------

    def _flood_note(self, key: tuple, w: Window, now: float, count: int, rec: dict,
                    found: Optional[dict], lead: Callable[[List[str], List[str]], str], grow: int) -> None:
        """Follow a flood once it has a finding: ``found`` is the finding this
        frame raised for ``key`` (or None); ``lead(targets, senders)`` names the
        flood for its summary."""
        ep = self._floods.get(key)
        if ep is None:
            if found is None:
                return
            first = w.items[0][0] if w.items else now
            self._floods[key] = ep = {
                "start": first, "start_ts": (self._ts - (now - first)) if self._ts is not None else None,
                "last": now, "frames": w.frames, "peak": w.frames, "reported": 0, "rank": -1,
                "finding": found, "targets": set(w.targets()), "senders": set(w.senders()),
                "reasons": Counter(w.reasons()), "lead": lead, "grow": max(1, int(grow)), "ch": rec.get("ch")}
        else:
            ep["frames"] += count
            ep["peak"] = max(ep["peak"], w.frames)
            ep["last"] = now
            ep["targets"].update(w.targets())
            ep["senders"].update(w.senders())
            reason = rec.get("reason") if isinstance(rec.get("reason"), int) else None
            ep["reasons"]["hidden" if reason is None else str(reason)] += count
        if found is not None:
            ep["reported"] = max(ep["reported"], int(found.get("frames") or 0))
            if SEV_RANK.get(found["severity"], 0) >= ep["rank"]:
                ep["rank"] = SEV_RANK.get(found["severity"], 0)
                ep["finding"] = found
                ep["lead"] = lead

    def _summary(self, ep: dict) -> Optional[dict]:
        """The finding for a flood that ended, or None when it hardly grew
        after its last finding (the finding already said it)."""
        if ep["frames"] < ep["reported"] + ep["grow"]:
            return None
        base = ep["finding"]
        span = int(self.cfg["window_s"])
        dur = max(1, int(round(ep["last"] - ep["start"])))
        f = dict(base)
        f["ts"] = round(self._ts if self._ts is not None else self._wall(), 3)
        targets, senders = sorted(ep["targets"]), sorted(ep["senders"])
        f["summary"] = "%s: over, %d frames in %d s (up to %d in %d s); the first alert counted %d" % (
            ep["lead"](targets, senders), ep["frames"], dur, ep["peak"], span, ep["reported"])
        f.update({"ended": True, "frames": ep["frames"], "duration_s": dur, "peak": ep["peak"],
                  "window_s": span, "reported_frames": ep["reported"], "reasons": dict(ep["reasons"]),
                  "targets": len(targets), "senders": len(senders)})
        if ep.get("start_ts") is not None:
            f["started"] = round(ep["start_ts"], 3)
        if len(targets) > 1 and f.get("target") not in (None, "multiple") and not str(f.get("target")).startswith("channel"):
            f["target"] = "multiple"
            f.pop("target_who", None)
        return f

    def tick(self, now: float) -> List[dict]:
        """Summaries of floods with no frames for ``flood_end_s`` (``now`` on the
        clock process() gets). The bridge calls it on every heartbeat."""
        out: List[dict] = []
        quiet = float(self.cfg["flood_end_s"])
        for key in [k for k, ep in self._floods.items() if now - ep["last"] >= quiet]:
            ep = self._floods.pop(key)
            self._ts = None
            f = self._summary(ep)
            if f is not None:
                out.append(f)
        return out

    def finish(self) -> List[dict]:
        """Summaries of every flood still going (before a reset or a restart)."""
        out: List[dict] = []
        self._ts = None
        for ep in self._floods.values():
            f = self._summary(ep)
            if f is not None:
                out.append(f)
        self._floods.clear()
        return out

    def process(self, rec: dict, now: Optional[float] = None, ts: Optional[float] = None) -> List[dict]:
        """Findings for one ``df`` record (possibly none). ``now`` is the frame's
        time in seconds on any steady clock (the bridge passes the node's uptime,
        so frames that sat in a buffer still count in the right window); ``ts`` is
        its wall-clock time for the finding."""
        if rec.get("t") != "df" or self.cfg["profile"] == "off":
            return []
        src = (rec.get("src") or "").lower()
        dst = (rec.get("dst") or "").lower()
        bssid = (rec.get("bssid") or "").lower()
        if _matches(src, self._ignore) or _matches(dst, self._ignore):
            return []
        try:
            count = max(1, int(rec.get("count") or 1))
        except (TypeError, ValueError):
            count = 1
        reason = rec.get("reason") if isinstance(rec.get("reason"), int) else None
        ch = rec.get("ch")
        now = self._clock() if now is None else now
        ended = self.tick(now) if self._floods else []
        self._ts = ts
        self._calls += 1
        if self._calls % 256 == 0:
            self._forget(now)
        span = int(self.cfg["window_s"])
        sub = rec.get("sub") or "deauth"
        findings: List[dict] = ended
        stale = False

        if dst == BROADCAST:
            w = self._win(("bcast", src))
            w.add(now, count, reason, dst, src)
            n = w.frames
            sev = "high" if n >= int(self.cfg["broadcast_high_frames"]) else "medium"
            had = len(findings)
            if self._due(("bcast", src), sev, now):
                findings.append(self._finding(
                    rec, sev, "deauth_flood" if sev == "high" else "deauth_broadcast",
                    "Broadcast %s from %s on ch %s: %d frame%s in %d s (%s)" % (
                        sub, self._name(src), ch, n, "" if n == 1 else "s", span,
                        describe(reason, bool(rec.get("prot")))),
                    src, BROADCAST, {"frames": n, "window_s": span, "reasons": w.reasons()}))
            self._flood_note(("bcast", src), w, now, count, rec, findings[-1] if len(findings) > had else None,
                             lambda t, s, src=src, sub=sub, ch=ch: "Broadcast %s from %s on ch %s" % (
                                 sub, self._name(src), ch),
                             int(self.cfg["broadcast_high_frames"]))
        else:
            # One of your trusted APs, as itself, turning away a device with a
            # stale session, at about the signal of its own beacons.
            stale = self._stale_fit(src, dst, bssid, reason, rec)
            w = self._win(("src", src))
            w.add(now, count, reason, dst, src, stale)
            n = w.frames
            reasons = w.reasons()
            ap_handshake = bool(src) and src == bssid and bool(self._handshake) \
                and set(reasons) <= self._handshake
            ap_stale = not ap_handshake and bool(src) and src == bssid and w.all_stale()
            neighbour = ap_stale and w.neighbours_only()
            sev = (self.cfg["ap_handshake_severity"] if ap_handshake
                   else self.cfg["neighbour_stale_severity"] if neighbour
                   else self.cfg["ap_stale_severity"] if ap_stale else "high")
            had = len(findings)
            if n >= int(self.cfg["flood_frames"]) and self._due(("src", src), sev, now):
                targets = w.targets()
                target = targets[0] if len(targets) == 1 else "multiple"
                to = self._name(target) if target != "multiple" else "%d devices" % len(targets)
                extra = {"frames": n, "window_s": span, "reasons": reasons, "targets": len(targets)}
                if ap_handshake:
                    top = max(reasons, key=lambda r: reasons[r])
                    findings.append(self._finding(
                        rec, sev, "deauth_ap_handshake",
                        "AP %s repeatedly disconnected %s on ch %s: %d frames in %d s, mostly %s. "
                        "Usually a wrong password or security-settings mismatch on the device" % (
                            self._name(src), to, ch, n, span, describe(int(top))),
                        src, target, extra))
                elif neighbour:
                    findings.append(self._finding(
                        rec, sev, "deauth_neighbour_stale",
                        "A neighbour's AP %s (not one of yours) turned away %s with stale sessions on ch %s: "
                        "%d frames in %d s (%s), at about the signal of its own beacons. Its deauths can only "
                        "disconnect its own devices, not yours; if one of your devices was disconnected, treat "
                        "it as an attack" % (
                            self._name(src), to, ch, n, span,
                            "; ".join(describe(None, True) if r == "hidden" else describe(int(r))
                                      for r in sorted(reasons, key=lambda r: (r == "hidden", r.zfill(3))))),
                        src, target, extra))
                elif ap_stale:
                    findings.append(self._finding(
                        rec, sev, "deauth_ap_stale",
                        "Your AP %s turned away %s with stale sessions on ch %s: %d frames in %d s "
                        "(%s), at about the signal of its own beacons. Usual when devices wake up or come "
                        "back in range; if the AP's own log doesn't show it, treat it as spoofed" % (
                            self._name(src), to, ch, n, span,
                            "; ".join(describe(None, True) if r == "hidden" else describe(int(r))
                                      for r in sorted(reasons, key=lambda r: (r == "hidden", r.zfill(3))))),
                        src, target, extra))
                else:
                    findings.append(self._finding(
                        rec, "high", "deauth_flood",
                        "%s flood from %s to %s on ch %s: %d frames in %d s" % (
                            sub.capitalize(), self._name(src), to, ch, n, span),
                        src, target, extra))

            def lead(t: List[str], s: List[str], src: str = src, sub: str = sub, ch: object = ch,
                     kind: str = ("handshake" if ap_handshake else "neighbour" if neighbour
                                  else "stale" if ap_stale else "flood")) -> str:
                to = self._name(t[0]) if len(t) == 1 else "%d devices" % len(t)
                if kind == "handshake":
                    return "AP %s repeatedly disconnecting %s on ch %s" % (self._name(src), to, ch)
                if kind == "neighbour":
                    return "A neighbour's AP %s (not one of yours) turning away %s on ch %s" % (
                        self._name(src), to, ch)
                if kind == "stale":
                    return "Your AP %s turning away %s with stale sessions on ch %s" % (self._name(src), to, ch)
                return "%s flood from %s to %s on ch %s" % (sub.capitalize(), self._name(src), to, ch)
            self._flood_note(("src", src), w, now, count, rec, findings[-1] if len(findings) > had else None,
                             lead, int(self.cfg["flood_frames"]))

        cw = self._win(("ch", ch))
        cw.add(now, count, reason, dst, src, stale)
        had = len(findings)
        senders = cw.senders()
        ch_stale = cw.all_stale()
        ch_neighbour = ch_stale and cw.neighbours_only()
        ch_sev = (self.cfg["neighbour_stale_severity"] if ch_neighbour
                  else self.cfg["ap_stale_severity"] if ch_stale else "high")
        if (cw.frames >= int(self.cfg["channel_flood_frames"])
                and len(senders) >= int(self.cfg["channel_flood_senders"])
                and self._due(("ch", ch), ch_sev, now)):
            extra = {"frames": cw.frames, "window_s": span, "senders": len(senders),
                     "reasons": cw.reasons()}
            if ch_neighbour:
                findings.append(self._finding(
                    rec, ch_sev, "deauth_neighbour_stale",
                    "%d neighbours' AP radios on ch %s (not yours) turned away devices with stale sessions: "
                    "%d frames in %d s, each at about the signal of its own beacons. Their deauths can only "
                    "disconnect their own devices, not yours; if one of your devices was disconnected, treat "
                    "it as an attack" % (len(senders), ch, cw.frames, span),
                    "multiple", "channel %s" % ch, extra))
            elif ch_stale:
                own_n = len(cw.own_senders())
                theirs = cw.neighbour_frames()
                extra["neighbour_frames"] = theirs
                findings.append(self._finding(
                    rec, ch_sev, "deauth_ap_stale",
                    "%d of your AP radios on ch %s turned away devices with stale sessions: %d frames in %d s, "
                    "each at about the signal of its own beacons%s. Usual when many devices arrive or wake at "
                    "once; if the APs' own logs don't show it, treat it as spoofed" % (
                        own_n, ch, cw.frames, span,
                        " (%d of them from neighbours' APs doing the same)" % theirs if theirs else ""),
                    "multiple", "channel %s" % ch, extra))
            else:
                findings.append(self._finding(
                    rec, "high", "deauth_flood",
                    "Deauth flood on ch %s: %d frames from %d senders in %d s" % (
                        ch, cw.frames, len(senders), span),
                    "multiple", "channel %s" % ch, extra))
        self._flood_note(("ch", ch), cw, now, count, rec, findings[-1] if len(findings) > had else None,
                         lambda t, s, ch=ch, kind=("neighbour" if ch_neighbour else "stale" if ch_stale else "flood"):
                             ("Neighbours' AP radios on ch %s turning away devices with stale sessions" % ch
                              if kind == "neighbour" else
                              "Your AP radios on ch %s turning away devices with stale sessions" % ch
                              if kind == "stale" else
                              "Deauth flood on ch %s from %d senders" % (ch, len(s))),
                         int(self.cfg["channel_flood_frames"]))

        watched = any(_matches(m, self._watch) for m in (src, dst, bssid))
        if watched or self.cfg["profile"] == "troubleshoot":
            sev = self.cfg["watch_severity"] if watched else self.cfg["troubleshoot_severity"]
            findings.append(self._finding(
                rec, sev, "heimdallr_watch" if watched else "heimdallr_disconnect",
                self._event_text(rec, sub, src, dst, bssid, reason, count),
                src, dst, {"frames": count, "reason": reason,
                           "reason_text": describe(reason, bool(rec.get("prot")))}))
        return findings

    def _event_text(self, rec: dict, sub: str, src: str, dst: str, bssid: str,
                    reason: Optional[int], count: int) -> str:
        why = describe(reason, bool(rec.get("prot")))
        if src and src == bssid:
            text = "AP %s disconnected %s (%s, %s)" % (self._name(src), self._name(dst), sub, why)
        elif dst and dst == bssid:
            text = "%s left AP %s (%s, %s)" % (self._name(src), self._name(dst), sub, why)
        else:
            text = "%s from %s to %s (%s)" % (sub.capitalize(), self._name(src), self._name(dst), why)
        text += " on ch %s, %s dBm" % (rec.get("ch"), rec.get("rssi"))
        if count > 1:
            text += ", %d frames" % count
        return text
