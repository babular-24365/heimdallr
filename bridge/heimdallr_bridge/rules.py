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
        """``stale``: how the frame fits a trusted AP's stale-session deauth:
        False (it doesn't), "close" (at its beacons' signal), "near" (a few dB
        further off) or "any" (protected; its signal isn't judged)."""
        self.items.append((now, count, reason, target, sender, stale))
        self.prune(now)

    def all_stale(self) -> bool:
        """Every frame in the window fits a trusted AP's stale-session deauth,
        and the burst as a whole is at the beacons' signal: at least as many
        frames "close" as "near" (the median frame within the close margin)."""
        if not self.items or not all(i[5] for i in self.items):
            return False
        close = sum(i[1] for i in self.items if i[5] == "close")
        near = sum(i[1] for i in self.items if i[5] == "near")
        return close >= near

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
                 wall: Callable[[], float] = time.time, own_ap: Optional[OwnApCheck] = None) -> None:
        self.cfg = dict(DEFAULTS)
        self.cfg.update({k: v for k, v in (config or {}).items() if k in DEFAULTS})
        if self.cfg["profile"] not in PROFILES:
            raise ValueError("profile must be one of %s" % ", ".join(PROFILES))
        self._handshake = {str(r) for r in self.cfg["ap_handshake_reasons"] or []}
        self._stale = {int(r) for r in self.cfg["ap_stale_reasons"] or [] if isinstance(r, int)}
        self._stale_also = {int(r) for r in self._handshake if r.lstrip("-").isdigit()} if self._stale else set()
        self.own_ap = own_ap
        for key in ("troubleshoot_severity", "watch_severity", "ap_handshake_severity", "ap_stale_severity"):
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
            own = self._own_signal(src, rec.get("rssi"))
            if own is None:
                return False, "not one of your trusted radios"
            if prot:
                return "any", "fits: protected (PMF), signal not judged"
            if reason not in self._stale and reason not in self._stale_also:
                return False, "reason %s isn't a stale-session or handshake reason" % (
                    "missing" if reason is None else reason)
            off, margin = own
            if off is None:
                return False, "no signal to compare with its beacons"
            if off <= margin:
                return "close", "fits: at its beacons' signal"
            limit = max(margin, float(self.cfg["ap_stale_max_db"]))
            if off <= limit:
                return "near", "fits: a few dB off its beacons (allowed while half the burst is close)"
            return False, "signal %g dB off its beacons (limit %g)" % (off, limit)
        if prot and bssid and dst == bssid and self._own_signal(bssid, None) is not None:
            return "any", "fits: a device logging off your AP, protected"
        if bssid and dst == bssid:
            return False, "sent by a device to the AP, not by the AP"
        return False, "not sent as the AP itself"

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
        """Forget all windows and alerts (the node restarted; its clock did too)."""
        self._windows.clear()
        self._alerted.clear()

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
        self._ts = ts
        self._calls += 1
        if self._calls % 256 == 0:
            self._forget(now)
        span = int(self.cfg["window_s"])
        sub = rec.get("sub") or "deauth"
        findings: List[dict] = []
        stale = False

        if dst == BROADCAST:
            w = self._win(("bcast", src))
            w.add(now, count, reason, dst, src)
            n = w.frames
            sev = "high" if n >= int(self.cfg["broadcast_high_frames"]) else "medium"
            if self._due(("bcast", src), sev, now):
                findings.append(self._finding(
                    rec, sev, "deauth_flood" if sev == "high" else "deauth_broadcast",
                    "Broadcast %s from %s on ch %s: %d frame%s in %d s (%s)" % (
                        sub, self._name(src), ch, n, "" if n == 1 else "s", span,
                        describe(reason, bool(rec.get("prot")))),
                    src, BROADCAST, {"frames": n, "window_s": span, "reasons": w.reasons()}))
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
            sev = (self.cfg["ap_handshake_severity"] if ap_handshake
                   else self.cfg["ap_stale_severity"] if ap_stale else "high")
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

        cw = self._win(("ch", ch))
        cw.add(now, count, reason, dst, src, stale)
        senders = cw.senders()
        ch_stale = cw.all_stale()
        ch_sev = self.cfg["ap_stale_severity"] if ch_stale else "high"
        if (cw.frames >= int(self.cfg["channel_flood_frames"])
                and len(senders) >= int(self.cfg["channel_flood_senders"])
                and self._due(("ch", ch), ch_sev, now)):
            extra = {"frames": cw.frames, "window_s": span, "senders": len(senders),
                     "reasons": cw.reasons()}
            if ch_stale:
                findings.append(self._finding(
                    rec, ch_sev, "deauth_ap_stale",
                    "%d of your AP radios on ch %s turned away devices with stale sessions: %d frames in %d s, "
                    "each at about the signal of its own beacons. Usual when many devices arrive or wake at "
                    "once; if the APs' own logs don't show it, treat it as spoofed" % (
                        len(senders), ch, cw.frames, span),
                    "multiple", "channel %s" % ch, extra))
            else:
                findings.append(self._finding(
                    rec, "high", "deauth_flood",
                    "Deauth flood on ch %s: %d frames from %d senders in %d s" % (
                        ch, cw.frames, len(senders), span),
                    "multiple", "channel %s" % ch, extra))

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
