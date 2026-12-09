"""Handshakes, PMKIDs and saved-network leaks (design section 13; firmware 0.7.0+).

The sensor sends a summary of each 4-way handshake message it hears (``eap``
lines: which message, whether message 1 carries a PMKID, device, AP, signal),
never anything crackable. From those, for your own networks:

- ``pmkid_exposed`` (low, once a day per radio): one of your radios puts a
  PMKID in handshake message 1 (PMKSA caching or fast roaming). Not an attack,
  but anyone in range can take it and try to crack the password offline,
  without any device joining.
- ``pmkid_harvest``: your AP sent message 1 with a PMKID to a device that never
  answered with message 2. PMKID-grabbing tools join, take message 1 and leave.
  One such device is ``medium`` (the sensor may simply have missed a weak
  device's answer), 3 or more within a minute ``high``.
- ``handshake_harvest``: a device of your network completed handshake messages
  within 10 s of a deauth to it that wasn't your AP's own stale-session deauth
  (a forged one, from elsewhere, or a broadcast): deauth-and-capture, to crack
  the password offline. ``high``; ``medium`` when the deauth came from your AP
  at its own signal but for another reason (an AP restart looks like that).
  After a genuine stale-session deauth the reconnect is normal and is only
  counted.

And, only when the owner turned the leak check on (``pnl_check``):

- ``pnl_leak`` (low, once a day per device): one of your devices asked for 4
  or more networks that aren't yours within 5 minutes. Those names are what an
  evil twin copies to lure it. The sensor only sends probe requests from the
  devices the bridge lists (your devices with fixed addresses).
"""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Callable, Deque, Dict, List, Optional, Set, Tuple

ANSWER_S = 2.0            # a device answers message 1 within this long
UNANSWERED_WINDOW_S = 60
UNANSWERED_HIGH = 3
DEAUTH_WINDOW_S = 10.0    # handshake this soon after a deauth to the device
HANDSHAKE_MIN_MSGS = 2
PNL_WINDOW_S = 300
PNL_MIN = 4
PNL_WATCH_MAX = 32
REALERT_S = 600
DAY_S = 24 * 3600


def is_random(mac: object) -> bool:
    return isinstance(mac, str) and len(mac) == 17 and bool(int(mac[:2], 16) & 0x02)


class HandshakeWatch:
    def __init__(self, aps, own, clients, wall: Callable[[], float], node: Callable[[], str],
                 name: Callable[[str], str] = lambda m: m) -> None:
        self.aps = aps
        self.own = own
        self.clients = clients
        self._wall = wall
        self._node = node
        self._name = name
        self.enabled = True
        self.pnl = False
        self._focus_bssid: Optional[str] = None   # an Overwatch focus enables harvest detection for this one AP
        self._alerted: Dict[str, float] = {}
        self._pending: Dict[Tuple[str, str], Tuple[float, int, Optional[int]]] = {}  # (ap, dev) -> (ts, ch, rssi)
        self._unanswered: Dict[str, Deque[Tuple[float, str]]] = defaultdict(deque)   # ap -> (ts, device)
        self._deauth: Dict[str, Tuple[float, object, str, bool]] = {}  # device -> (ts, fit, sender, at own signal)
        self._bcast: Dict[str, Tuple[float, object, str, bool]] = {}   # ap -> (ts, fit, sender, at own signal)
        self._msgs: Dict[str, Dict[int, float]] = defaultdict(dict)   # device -> {msg: ts}
        self._probes: Dict[str, Deque[Tuple[float, str]]] = defaultdict(deque)
        self.stats = {"eap": 0, "pmkid_m1": 0, "unanswered": 0, "reconnects_after_stale": 0,
                      "full_handshakes": 0, "probes": 0}
        self.reconnects: Dict[str, int] = defaultdict(int)          # ap -> devices back after its stale deauths

    def configure(self, enabled: bool, pnl: bool) -> None:
        self.enabled = bool(enabled)
        self.pnl = bool(pnl)

    def set_focus_bssid(self, bssid: Optional[str]) -> None:
        """While a focus with a BSSID is active, run reconnect-after-deauth
        (handshake_harvest) detection for that one AP too, as detection
        enablement, not a trust assertion: the own-network PMKID advisories
        stay off for it. Cleared (None) when the focus releases."""
        self._focus_bssid = bssid.lower() if bssid else None

    # -- helpers ---------------------------------------------------------------------

    def _once(self, key: str, every: float, now: float) -> bool:
        last = self._alerted.get(key)
        if last is not None and now - last < every:
            return False
        self._alerted[key] = now
        return True

    def _ap_text(self, bssid: str) -> str:
        ap = self.aps.get(bssid) or {}
        name = ap.get("ssid")
        return "your AP radio %s%s" % (bssid, " ('%s')" % name if name else "")

    def _finding(self, detector: str, severity: str, summary: str, now: float, bssid: Optional[str],
                 src: Optional[str], target: Optional[str], ch=None, rssi=None, **extra) -> dict:
        f = {"ts": round(now, 3), "severity": severity, "detector": detector, "summary": summary,
             "src": src, "target": target, "bssid": bssid, "module": "heimdallr:%s" % self._node(),
             "ch": ch, "rssi": rssi}
        f.update(extra)
        return {k: v for k, v in f.items() if v is not None}

    def own_devices(self) -> List[str]:
        """Your devices with fixed addresses, most recently seen first, for the
        sensor's probe-request list (``{"cmd":"pnl"}``)."""
        mine = []
        for mac, c in self.clients.all().items():
            if is_random(mac):
                continue
            if any(n in self.own.ssids for n in (c.get("networks") or [])) or self.own.is_trusted(c.get("bssid") or ""):
                mine.append((c.get("last_seen") or 0, mac))
        return [m for _, m in sorted(mine, reverse=True)[:PNL_WATCH_MAX]]

    # -- deauths (from the bridge, after the alert rules) -------------------------------

    def deauth(self, rec: dict, fit: object, own_signal: bool, now: float) -> None:
        """Remember a deauth/disassoc for handshake_harvest: whether it fit your
        AP's own stale-session deauth (rules.stale_check), and whether it came
        from one of your radios at about its own beacons' signal."""
        src = (rec.get("src") or "").lower()
        dst = (rec.get("dst") or "").lower()
        bssid = (rec.get("bssid") or "").lower()
        if dst == "ff:ff:ff:ff:ff:ff":
            self._bcast[bssid] = (now, fit, src, own_signal)
        elif dst and dst != bssid:
            self._deauth[dst] = (now, fit, src, own_signal)

    # -- handshake messages --------------------------------------------------------------

    def eap(self, rec: dict, now: float) -> List[dict]:
        if not self.enabled:
            return []
        msg, sta = rec.get("msg"), (rec.get("sta") or "").lower()
        bssid = (rec.get("bssid") or "").lower()
        if not isinstance(msg, int) or len(sta) != 17 or len(bssid) != 17:
            return []
        self.stats["eap"] += 1
        out = self.tick(now)
        trusted = self.own.is_trusted(bssid)
        if not trusted and bssid != self._focus_bssid:
            return out                      # not yours and not the focused AP: not ours to judge
        ch, rssi = rec.get("ch"), rec.get("rssi")
        # The PMKID advisories are about your own AP's configuration, so they stay own-network-only;
        # a focus enables only the reconnect-after-deauth detection below.
        if trusted and msg == 1 and rec.get("pmkid") is True:
            self.stats["pmkid_m1"] += 1
            self._pending[(bssid, sta)] = (now, ch, rssi)
            self.aps.note(bssid, "pmkid", round(now))
            if self._once("pmkid_exposed:" + bssid, DAY_S, now):
                out.append(self._finding(
                    "pmkid_exposed", "low",
                    "%s includes a PMKID in the first handshake message (PMKSA caching or fast roaming). "
                    "Not an attack: but anyone in range can take it and try to crack the network's password "
                    "offline, without any device joining. A long random password makes that impractical; "
                    "WPA3 avoids it." % self._ap_text(bssid),
                    now, bssid, bssid, sta, ch, rssi))
        elif msg in (2, 4):
            self._pending.pop((bssid, sta), None)       # the device answered
        if msg:
            msgs = self._msgs[sta]
            msgs[msg] = now
            for m in [m for m, t in msgs.items() if now - t > DEAUTH_WINDOW_S]:
                del msgs[m]
            if len(msgs) == 4:
                self.stats["full_handshakes"] += 1
            out += self._after_deauth(sta, bssid, msgs, now, ch, rssi)
        return out

    def _after_deauth(self, sta: str, bssid: str, msgs: Dict[int, float], now: float, ch, rssi) -> List[dict]:
        if len(msgs) < HANDSHAKE_MIN_MSGS:
            return []
        d = self._deauth.get(sta)
        b = self._bcast.get(bssid)
        cand = []
        if d is not None and now - d[0] <= DEAUTH_WINDOW_S:
            cand.append(("unicast",) + d)
        if b is not None and now - b[0] <= DEAUTH_WINDOW_S:
            cand.append(("broadcast",) + b)
        if not cand:
            return []
        kind, at, fit, sender, at_signal = max(cand, key=lambda c: c[1])
        self._deauth.pop(sta, None)
        if fit:                             # your AP's own stale-session (or protected) deauth: a normal reconnect
            self.stats["reconnects_after_stale"] += 1
            self.reconnects[bssid] += 1
            return []
        mine = self.own.is_trusted(sender)
        at_signal = bool(mine and at_signal)
        sev = "medium" if at_signal else "high"
        if not self._once("handshake_harvest:" + sta, REALERT_S, now):
            return []
        who = self._name(sta)
        if mine:
            frm = "%s, from your AP's address%s" % (
                "a broadcast deauth" if kind == "broadcast" else "a deauth",
                " at about its own signal" if at_signal else " but NOT at its usual signal")
        else:
            frm = "%s from %s, which isn't one of your radios" % (
                "a broadcast deauth" if kind == "broadcast" else "a deauth", sender)
        text = ("Device %s on %s completed %d handshake messages %.0f s after %s. Forcing a device to "
                "reconnect lets an attacker capture its handshake and try to crack the password offline "
                "(deauth-and-capture)." % (who, self._ap_text(bssid), len(msgs), now - at, frm))
        if at_signal:
            text += " Your AP sends deauths like this when it restarts or changes a setting."
        return [self._finding("handshake_harvest", sev, text, now, bssid, sender, sta, ch, rssi,
                              deauth=kind, deauth_lead_s=round(now - at, 1), msgs=sorted(msgs))]

    # -- unanswered message 1 -------------------------------------------------------------

    def tick(self, now: float) -> List[dict]:
        """Message 1 with a PMKID that got no answer: PMKID harvest."""
        out: List[dict] = []
        for key in [k for k, v in self._pending.items() if now - v[0] > ANSWER_S]:
            ts, ch, rssi = self._pending.pop(key)
            bssid, sta = key
            self.stats["unanswered"] += 1
            q = self._unanswered[bssid]
            q.append((ts, sta))
            while q and now - q[0][0] > UNANSWERED_WINDOW_S:
                q.popleft()
            n = len(q)
            devices = len({s for _, s in q})
            sev = "high" if n >= UNANSWERED_HIGH else "medium"
            if not self._once("pmkid_harvest:%s:%s" % (bssid, sev), REALERT_S, now):
                continue
            if sev == "high":
                text = ("%s sent the first handshake message, with its PMKID, %d times within a minute "
                        "(to %d device%s) and got no answer. PMKID-grabbing tools join, take that message "
                        "and leave, to crack the password offline."
                        % (self._ap_text(bssid), n, devices, "" if devices == 1 else "s"))
            else:
                text = ("%s sent the first handshake message, with its PMKID, to %s, which never answered. "
                        "That's how PMKID-grabbing tools work (join, take it, leave), but the sensor may also "
                        "have missed a weak device's answer. More of these within a minute raise it to high."
                        % (self._ap_text(bssid), self._name(sta)))
            out.append(self._finding("pmkid_harvest", sev, text, now, bssid, bssid, sta, ch, rssi,
                                     unanswered=n, devices=devices))
        return out

    # -- saved-network leaks ---------------------------------------------------------------

    def probe(self, rec: dict, now: float) -> List[dict]:
        if not self.pnl:
            return []
        sta, ss = (rec.get("sta") or "").lower(), rec.get("ss")
        if len(sta) != 17 or not isinstance(ss, str) or not ss or ss in self.own.ssids:
            return []
        self.stats["probes"] += 1
        q = self._probes[sta]
        if all(s != ss for _, s in q):
            q.append((now, ss))
        while q and now - q[0][0] > PNL_WINDOW_S:
            q.popleft()
        names = sorted({s for _, s in q})
        if len(names) < PNL_MIN or not self._once("pnl_leak:" + sta, DAY_S, now):
            return []
        text = ("Your device %s asked by name for %d networks that aren't yours within %d minutes: %s. "
                "A device that names its saved networks out loud can be lured by an evil twin using one of "
                "those names. On the device, forget networks it no longer uses and turn off auto-join for "
                "open ones." % (self._name(sta), len(names), PNL_WINDOW_S // 60, ", ".join(names)))
        return [self._finding("pnl_leak", "low", text, now, None, sta, "saved networks", rec.get("ch"),
                              rec.get("rssi"), networks=names, network_count=len(names))]
