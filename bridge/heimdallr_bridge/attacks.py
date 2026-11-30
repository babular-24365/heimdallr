"""Attacks beyond deauth, from the sensor's own counters (firmware 0.5.0+).

- ``karma_ap``: one radio used several network names within a minute. A real
  radio uses one; rogue-AP tools (Karma / MANA) answer as whatever network a
  device asks for. The sensor sends the count, never the names: those are
  networks other people's devices remember, often their homes.
- ``beacon_flood``: many radios heard for the first time in a minute, mostly
  with random addresses: tools that create hundreds of fake networks.
- ``own_ap_channel_switch`` (low) and ``csa_spoof`` (high): one of your APs
  announced a channel switch. Real APs do this (radar on a DFS channel,
  auto-channel); it's fake when the AP stays on the old channel afterwards, or
  the announcement's signal doesn't match the AP's usual one.
- ``join_flood``: an AP flooded with join requests from many made-up devices,
  so real devices can't join.

Each finding names its known innocent cause instead of being suppressed:
a false alarm with an explanation beats a missed attack.
"""

from __future__ import annotations

from typing import Callable, Dict, List, Optional

from .aps import band

FLOOD_NEW = 30            # radios first heard in a minute ...
FLOOD_RATIO = 3           # ... at least this many times the usual rate ...
FLOOD_RANDOM_SHARE = 0.5  # ... and at least this share with random addresses
QUIET_AFTER_S = 600       # no beacon-flood findings this long after a sensor boot, Start fresh or sweep start
REALERT_S = 600           # one finding per radio (or flood) per this long
JOIN_REALERT_S = 300


def is_random(mac: object) -> bool:
    return isinstance(mac, str) and len(mac) == 17 and bool(int(mac[:2], 16) & 0x02)


def signal_differs(rssi: object, ap: Optional[dict]) -> Optional[str]:
    """The same rule Explain uses: a frame at least max(12, 3 x dev + 6) dB away
    from the radio's usual beacon signal came from another transmitter. Returns
    a sentence, or None when it matches or there's no baseline."""
    if not isinstance(rssi, (int, float)) or not ap:
        return None
    avg, dev, n = ap.get("rssi_avg"), ap.get("rssi_dev"), ap.get("rssi_n")
    if not isinstance(avg, (int, float)) or not isinstance(n, int) or n < 3:
        return None
    dev = dev if isinstance(dev, (int, float)) else 0
    if abs(rssi - avg) < max(12, 3 * dev + 6):
        return None
    return ("its signal (%d dBm) is far from this AP's usual %d dBm (varies by %d dB), so another "
            "transmitter sent it" % (rssi, avg, dev))


class AttackDetector:
    def __init__(self, aps, own, wall: Callable[[], float], node: Callable[[], str]) -> None:
        self.aps = aps
        self.own = own
        self._wall = wall
        self._node = node
        self._alerted: Dict[str, float] = {}
        self.usual_new: Optional[float] = None     # radios first heard per minute, usually
        self.quiet_until = 0.0                      # sensor boot, Start fresh, sweep start

    # -- helpers ---------------------------------------------------------------------

    def quiet_for(self, seconds: float = QUIET_AFTER_S) -> None:
        """New radios are expected for a while: the sensor booted, Start fresh,
        or the slow sweep started its first pass."""
        self.quiet_until = max(self.quiet_until, self._wall() + seconds)

    def _once(self, key: str, every: float) -> bool:
        now = self._wall()
        last = self._alerted.get(key)
        if last is not None and now - last < every:
            return False
        self._alerted[key] = now
        return True

    def _ap_text(self, bssid: str) -> str:
        ap = self.aps.get(bssid) or {}
        mine = self.own.is_trusted(bssid)
        name = ap.get("ssid")
        what = ("your AP radio %s" if mine else "AP radio %s") % bssid
        return what + (" ('%s')" % name if name else "")

    def _finding(self, detector: str, severity: str, summary: str, rec: dict, **extra) -> dict:
        f = {
            "ts": round(self._wall(), 3),
            "severity": severity,
            "detector": detector,
            "summary": summary,
            "src": rec.get("bssid"),
            "bssid": rec.get("bssid"),
            "module": "heimdallr:%s" % self._node(),
            "ch": rec.get("ch"),
            "rssi": rec.get("rssi"),
        }
        f.update(extra)
        return {k: v for k, v in f.items() if v is not None}

    # -- detectors -------------------------------------------------------------------

    def karma(self, rec: dict) -> List[dict]:
        bssid = (rec.get("bssid") or "").lower()
        names = rec.get("names")
        if len(bssid) != 17 or not isinstance(names, int) or names < 3 or not self._once("karma:" + bssid, REALERT_S):
            return []
        ap = self.aps.get(bssid) or {}
        text = ("One radio, %s on ch %s (%s), answered as %d different network names within a minute. A real "
                "access point uses one name per radio; rogue-AP tools (Karma / MANA) answer as whatever network "
                "a device asks for, so devices join them thinking they're home or at work."
                % (bssid, rec.get("ch"), band(rec.get("ch")), names))
        if ap.get("ssid") and ap.get("ssid") in self.own.ssids:
            text += " One of the names it used is your network '%s'." % ap["ssid"]
        text += " Find it by signal strength and switch it off; treat devices that joined it as exposed."
        return [self._finding("karma_ap", "high", text, rec, names=names, target="multiple networks")]

    def heartbeat(self, rec: dict) -> List[dict]:
        new, rand = rec.get("new_aps"), rec.get("new_aps_rand")
        if not isinstance(new, int) or not isinstance(rand, int):
            return []                                   # firmware before 0.5.0
        up = rec.get("up_ms")
        if isinstance(up, (int, float)) and up < QUIET_AFTER_S * 1000:
            return []                                   # the sensor's own first minutes
        usual = self.usual_new
        flood = (new >= FLOOD_NEW and new >= FLOOD_RATIO * (usual or 0)
                 and rand >= FLOOD_RANDOM_SHARE * new)
        if not flood:
            self.usual_new = new if usual is None else usual + (new - usual) / 10.0
            return []
        if self._wall() < self.quiet_until or not self._once("beacon_flood", REALERT_S):
            return []
        fakes_with_your_name = [
            b for b, ap in self.aps.all().items()
            if is_random(b) and ap.get("ssid") in self.own.ssids and not self.own.is_trusted(b)
            and self._wall() - (ap.get("first_seen") or 0) < 180]
        text = ("Beacon flood: %d radios appeared in a minute (usually about %d), %d of them with random "
                "addresses. Tools create hundreds of fake networks to hide a rogue AP among them or to fill "
                "devices' network lists." % (new, round(usual or 0), rand))
        if fakes_with_your_name:
            text += " Some use your network names: see the evil-twin findings."
        text += (" A busy event nearby also brings many new radios, but with real addresses. Fakes beyond the "
                 "first 30 aren't added to Access Points.")
        return [self._finding("beacon_flood", "high" if fakes_with_your_name else "medium", text,
                              {"bssid": None, "ch": None, "rssi": None},
                              new_aps=new, random=rand, target="the air around the sensor")]

    def csa(self, rec: dict, restart_note: Callable[[dict, object], None]) -> List[dict]:
        bssid = (rec.get("bssid") or "").lower()
        if len(bssid) != 17 or not self.own.is_trusted(bssid):
            return []                                   # only your APs: neighbours move as they like
        ap = self.aps.get(bssid)
        who, frm, to = self._ap_text(bssid), rec.get("ch"), rec.get("to")
        if rec.get("stayed"):
            if not self._once("csa_spoof:" + bssid, REALERT_S):
                return []
            text = ("Fake channel switch: %s announced a move from ch %s to ch %s, but was still beaconing on "
                    "ch %s %d s after the switch was due. A forged announcement pulls devices off the AP to a "
                    "channel where it isn't, which knocks them off the network."
                    % (who, frm, to, frm, round((rec.get("after_ms") or 0) / 1000)))
            f = self._finding("csa_spoof", "high", text, rec, target=(ap or {}).get("ssid"), to=to)
            restart_note(f, bssid)
            return [f]
        odd = signal_differs(rec.get("rssi"), ap)
        if odd:
            if not self._once("csa_spoof:" + bssid, REALERT_S):
                return []
            text = ("Fake channel switch: an announcement that %s is moving from ch %s to ch %s (%s), but %s. "
                    "A forged announcement pulls devices off the AP." % (who, frm, to, rec.get("src") or "beacon", odd))
            f = self._finding("csa_spoof", "high", text, rec, target=(ap or {}).get("ssid"), to=to)
            restart_note(f, bssid)
            return [f]
        if not self._once("csa:" + bssid, REALERT_S):
            return []
        text = ("%s announced a move from ch %s to ch %s. Usually radar detection on a DFS channel (ch 52-144) or "
                "the AP's auto-channel. If it doesn't show up on ch %s, or nobody's equipment does this, look into it."
                % (who[0].upper() + who[1:], frm, to, to))
        f = self._finding("own_ap_channel_switch", "low", text, rec, target=(ap or {}).get("ssid"), to=to)
        restart_note(f, bssid)
        return [f]

    def joins(self, rec: dict, restart_note: Callable[[dict, object], None]) -> List[dict]:
        bssid = (rec.get("bssid") or "").lower()
        if len(bssid) != 17 or not self._once("joins:" + bssid, JOIN_REALERT_S):
            return []
        mine = self.own.is_trusted(bssid)
        frames, senders, rand = rec.get("frames"), rec.get("senders"), rec.get("random")
        text = ("Join flood: %s join requests from %s%s devices (%s with random addresses) in %s s to %s on ch %s. "
                "Tools flood an AP with requests from made-up devices so real ones can't join."
                % (frames, "at least " if senders == 32 else "", senders, rand, rec.get("secs") or 10,
                   self._ap_text(bssid), rec.get("ch")))
        text += (" Right after an AP restart every device rejoins at once, but that's your own devices, not "
                 "dozens of new ones.")
        f = self._finding("join_flood", "high" if mine else "medium", text, rec,
                          target=(self.aps.get(bssid) or {}).get("ssid"),
                          frames=frames, senders=senders, random=rand)
        restart_note(f, bssid)
        return [f]
