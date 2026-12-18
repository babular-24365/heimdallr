"""The Heimdallr bridge service: node on USB -> named findings in Watchtower.

Runs on the Ragnar Pi (``heimdallr-bridge.service``). It:

1. finds the Heimdallr node on USB (and finds it again after a replug),
2. names each address with what Ragnar knows (``ragnar_devices``),
3. logs every frame to the frame log,
4. applies the alert profile (``rules``) and writes findings for Watchtower,
5. keeps a status file up to date.

Works with no config file at all; ``/etc/ragnar/heimdallr.json`` only overrides
defaults. Try it without installing anything::

    python3 -m heimdallr_bridge --stdout                 # live, print findings
    python3 -m heimdallr_bridge --replay capture.log --stdout
    python3 -m heimdallr_bridge --self-test
"""

from __future__ import annotations

import argparse
import copy
import json
import logging
import os
import signal
import sys
import threading
import time
from typing import Callable, List, Optional

from . import __version__, serial_link
from .aps import ApBook
from .attacks import AttackDetector
from .capture import CaptureDesk
from .overwatch import FocusDesk, Tagged
from .clients import ClientBook
from .inventory import LocalInventory, inventory_settings
from .ownnet import OwnNetworks, family as own_family, finding_text as own_finding_text
from .outputs import JsonlWriter, NullWriter, StatusFile, StdoutWriter
from .ragnar_devices import DEFAULT_RAGNAR_DIR, DeviceDirectory
from .handshakes import HandshakeWatch
from .rules import DEFAULTS as RULE_DEFAULTS, Rules, signal_offset
from .timeline import Timeline
from .updates import UpdateChecker, sensor_of as update_sensor_of

log = logging.getLogger("heimdallr")

DEFAULT_CONFIG_PATH = "/etc/ragnar/heimdallr.json"
RESTART_WINDOW_S = 180                              # findings this soon after an AP restart get a note
SWEEP_S = 10                                        # with channel focus: one other channel every this many seconds
DEFAULTS = {
    "ragnar_dir": DEFAULT_RAGNAR_DIR,
    "patch_channel": "ragnar-os",                    # select a per-install Ragnar integration patch line
    "patch_catalog_file": None,                       # optional channel-specific catalog, e.g. Ulfbehrt
    "port": None,                                   # None = find the node automatically
    "known": {},                                    # MAC or prefix -> name (AP radios)
    "client_inventory": {},                         # radio -> local inventory file stem
    "managed_bssids": [],                           # inventory only, never grants trust
    "inventory_settings": {},                       # local name sources and cache timing
    "inventory_request": None,                      # one-shot refresh or clear on reload
    "alerts": dict(RULE_DEFAULTS),
    "watchtower_log": "/var/log/ragnar/heimdallr.jsonl",
    "frames_log": "/var/lib/heimdallr/frames.jsonl",
    "frames_log_max_mb": 20,
    "status_file": "/var/lib/heimdallr/status.json",
    "aps_file": "/var/lib/heimdallr/aps.json",       # AP radios learned from beacons
    "clients_file": "/var/lib/heimdallr/clients.json",  # devices seen joining (PMF readiness)
    "trust_file": "/var/lib/heimdallr/trusted.json",    # your AP radios learned by the bridge
    "timeline_file": "/var/lib/heimdallr/timeline.json",  # per-device join/roam/disconnect history
    "capture_dir": "/run/heimdallr",                # Wi-Fi Defense capture requests and files (in memory)
    "focus_request_file": "/var/lib/heimdallr/focus-request.json",   # Overwatch pins the sensor (overwatch.py)
    "own_ssids": [],                                # your networks: evil-twin alerts, "yours" in the UI
    "trusted_bssids": [],                           # radios you trusted by hand (the Trust button)
    "distrusted_bssids": [],                        # radios you marked as not yours (Untrust)
    "focus_own_channels": False,                    # listen only on your networks' channels
    "focus_sweep": True,                            # while focused, still visit one other channel every SWEEP_S
    "watch_handshakes": True,                       # PMKID and handshake-capture checks (firmware 0.7.0+)
    "pnl_check": False,                             # saved-network leak check: opt-in, reads probe requests
    "rescan_s": 5,                                  # how often to look for the node
    "silence_s": 90,                                # reconnect if the node goes quiet this long
    "sensors_file": "/var/lib/heimdallr/sensors.json",  # sensors that answered before (USB serial numbers)
    "stuck_alert_s": 300,                           # a known sensor plugged in but silent this long: finding
    "forget_request": None,                         # {"older_than_s", "at"}: the tab's "Forget old radios"
    "fresh_request": None,                          # {"at"}: the tab's "Start fresh"
    "findings_cleared_at": None,                    # the tab's "Clear" on Findings (display only; the bridge doesn't use it)
    "check_updates": True,                          # look for a newer release every 6 hours (check only)
    "update_check_request": None,                   # {"at"}: the tab's "Check for updates"
    "updates_file": "/var/lib/heimdallr/updates.json",  # the last update check
}


def load_config(path: Optional[str], required: bool = False) -> dict:
    cfg = copy.deepcopy(DEFAULTS)
    if not path:
        return cfg
    try:
        with open(path, encoding="utf-8") as fh:
            user = json.load(fh)
    except FileNotFoundError:
        if required:
            raise
        log.info("no config at %s, using defaults", path)
        return cfg
    if not isinstance(user, dict):
        raise ValueError("%s must hold a JSON object" % path)
    for key, value in user.items():
        if key == "alerts" and isinstance(value, dict):
            cfg["alerts"].update(value)
        elif key in DEFAULTS:
            cfg[key] = value
        else:
            log.warning("unknown config key %r ignored", key)
    inventory_settings(cfg["inventory_settings"])
    return cfg


class Bridge:
    """Turns node records into frame-log entries, findings and status."""

    def __init__(self, cfg: dict, findings, frames, status: StatusFile,
                 directory: Optional[DeviceDirectory] = None,
                 clock: Callable[[], float] = time.monotonic,
                 wall: Callable[[], float] = time.time,
                 aps: Optional[ApBook] = None, clients: Optional[ClientBook] = None,
                 own: Optional[OwnNetworks] = None, timeline: Optional[Timeline] = None) -> None:
        self.cfg = cfg
        self.aps = aps if aps is not None else ApBook(None, clock=wall)
        self.clients = clients if clients is not None else ClientBook(None, clock=wall)
        self.timeline = timeline if timeline is not None else Timeline(None, clock=wall)
        # Overwatch: findings and frame-log lines from an engagement carry its id
        self.overwatch = FocusDesk(cfg.get("focus_request_file"), wall=wall)
        self.findings = Tagged(findings, self.overwatch)
        self.frames = Tagged(frames, self.overwatch)
        self.status_file = status
        self.directory = directory
        self._inventory_clock = clock
        self.inventory = self._new_inventory(cfg)
        self._wall = wall
        lookup = (lambda mac: directory.lookup(mac).to_dict()) if directory else None
        self._lookup = lookup
        self.rules = Rules(cfg["alerts"], lookup=lookup, clock=clock, wall=wall,
                           own_ap=self._own_ap_signal, ap_info=self._ap_info)
        self._boot_wall: Optional[float] = None   # wall time when the node booted
        self.own = own if own is not None else OwnNetworks(None, clock=wall)
        self.own.configure(cfg.get("own_ssids"), cfg.get("trusted_bssids"), self.aps.all(),
                           cfg.get("distrusted_bssids") or [])
        self.send: Optional[Callable[[dict], None]] = None   # set while a node is connected
        self._node_channels: Optional[List[int]] = None      # the node's current channel plan
        self._node_sweep: Optional[int] = None               # the node's sweep_s; None = firmware without sweep
        self.attacks = AttackDetector(self.aps, self.own, wall, lambda: self.rules.node)
        self.handshakes = HandshakeWatch(self.aps, self.own, self.clients, wall, lambda: self.rules.node,
                                         name=self._device_name)
        self.handshakes.configure(cfg.get("watch_handshakes", True), cfg.get("pnl_check", False))
        self._node_deep: Optional[dict] = None                # the node's eapol / pnl settings; None = before 0.7.0
        self._pnl_sent: Optional[List[str]] = None            # the device list last sent for the leak check
        self.capture = CaptureDesk(cfg.get("capture_dir"), clock=clock, wall=wall)
        self._node_capture = False                            # the node's firmware takes capture commands
        self.status = {
            "bridge_version": __version__,
            "state": "starting",
            "profile": cfg["alerts"]["profile"],
            "findings_written": 0,
            "frames_logged": 0,
        }
        self._forget_old_radios(cfg.get("forget_request"))   # one made while the bridge was down
        self._start_fresh(cfg.get("fresh_request"))
        self._refresh_client_identities()
        self.clients.save(force=True)

    def _device_name(self, mac: str) -> str:
        """A device as findings name it: its name from Ragnar, else its address."""
        who = None
        if self._lookup is not None:
            try:
                who = self._lookup(mac)
            except Exception:
                who = None
        if who and who.get("match") not in (None, "unknown", "invalid", "private") and who.get("label"):
            return "%s [%s]" % (who["label"], mac)
        c = self.clients.get(mac) or {}
        return "%s [%s]" % (c["name"], mac) if c.get("name") else mac

    def _own_ap_signal(self, mac: str, rssi: Optional[int]):
        """For the rules: None unless this is one of your trusted AP radios,
        else how far the frame's signal is from its own beacons (see
        rules.signal_offset)."""
        if not self.own.is_trusted(mac):
            return None
        return signal_offset(rssi, self.aps.get(mac))

    def _verdict(self, rec: dict) -> dict:
        """How the stale-session rule judged a deauth live, for the frame log:
        ``fit`` (False, "close", "near", "any", "bleed", "n:...") and ``why``,
        plus ``base``, the sender's beacon signal it was compared with. --why
        replays these instead of judging old frames against today's signal."""
        src = (rec.get("src") or "").lower()
        reason = rec.get("reason") if isinstance(rec.get("reason"), int) else None
        try:
            fit, why = self.rules.stale_check(src, (rec.get("dst") or "").lower(),
                                              (rec.get("bssid") or "").lower(), reason, rec)
        except Exception:
            return {}
        out = {"fit": fit, "why": why}
        ap = self.aps.get(src) or {}
        base = ap.get("rssi_avg") if isinstance(ap.get("rssi_n"), int) and ap["rssi_n"] >= 5 else ap.get("rssi")
        if isinstance(base, (int, float)):
            out["base"] = base
        return out

    def _ap_info(self, mac: str) -> Optional[dict]:
        """For the rules: the sensor's record for an AP radio, for neighbours'
        APs and channel bleed (see OwnNetworks.known_ap)."""
        return self.own.known_ap(mac, self.aps.get(mac))

    # -- config ------------------------------------------------------------------

    def _new_inventory(self, cfg):
        return LocalInventory(cfg.get("client_inventory"), clock=self._inventory_clock,
                              managed=cfg.get("managed_bssids"),
                              settings=cfg.get("inventory_settings", {}))

    def apply_config(self, cfg: dict) -> None:
        """Apply a changed config without a restart: alert profile and thresholds,
        AP names, your networks and trust, channel focus. The port, Ragnar's
        folder and file paths need a restart."""
        inventory = self._new_inventory(cfg)
        node = self.rules.node
        lookup = self.rules.lookup
        floods = self.rules._floods          # a flood going on keeps going through a settings save
        self.rules = Rules(cfg["alerts"], lookup=lookup, clock=self.rules._clock, wall=self._wall,
                           own_ap=self._own_ap_signal, ap_info=self._ap_info)
        self.rules._floods = floods
        self.rules.node = node
        if self.directory is not None:
            self.directory.set_known(cfg.get("known"))
        self.own.configure(cfg.get("own_ssids"), cfg.get("trusted_bssids"), self.aps.all(),
                           cfg.get("distrusted_bssids") or [])
        self.own.save()
        self._forget_old_radios(cfg.get("forget_request"))
        self._start_fresh(cfg.get("fresh_request"))
        request = cfg.get("inventory_request")
        action = None
        if (isinstance(request, dict) and request != self.cfg.get("inventory_request")
                and type(request.get("at")) in (int, float) and 0 < request["at"] <= self._wall() + 60
                and request.get("action") in ("refresh", "clear")):
            action = request["action"]
        if action == "clear":
            inventory.last_refresh = self.inventory.last_refresh
            inventory.refresh(self.own, self._wall(), clear=True)
        elif not action and self.inventory.cleared and inventory.settings == self.inventory.settings:
            inventory.cleared = True
            inventory.next_refresh = self.inventory.next_refresh
            inventory.last_refresh = self.inventory.last_refresh
        self.inventory = inventory
        self._refresh_client_identities()
        self.clients.save(force=True)
        if action:
            self.status["last_inventory_request"] = {"action": action, "at": request["at"],
                                                     "applied_at": self._wall()}
        self.cfg = cfg
        self.handshakes.configure(cfg.get("watch_handshakes", True), cfg.get("pnl_check", False))
        self.status["profile"] = cfg["alerts"]["profile"]
        self._own_status()
        self._save()
        self.update_focus()
        self.update_deep()

    def poll_inventory(self) -> None:
        """Keep the scheduled import running even without a connected sensor."""
        if self.inventory.due():
            self._refresh_client_identities()
            self.clients.save(force=True)
            self._save()

    def _refresh_client_identities(self, mac: Optional[str] = None) -> None:
        """Keep the inventory local to ClientBook. Focus never grants trust."""
        now = self._wall()
        inv = self.inventory
        settings = inv.settings
        if inv.due():
            inv.refresh(self.own, now)
            if (settings["enabled"] and (settings["ragnar_label"] or settings["ragnar_hostname"])
                    and isinstance(self.directory, DeviceDirectory)):
                try:
                    self.directory.refresh(force=True)
                except (OSError, ValueError):
                    log.warning("Could not refresh local device directory")
            mac = None
        if inv.cleared:
            settings = dict(settings, ragnar_hostname=False)
        restricted = not all(settings[k] for k in ("enabled", "config", "ragnar_label", "ragnar_hostname"))
        resolve = getattr(self.directory, "client_identity", None)
        for key in ([mac] if mac else self.clients.all()):
            client = self.clients.get(key)
            if not client:
                continue
            ap, ssid = client.get("bssid"), client.get("ssid")
            identity = None
            permission = inv.classification(ap, self.own)
            if settings["enabled"] and permission == "trusted":
                try:
                    if resolve:
                        identity = resolve(key, ssid if isinstance(ssid, str) else "", settings=settings)
                except (OSError, ValueError):
                    log.warning("Could not refresh local client inventory")
            if permission in ("trusted", "managed"):
                identity = inv.enrich(ap, key, identity, now)
            self.clients.update_identity(key, identity, permission,
                                         suppress_legacy=restricted and permission == "trusted")
        if mac is None:
            self.status["inventory"] = inv.health(self.own, self.aps.all(), self.clients.all(), now)

    def _forget_old_radios(self, req: object) -> None:
        """The tab's "Forget old radios": drop learned APs not heard for
        ``older_than_s`` before the request was made (``at``). Counting from the
        request, not from now, makes it safe to apply again after a restart:
        nothing heard since can match. Learned trust is kept, so a radio of
        yours that was only quiet doesn't come back as an evil twin."""
        if not isinstance(req, dict):
            return
        at, older = req.get("at"), req.get("older_than_s")
        if not isinstance(at, (int, float)) or not isinstance(older, (int, float)) or older < 600:
            return                          # under 10 min would catch radios still on air
        gone = self.aps.forget_before(at - older)
        last = self.status.get("last_forget") or {}
        # Report a click's result, but not the empty re-check after a restart.
        if gone or (last.get("at") != at and self._wall() - at < 120):
            self.status["last_forget"] = {"at": at, "older_than_s": older, "removed": len(gone),
                                          "applied_at": round(self._wall())}
        if gone:
            log.info("forgot %d radio(s) not heard for %d s before the request", len(gone), older)
            self.aps.save(force=True)
            self.status["aps_known"] = len(self.aps)

    def _start_fresh(self, req: object) -> None:
        """The tab's "Start fresh": forget the learned APs, PMF readiness, the
        timeline and the learned trust, and reopen the 15-minute learning window
        for your networks. Settings, your Trust / Untrust choices and device
        names stay. Carried out once per request (``at``, remembered in the
        trust file), so a restart doesn't wipe everything again. The node
        re-reports each radio it still hears within 10 minutes, inside the
        learning window, so your radios are learned again, not alerted on."""
        if not isinstance(req, dict) or not isinstance(req.get("at"), (int, float)):
            return
        at = float(req["at"])
        if at <= self.own.fresh_at:
            return
        for book in (self.aps, self.clients, self.timeline):
            book.clear()
            book.save(force=True)
        self.own.start_fresh(at)
        self.own.save()
        log.info("started fresh: APs, PMF readiness, timeline and learned trust cleared; learning %s",
                 ", ".join(self.own.ssids) or "nothing (no networks of yours set)")
        self.status["last_fresh"] = {"at": at, "applied_at": round(self._wall())}
        if self.send is not None:
            self.send({"cmd": "aps"})       # firmware 0.4.0+ dumps its table with ages: refills at once
        self.status["aps_known"] = 0
        self.status["clients_known"] = 0
        self._own_status()

    def _own_status(self) -> None:
        self.status["own_ssids"] = list(self.own.ssids)
        self.status["trusted_radios"] = len(self.own.trusted())
        self.status["learning"] = self.own.learning()

    def update_focus(self) -> None:
        """With focus_own_channels on, keep the node listening on your networks'
        channels, and (focus_sweep) visiting one other channel every SWEEP_S
        seconds so an impersonator elsewhere is still heard. Turned off, restore
        the plan it had before and stop the sweep."""
        if self.overwatch.scan_active:
            self.status["focus_channels"] = None
            self.status["sweep_s"] = self.overwatch.status.get("scan_sweep_s")
            return
        if self.send is None or self._node_channels is None:
            return
        focus = bool(self.cfg.get("focus_own_channels"))
        if focus:
            chans = self.own.channels(self.aps.all())
            if chans and chans != self._node_channels:
                if self.own.restore_channels is None:
                    self.own.restore_channels = list(self._node_channels)
                    self.own.mark_dirty()
                log.info("focusing the node on your channels: %s", chans)
                self.send({"cmd": "set", "channels": chans})
        elif self.own.restore_channels:
            if self._node_channels != self.own.restore_channels:
                log.info("restoring the node's channel plan: %s", self.own.restore_channels)
                self.send({"cmd": "set", "channels": self.own.restore_channels})
            self.own.restore_channels = None
            self.own.mark_dirty()
        want = SWEEP_S if focus and self.cfg.get("focus_sweep", True) else 0
        if self._node_sweep is not None and self._node_sweep != want:
            log.info("channel sweep: %s", "every %d s" % want if want else "off")
            if want:
                self.attacks.quiet_for()    # the first pass finds many radios: not a beacon flood
            self.send({"cmd": "set", "sweep_s": want})
            self._node_sweep = want          # the node's cfg reply confirms it
        self.own.save()
        self.status["focus_channels"] = self.own.channels(self.aps.all()) if focus else None
        self.status["sweep_s"] = self._node_sweep     # None: the firmware can't sweep

    def update_deep(self) -> None:
        """Keep the sensor's handshake summaries (eapol) and saved-network leak
        check (pnl, with the list of your devices) in step with the settings.
        Firmware 0.7.0+; older firmware doesn't report these and is left alone."""
        self.status["deep"] = {
            "supported": self._node_deep is not None,
            "watch_handshakes": bool(self.cfg.get("watch_handshakes", True)),
            "pnl_check": bool(self.cfg.get("pnl_check", False)),
        }
        if self.send is None or self._node_deep is None:
            return
        want = {"eapol": bool(self.cfg.get("watch_handshakes", True)), "pnl": bool(self.cfg.get("pnl_check", False))}
        change = {k: v for k, v in want.items() if self._node_deep.get(k) != v}
        if change:
            log.info("sensor settings: %s", change)
            self.send(dict({"cmd": "set"}, **change))
            self._node_deep.update(change)
        if want["pnl"]:
            devices = self.handshakes.own_devices()
            if devices != self._pnl_sent:
                self.send({"cmd": "pnl", "macs": devices})
                self._pnl_sent = devices
        else:
            self._pnl_sent = None
        self.status["deep"]["pnl_devices"] = len(self._pnl_sent or [])

    def _own_finding(self, rec: dict, result: dict) -> dict:
        kind = result["kind"]
        own = self.own.profile(rec.get("ssid"), self.aps.all()) if kind == "evil_twin" else None
        detector, severity = {
            "evil_twin": ("evil_twin", "high"),
            "same_ap": ("own_ap_new_radio", "low"),
            "clone": ("own_ap_clone", "high"),
            "downgrade": ("own_ap_downgrade", "high"),
            "settings": ("own_ap_settings", "low"),
        }[kind]
        f = {
            "ts": round(self._wall(), 3),
            "severity": severity,
            "detector": detector,
            "summary": own_finding_text(kind, rec, own, result.get("like", ""),
                                        result.get("was"), result.get("now"), result.get("extras")),
            "src": rec.get("bssid"),
            "target": rec.get("ssid"),
            "bssid": rec.get("bssid"),
            "module": "heimdallr:%s" % self.rules.node,
            "ch": rec.get("ch"),
            "rssi": rec.get("rssi"),
            "sec": rec.get("sec"),
            "pmf": rec.get("pmf"),
        }
        if own:
            f["own_sec"], f["own_pmf"] = own
        if result.get("was"):
            f["was"] = {"sec": result["was"][0], "pmf": result["was"][1], "ch": result["was"][2]}
        if result.get("extras"):
            f["weaker"] = list(result["extras"])
        self._note_restart(f, rec.get("bssid"))
        return f

    def _write_findings(self, out: List[dict]) -> None:
        """Write flood findings from the rules outside a frame (a flood's summary)."""
        for finding in out:
            self._note_restart(finding, finding.get("bssid") or finding.get("src"))
            self.findings.write(finding)
        self.status["findings_written"] += len(out)

    def _attack_findings(self, out: List[dict]) -> List[dict]:
        """Write findings from the attack detectors, unless the profile is off."""
        if self.cfg["alerts"]["profile"] == "off":
            return []
        for finding in out:
            self.findings.write(finding)
        self.status["findings_written"] += len(out)
        return out

    def _restart_info(self, bssid: object) -> Optional[dict]:
        """This radio, or another radio of the same access point (same first
        five bytes), stopped beaconing or came back within RESTART_WINDOW_S:
        {"state": "down"|"back", "down_s", "ago_s"}. Needs firmware 0.4.0+."""
        if not isinstance(bssid, str) or len(bssid) != 17:
            return None
        now = self._wall()
        fam = own_family(bssid)
        best = None
        for b, ap in self.aps.all().items():
            if b != bssid.lower() and own_family(b) != fam:
                continue
            gone = ap.get("gone_since")
            if isinstance(gone, (int, float)) and now - gone <= RESTART_WINDOW_S:
                info = {"state": "down", "down_s": round(now - gone), "ago_s": round(now - gone)}
            else:
                last = (ap.get("restarts") or [None])[-1]
                if not isinstance(last, dict) or now - (last.get("up") or 0) > RESTART_WINDOW_S:
                    continue
                info = {"state": "back", "down_s": round((last.get("up") or 0) - (last.get("down") or 0)),
                        "ago_s": round(now - (last.get("up") or 0))}
            if best is None or info["ago_s"] < best["ago_s"]:
                best = info
        return best

    def _note_restart(self, f: dict, bssid: object) -> None:
        """Says so on a finding when the AP involved just restarted: restarts
        cause deauths, clients giving up, and "downgrades" or "clones" while it
        boots with default settings. Severity stays: a false alarm with an
        explanation beats a missed one."""
        info = self._restart_info(bssid)
        if info is None:
            return
        f["ap_restart"] = info
        if info["state"] == "down":
            note = " This AP stopped beaconing %d s ago (restarting or lost power?)." % info["ago_s"]
        else:
            note = (" This AP restarted: it was silent for %d s and came back %d s ago; access points "
                    "send deauths and advertise default settings while restarting." % (info["down_s"], info["ago_s"]))
        f["summary"] = (f.get("summary") or "") + note

    # -- connection events ---------------------------------------------------

    def _frame_ts(self, rec: dict) -> float:
        """Wall time of a line stamped with the node's uptime (up_ms)."""
        wall = self._wall()
        up = rec.get("up_ms")
        if isinstance(up, (int, float)) and self._boot_wall is not None:
            ts = self._boot_wall + up / 1000.0
            if ts <= wall + 5:
                return ts
        return wall

    def _deauth_for_handshakes(self, rec: dict, ts: float) -> None:
        """Tell the handshake watch about a deauth: did it fit your AP's own
        stale-session deauth, and was it from your radio at its own signal?"""
        src = (rec.get("src") or "").lower()
        dst = (rec.get("dst") or "").lower()
        bssid = (rec.get("bssid") or "").lower()
        reason = rec.get("reason") if isinstance(rec.get("reason"), int) else None
        fit, _ = self.rules.stale_check(src, dst, bssid, reason, rec)
        if fit == "bleed" or (isinstance(fit, str) and fit.startswith("n:")):
            fit = False     # heard from another channel, or a neighbour's AP: not your AP's reconnect
        own = self._own_ap_signal(src, rec.get("rssi") if isinstance(rec.get("rssi"), int) else None)
        limit = float(self.cfg["alerts"].get("ap_stale_max_db", 10))
        at_signal = own is not None and own[0] is not None and own[0] <= max(own[1], limit)
        self.handshakes.deauth(rec, fit, at_signal, ts)

    def _sync_clock(self, hello: dict) -> None:
        """The node stamps frames with its uptime; a live hello tells us when it booted."""
        up = hello.get("up_ms")
        self._boot_wall = self._wall() - up / 1000.0 if isinstance(up, (int, float)) else None

    def connected(self, device: str, hello: dict) -> None:
        self._stuck_alerted = False
        self.status["sensor_stuck"] = None
        self._sync_clock(hello)
        self._node_capture = False          # until its cfg line says otherwise
        self._node_deep = None
        self._pnl_sent = None
        self._write_findings(self.rules.finish())   # floods still going when the link dropped
        self.rules.reset()
        self.rules.node = str(hello.get("node") or "heimdallr")
        self.status.update({
            "state": "connected",
            "device": device,
            "node": self.rules.node,
            "fw_version": hello.get("ver"),
            "chip": hello.get("chip"),
            "connected_since": round(self._wall()),
        })
        self._save()

    def disconnected(self, why: str) -> None:
        self.capture.disconnected()
        self._capture_status()
        self.status.update({"state": "searching", "last_disconnect": why,
                            "disconnected_at": round(self._wall())})
        self._save()

    def searching(self, stuck: Optional[List[dict]] = None) -> None:
        """No node connected. ``stuck``: known sensors plugged in but silent
        (serial_link.SensorMemory.stuck); one finding per episode once one has
        been silent for ``stuck_alert_s``, even after a remote reset."""
        stuck = stuck or []
        changed = self.status.get("state") != "searching"
        self.status["state"] = "searching"
        worst = max(stuck, key=lambda s: s["silent_s"]) if stuck else None
        if (worst or None) != self.status.get("sensor_stuck"):
            self.status["sensor_stuck"] = worst
            changed = True
        if worst is None:
            self._stuck_alerted = False
        elif (worst["silent_s"] >= float(self.cfg.get("stuck_alert_s", 300)) and worst["resets"] >= 1
              and not getattr(self, "_stuck_alerted", False)):
            self._stuck_alerted = True
            if self.cfg["alerts"]["profile"] != "off":
                self.findings.write({
                    "ts": round(self._wall(), 3),
                    "severity": "medium",
                    "detector": "sensor_not_answering",
                    "summary": ("The Heimdallr sensor on %s is plugged in but has sent nothing for %d min, even "
                                "after %d remote reset%s. Nothing is watching for Wi-Fi attacks until it's back: "
                                "unplug it, wait 5 seconds, plug it back in, then restart the bridge "
                                "(sudo systemctl restart heimdallr-bridge)."
                                % (worst["device"], worst["silent_s"] // 60, worst["resets"],
                                   "" if worst["resets"] == 1 else "s")),
                    "src": "heimdallr",
                    "target": worst["device"],
                    "module": "heimdallr:sensor",
                })
                self.status["findings_written"] = self.status.get("findings_written", 0) + 1
            log.warning("the sensor on %s has been silent for %d s after %d reset(s); it needs a replug",
                        worst["device"], worst["silent_s"], worst["resets"])
        if changed:
            self._save()

    # -- Wi-Fi Defense captures (design section 12) ------------------------------

    def poll_capture(self) -> None:
        """Start a capture Ragnar asked for, or end one the sensor didn't finish."""
        self.capture.poll(self.send, self._node_capture)
        self._capture_status()
        node_config = self.status.get("node_config") or {}
        self.overwatch.poll(self.send, sweep_s=self._node_sweep,
                            focus_frames=node_config.get("focus_frames"))
        self.handshakes.set_focus_bssid(self.overwatch.focus_bssid())
        if self.overwatch.status != self.status.get("overwatch"):
            self.status["overwatch"] = dict(self.overwatch.status)
            self._save()

    def _capture_status(self) -> None:
        if self.capture.last is not None and self.capture.last != self.status.get("last_capture"):
            self.status["last_capture"] = dict(self.capture.last)
            self._save()

    # -- records ---------------------------------------------------------------

    def handle(self, rec: dict) -> List[dict]:
        t = rec.get("t")
        self.status["last_heard"] = round(self._wall())
        if t in ("f", "fstart", "fdone"):
            # Wi-Fi Defense capture lines: only to the capture file, never to the logs.
            self.capture.handle(rec)
            if t == "fdone":
                self._capture_status()
            return []
        if t == "df":
            wall = self._wall()
            up = rec.get("up_ms")
            node_s = up / 1000.0 if isinstance(up, (int, float)) else None
            ts = None
            if node_s is not None and self._boot_wall is not None:
                ts = self._boot_wall + node_s
                if ts > wall + 5:          # node restarted without us seeing hello
                    ts = None
            entry = dict(rec)
            entry["ts"] = round(ts if ts is not None else wall, 3)
            entry["rx_ts"] = round(wall, 3)
            entry["node"] = self.rules.node
            entry.update(self._verdict(rec))
            if self.directory is not None:
                entry = self.directory.annotate(entry)
            self.frames.write(entry)
            self.status["frames_logged"] += 1
            self.timeline.on_frame(rec, is_ap=lambda m: self.aps.get(m) is not None,
                                   who=self._lookup, ts=entry["ts"])
            self.timeline.save()
            out = self.rules.process(rec, now=node_s, ts=ts)
            for finding in out:
                self._note_restart(finding, finding.get("bssid") or finding.get("src"))
                self.findings.write(finding)
            self.status["findings_written"] += len(out)
            self._deauth_for_handshakes(rec, entry["ts"])
            return out
        if t == "hb":
            self.status["heartbeat"] = {k: rec.get(k) for k in (
                "up_ms", "mgmt", "frames", "dropped", "out_dropped", "ch", "n_channels", "focus_ch", "sweep_s", "sweeps", "aps", "new_aps", "new_aps_rand",
                "joins", "heap", "data", "eap", "eap_dropped", "probes")}
            self.status["handshakes"] = dict(self.handshakes.stats)
            self._refresh_client_identities()
            self.clients.save()
            self._save()
            self.update_deep()               # your device list changes as devices join
            self.timeline.expire(self._wall())   # handshakes that stopped silently
            self.timeline.save()
            up = rec.get("up_ms")
            ended = self.rules.tick(up / 1000.0) if isinstance(up, (int, float)) else []
            self._write_findings(ended)      # floods that went quiet: their full size
            out = self.attacks.heartbeat(rec) + self.handshakes.tick(self._wall())
            return ended + self._attack_findings(out)
        if t == "eap":
            self.capture.handle(rec)         # a deep Wi-Fi Defense scan uses them too
            ts = self._frame_ts(rec)
            self.timeline.on_eap(rec, ts=ts)
            self.timeline.save()
            return self._attack_findings(self.handshakes.eap(rec, ts))
        if t == "probe":
            return self._attack_findings(self.handshakes.probe(rec, self._frame_ts(rec)))
        if t == "pnl":
            self.status.setdefault("deep", {})["pnl_devices_on_sensor"] = rec.get("devices")
            return []
        elif t == "cfg":
            self.status["node_config"] = {k: v for k, v in rec.items() if k != "t"}
            if isinstance(rec.get("channels"), list):
                self._node_channels = [c for c in rec["channels"] if isinstance(c, int)]
            sw = rec.get("sweep_s")
            self._node_sweep = sw if isinstance(sw, int) and not isinstance(sw, bool) else None
            self._node_capture = rec.get("capture") is True
            self._node_deep = ({"eapol": rec.get("eapol") is True, "pnl": rec.get("pnl") is True}
                               if rec.get("deep") is True else None)
            self._save()
            self.update_focus()
            self.update_deep()
        elif t in ("karma", "csa", "joins"):
            self.frames.write(dict(rec, rx_ts=round(self._wall(), 3), node=self.rules.node))
            log.info("node %s: %s", t, rec)
            if t == "karma":
                return self._attack_findings(self.attacks.karma(rec))
            if t == "csa":
                return self._attack_findings(self.attacks.csa(rec, self._note_restart))
            return self._attack_findings(self.attacks.joins(rec, self._note_restart))
        elif t == "focus":
            self.frames.write(dict(rec, rx_ts=round(self._wall(), 3), node=self.rules.node))
            self.status["focus"] = {k: v for k, v in rec.items() if k != "t"}
            self._save()
            log.info("node focus: %s", rec)
            self.overwatch.focus_record(rec, self.send)   # an engagement keeps its pin
        elif t == "ap":
            old = self.aps.get(rec.get("bssid") or "")
            old = dict(old) if old else None
            if self.aps.learn(rec, self.rules.node):
                log.debug("AP %s: %s", rec.get("bssid"), rec)
            self.aps.save()
            self.status["aps_known"] = len(self.aps)
            if rec.get("why") in ("gone", "dump_gone"):
                if rec.get("why") == "gone" and self.own.is_trusted(rec.get("bssid") or ""):
                    log.info("your AP radio %s (%s) stopped beaconing", rec.get("bssid"), rec.get("ssid") or "hidden")
                return []                   # a silent radio: nothing to check
            if rec.get("why") == "back" and self.own.is_trusted(rec.get("bssid") or ""):
                log.info("your AP radio %s (%s) is back after %.0f s", rec.get("bssid"),
                         rec.get("ssid") or "hidden", (rec.get("down_ms") or 0) / 1000.0)
            before = len(self.own.trusted())
            out = []
            for result in (self.own.check_change(rec, old), self.own.check(rec)):
                if result is not None:
                    out.append(self._own_finding(rec, result))
            if out:
                for finding in out:
                    self.findings.write(finding)
                self.status["findings_written"] += len(out)
            if len(self.own.trusted()) != before:
                self.own.save()
                self._own_status()
                self.update_focus()
            return out
        elif t == "sta":
            who = None
            if self.directory is not None and rec.get("mac"):
                try:
                    who = self.directory.lookup(rec["mac"]).to_dict()
                except Exception:
                    who = None
            if self.clients.learn(rec, who, self.rules.node):
                log.debug("device %s: %s", rec.get("mac"), rec)
            if rec.get("mac"):
                self._refresh_client_identities(rec["mac"])
            self.clients.save()
            self.timeline.on_sta(rec, who, ts=self._frame_ts(rec))   # the sensor's time, like its handshake messages
            self.timeline.save()
            self.status["clients_known"] = len(self.clients)
        elif t == "aps_end":
            log.info("node reported its AP table; %d AP radios known", len(self.aps))
            self.aps.save(force=True)
            self._save()
        elif t == "hello":
            # Unprompted hello: the node rebooted, so its uptime clock restarted.
            self._sync_clock(rec)
            self._write_findings(self.rules.finish())   # its clock restarts: wrap up floods first
            self.rules.reset()
            self._pnl_sent = None            # the sensor forgot the device list
            self.overwatch.reconnected(self.send)       # and any Overwatch pin
            self.status.update({"node": rec.get("node"), "fw_version": rec.get("ver")})
            log.info("node restarted: %s", rec)
        elif t == "err":
            log.warning("node error: %s", rec)
            if str(rec.get("msg") or "").startswith("capture:"):
                self.capture.node_error(str(rec["msg"]))
                self._capture_status()
        return []

    def _save(self) -> None:
        try:
            self.status_file.write(self.status)
        except OSError as exc:
            log.warning("could not write status: %s", exc)

    def close(self) -> None:
        self.aps.save(force=True)
        self.clients.save(force=True)
        self.timeline.save(force=True)
        self.own.save()
        self.findings.close()
        self.frames.close()


# --------------------------------------------------------------------------- running

def build(cfg: dict, to_stdout: bool = False, clock=time.monotonic) -> Bridge:
    aps = ApBook(cfg.get("aps_file")).load()
    clients = ClientBook(cfg.get("clients_file")).load()
    own = OwnNetworks(cfg.get("trust_file")).load()
    timeline = Timeline(cfg.get("timeline_file")).load()
    if not to_stdout and cfg.get("capture_dir") and sys.platform.startswith("linux"):
        try:
            os.makedirs(cfg["capture_dir"], mode=0o700, exist_ok=True)   # systemd's RuntimeDirectory makes it too
        except OSError as exc:
            log.warning("cannot create %s; Wi-Fi Defense captures are off: %s", cfg["capture_dir"], exc)
    if to_stdout:
        cfg = dict(cfg, capture_dir=None)
        aps.path = None             # use what was learned before, but write nothing
        clients.path = None
        own.path = None
        timeline.path = None
    directory = DeviceDirectory(cfg["ragnar_dir"], known=cfg.get("known"), aps=aps)
    directory.refresh(force=True)
    for w in directory.warnings:
        log.warning("device names: %s", w)
    if to_stdout:
        findings, frames, status = StdoutWriter("finding "), NullWriter(), StatusFile(None)
    else:
        findings = JsonlWriter(cfg["watchtower_log"])
        try:
            findings.touch()
        except OSError as exc:
            log.warning("cannot create %s: %s", cfg["watchtower_log"], exc)
        frames = JsonlWriter(cfg["frames_log"], max_bytes=int(float(cfg["frames_log_max_mb"]) * 1024 * 1024))
        status = StatusFile(cfg["status_file"])
    return Bridge(cfg, findings, frames, status, directory, clock=clock, aps=aps, clients=clients, own=own,
                  timeline=timeline)


def _version(text: object) -> tuple:
    try:
        return tuple(int(x) for x in str(text).split(".")[:3])
    except ValueError:
        return (0,)


class ConfigWatcher:
    """Reloads the config when its file changes (settings saved from Ragnar)."""

    def __init__(self, path: Optional[str], every_s: float = 5.0) -> None:
        self.path = path
        self.every_s = every_s
        self._next = 0.0
        self._mtime = self._stat()

    def _stat(self) -> Optional[float]:
        try:
            return os.stat(self.path).st_mtime if self.path else None
        except OSError:
            return None

    def poll(self, bridge: "Bridge") -> None:
        now = time.monotonic()
        if self.path is None or now < self._next:
            return
        self._next = now + self.every_s
        mtime = self._stat()
        if mtime == self._mtime:
            return
        self._mtime = mtime
        try:
            cfg = load_config(self.path)
        except (OSError, ValueError) as exc:
            log.warning("config changed but can't be read, keeping the old one: %s", exc)
            return
        try:
            bridge.apply_config(cfg)
            log.info("config reloaded: profile %s, %d own networks", cfg["alerts"]["profile"],
                     len(cfg.get("own_ssids") or []))
        except ValueError as exc:
            log.warning("config changed but is invalid, keeping the old one: %s", exc)


def run(cfg: dict, bridge: Bridge, stop: threading.Event, config_path: Optional[str] = None) -> None:
    rescan = float(cfg["rescan_s"])
    silence = float(cfg["silence_s"])
    watcher = ConfigWatcher(config_path)
    sensors = serial_link.SensorMemory(cfg.get("sensors_file")).load()
    updates = UpdateChecker(cfg.get("updates_file"))

    def chores() -> None:
        watcher.poll(bridge)
        bridge.poll_inventory()
        updates.poll(bridge.cfg, bridge.status.get("fw_version"), sensor=update_sensor_of(bridge.status))

    while not stop.is_set():
        chores()
        bridge.poll_capture()               # answers "not connected" while there's no node
        link = serial_link.connect(cfg.get("port"), memory=sensors)
        if link is None:
            bridge.searching(sensors.stuck())
            stop.wait(rescan)
            continue
        log.info("connected to node %s on %s (fw %s)", link.hello.get("node"), link.device, link.hello.get("ver"))
        bridge.connected(link.device, link.hello)
        bridge.send = link.send
        link.send({"cmd": "get"})          # the node's channel plan, for channel focus
        bridge.overwatch.reconnected(link.send)   # an Overwatch engagement still running keeps its pin
        if _version(link.hello.get("ver")) >= (0, 2, 0):
            link.send({"cmd": "aps"})       # learn every AP the node already knows
        why = "stopped"
        last = time.monotonic()
        try:
            while not stop.is_set():
                chores()
                bridge.poll_capture()
                got = False
                for rec in link.records(1.0):
                    got = True
                    bridge.handle(rec)
                if got:
                    last = time.monotonic()
                elif time.monotonic() - last > silence:
                    why = "silent for %d s" % silence
                    log.warning("node %s; reconnecting", why)
                    break
        except OSError as exc:
            why = "device lost: %s" % exc
            log.warning("%s", why)
        finally:
            bridge.send = None
            link.close()
            bridge.disconnected(why)


def replay(path: str, bridge: Bridge) -> int:
    """Feed a saved capture through the bridge. Thresholds use the node's own
    frame times (``up_ms``), so they behave as they did live."""
    n = 0
    fh = sys.stdin if path == "-" else open(path, encoding="utf-8", errors="replace")
    try:
        for line in fh:
            rec = serial_link.parse_line(line)
            if rec is None:
                continue
            bridge.handle(rec)
            n += 1
    finally:
        if fh is not sys.stdin:
            fh.close()
    return n


def write_test_finding(cfg: dict) -> int:
    """Append one harmless finding to the Watchtower log, to check that findings
    reach Watchtower and the Dashboard. It's medium, because the Dashboard shows
    medium and above, while Watchtower only pages from high (by default)."""
    finding = {
        "ts": round(time.time(), 3),
        "severity": "medium",
        "detector": "heimdallr_test",
        "summary": "Heimdallr test finding: the bridge can write to Watchtower",
        "src": "heimdallr",
        "target": "test",
        "module": "heimdallr:test",
    }
    w = JsonlWriter(cfg["watchtower_log"])
    w.write(finding)
    w.close()
    print("wrote a test finding to %s; Watchtower should show it within its poll interval (30 s by default)"
          % cfg["watchtower_log"])
    return 0


def self_test() -> int:
    """Synthetic frames through the rules; no hardware, files or Ragnar needed."""
    class Mem:
        def __init__(self):
            self.items = []

        def write(self, r):
            self.items.append(r)

        def close(self):
            pass

    t = [0.0]
    checks = []

    def make(profile="alert"):
        cfg = copy.deepcopy(DEFAULTS)
        cfg["alerts"]["profile"] = profile
        out = Mem()
        b = Bridge(cfg, out, Mem(), StatusFile(None), None, clock=lambda: t[0])
        return b, out

    ap, sta, bc = "02:00:00:00:00:01", "02:00:00:00:00:02", "ff:ff:ff:ff:ff:ff"

    def df(src, dst, count=1, reason=7):
        return {"t": "df", "sub": "deauth", "src": src, "dst": dst, "bssid": ap,
                "reason": reason, "prot": False, "rssi": -60, "ch": 36, "count": count}

    b, out = make()
    b.handle(df(sta, ap, reason=8))
    checks.append(("normal disconnect is not an alert", out.items == []))
    b.handle(df(ap, bc))
    checks.append(("single broadcast deauth is medium", [f["severity"] for f in out.items] == ["medium"]))
    b.handle(df(ap, bc, count=12))
    checks.append(("broadcast burst escalates to high", out.items[-1]["severity"] == "high"
                   and out.items[-1]["detector"] == "deauth_flood"))
    b.handle(df(ap, sta, count=40))
    checks.append(("unicast flood is high", out.items[-1]["summary"].startswith("Deauth flood from")))
    n = len(out.items)
    b.handle(df(ap, sta, count=40))
    checks.append(("standing flood is not repeated", len(out.items) == n))
    b2, out2 = make("troubleshoot")
    b2.handle(df(sta, ap, reason=8))
    checks.append(("troubleshoot reports disconnects", len(out2.items) == 1
                   and "station left the network" in out2.items[0]["summary"]))
    b3, out3 = make("off")
    b3.handle(df(ap, bc, count=50))
    checks.append(("profile off writes nothing", out3.items == []))

    failed = 0
    for name, ok in checks:
        print("%s  %s" % ("PASS" if ok else "FAIL", name))
        failed += 0 if ok else 1
    print("self-test %s" % ("passed" if not failed else "FAILED (%d)" % failed))
    return 1 if failed else 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="heimdallr_bridge", description="Heimdallr node -> Ragnar Watchtower bridge")
    ap.add_argument("--config", default=DEFAULT_CONFIG_PATH, help="config file (default %(default)s; optional)")
    ap.add_argument("--port", help="serial port, instead of finding the node automatically")
    ap.add_argument("--profile", choices=("off", "alert", "troubleshoot"), help="override the alert profile")
    ap.add_argument("--stdout", action="store_true", help="print findings instead of writing files")
    ap.add_argument("--replay", metavar="FILE", help="run a saved capture through the bridge, then exit")
    ap.add_argument("--self-test", action="store_true", help="check the alert rules and exit")
    ap.add_argument("--test-finding", action="store_true",
                    help="write one medium test finding to the Watchtower log and exit (not paged by default)")
    ap.add_argument("--report", action="store_true",
                    help="print a privacy-safe setup report (versions, settings, counts) and exit")
    ap.add_argument("--with-log", action="store_true",
                    help="with --report: add the bridge log with MACs, IPs and known names masked")
    ap.add_argument("--why", action="store_true",
                    help="say why deauths counted as HIGH: each sender's frames checked against the rule "
                         "for your APs' stale sessions (read-only, safe to share), then exit")
    ap.add_argument("--ch", type=int, help="with --why: only this channel")
    ap.add_argument("--since", metavar="HH:MM", help="with --why: from this time, on the Pi's clock (often UTC; default: an hour ago)")
    ap.add_argument("--until", metavar="HH:MM", help="with --why: up to this time, on the Pi's clock (default: now)")
    ap.add_argument("--date", metavar="YYYY-MM-DD", help="with --why: that day, on the Pi's clock (default: today)")
    ap.add_argument("--check-updates", action="store_true",
                    help="check whether a newer bridge, Ragnar patch or sensor firmware is out, say what to "
                         "run, and exit (installs nothing)")
    ap.add_argument("--update", action="store_true",
                    help="update the bridge and the Ragnar patch to the latest release, with checks first and "
                         "a rollback if a step fails (needs sudo)")
    ap.add_argument("--update-firmware", action="store_true",
                    help="flash the sensor with the latest firmware release through esptool, keeping its "
                         "settings, with a copy of the old firmware to put back if it doesn't come up (needs sudo)")
    ap.add_argument("--update-ragnar", action="store_true",
                    help="update Ragnar to the newest commit on its branch, keeping the Heimdallr patch: checks "
                         "the patch fits first, takes it off, updates, puts it back, restarts Ragnar, and rolls "
                         "back if Ragnar doesn't stay up (needs sudo)")
    ap.add_argument("--from-request", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(levelname)s %(name)s: %(message)s")
    if args.self_test:
        return self_test()

    cfg = load_config(args.config, required=args.config != DEFAULT_CONFIG_PATH)
    if args.report:
        from . import report
        directory = None
        if args.with_log:
            directory = DeviceDirectory(cfg["ragnar_dir"], known=cfg.get("known"))
            directory.refresh(force=True)
        return report.main(cfg, with_log=args.with_log, directory=directory)
    if args.why:
        from . import why
        return why.main(cfg, ch=args.ch, since=args.since, until=args.until, date=args.date)
    if args.update or args.update_firmware or args.update_ragnar:
        from . import selfupdate
        return selfupdate.main(cfg, from_request=args.from_request, firmware=args.update_firmware,
                               ragnar=args.update_ragnar)
    if args.check_updates:
        from . import updates
        return updates.main(cfg)
    if args.test_finding:
        return write_test_finding(cfg)
    if args.port:
        cfg["port"] = args.port
    if args.profile:
        cfg["alerts"]["profile"] = args.profile

    if args.replay:
        bridge = build(cfg, to_stdout=args.stdout)
        n = replay(args.replay, bridge)
        log.info("replayed %d records: %d frames, %d findings", n,
                 bridge.status["frames_logged"], bridge.status["findings_written"])
        bridge.close()
        return 0

    bridge = build(cfg, to_stdout=args.stdout)
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    log.info("Heimdallr bridge %s starting, profile %s", __version__, cfg["alerts"]["profile"])
    try:
        run(cfg, bridge, stop, args.config)
    finally:
        bridge.close()
    log.info("stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
