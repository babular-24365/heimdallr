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
import signal
import sys
import threading
import time
from typing import Callable, List, Optional

from . import __version__, serial_link
from .aps import ApBook
from .clients import ClientBook
from .outputs import JsonlWriter, NullWriter, StatusFile, StdoutWriter
from .ragnar_devices import DEFAULT_RAGNAR_DIR, DeviceDirectory
from .rules import DEFAULTS as RULE_DEFAULTS, Rules

log = logging.getLogger("heimdallr")

DEFAULT_CONFIG_PATH = "/etc/ragnar/heimdallr.json"
DEFAULTS = {
    "ragnar_dir": DEFAULT_RAGNAR_DIR,
    "port": None,                                   # None = find the node automatically
    "known": {},                                    # MAC or prefix -> name (AP radios)
    "alerts": dict(RULE_DEFAULTS),
    "watchtower_log": "/var/log/ragnar/heimdallr.jsonl",
    "frames_log": "/var/lib/heimdallr/frames.jsonl",
    "frames_log_max_mb": 20,
    "status_file": "/var/lib/heimdallr/status.json",
    "aps_file": "/var/lib/heimdallr/aps.json",       # AP radios learned from beacons
    "clients_file": "/var/lib/heimdallr/clients.json",  # devices seen joining (PMF readiness)
    "rescan_s": 5,                                  # how often to look for the node
    "silence_s": 90,                                # reconnect if the node goes quiet this long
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
    return cfg


class Bridge:
    """Turns node records into frame-log entries, findings and status."""

    def __init__(self, cfg: dict, findings, frames, status: StatusFile,
                 directory: Optional[DeviceDirectory] = None,
                 clock: Callable[[], float] = time.monotonic,
                 wall: Callable[[], float] = time.time,
                 aps: Optional[ApBook] = None, clients: Optional[ClientBook] = None) -> None:
        self.cfg = cfg
        self.aps = aps if aps is not None else ApBook(None, clock=wall)
        self.clients = clients if clients is not None else ClientBook(None, clock=wall)
        self.findings = findings
        self.frames = frames
        self.status_file = status
        self.directory = directory
        self._wall = wall
        lookup = (lambda mac: directory.lookup(mac).to_dict()) if directory else None
        self.rules = Rules(cfg["alerts"], lookup=lookup, clock=clock, wall=wall)
        self._boot_wall: Optional[float] = None   # wall time when the node booted
        self.status = {
            "bridge_version": __version__,
            "state": "starting",
            "profile": cfg["alerts"]["profile"],
            "findings_written": 0,
            "frames_logged": 0,
        }

    # -- connection events ---------------------------------------------------

    def _sync_clock(self, hello: dict) -> None:
        """The node stamps frames with its uptime; a live hello tells us when it booted."""
        up = hello.get("up_ms")
        self._boot_wall = self._wall() - up / 1000.0 if isinstance(up, (int, float)) else None

    def connected(self, device: str, hello: dict) -> None:
        self._sync_clock(hello)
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
        self.status.update({"state": "searching", "last_disconnect": why,
                            "disconnected_at": round(self._wall())})
        self._save()

    def searching(self) -> None:
        if self.status.get("state") != "searching":
            self.status["state"] = "searching"
            self._save()

    # -- records ---------------------------------------------------------------

    def handle(self, rec: dict) -> List[dict]:
        t = rec.get("t")
        self.status["last_heard"] = round(self._wall())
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
            if self.directory is not None:
                entry = self.directory.annotate(entry)
            self.frames.write(entry)
            self.status["frames_logged"] += 1
            out = self.rules.process(rec, now=node_s, ts=ts)
            for finding in out:
                self.findings.write(finding)
            self.status["findings_written"] += len(out)
            return out
        if t == "hb":
            self.status["heartbeat"] = {k: rec.get(k) for k in (
                "up_ms", "mgmt", "frames", "dropped", "out_dropped", "ch", "n_channels", "focus_ch", "aps", "joins", "heap")}
            self._save()
        elif t == "cfg":
            self.status["node_config"] = {k: v for k, v in rec.items() if k != "t"}
            self._save()
        elif t == "focus":
            self.frames.write(dict(rec, rx_ts=round(self._wall(), 3), node=self.rules.node))
            self.status["focus"] = {k: v for k, v in rec.items() if k != "t"}
            self._save()
            log.info("node focus: %s", rec)
        elif t == "ap":
            if self.aps.learn(rec, self.rules.node):
                log.debug("AP %s: %s", rec.get("bssid"), rec)
            self.aps.save()
            self.status["aps_known"] = len(self.aps)
        elif t == "sta":
            who = None
            if self.directory is not None and rec.get("mac"):
                try:
                    who = self.directory.lookup(rec["mac"]).to_dict()
                except Exception:
                    who = None
            if self.clients.learn(rec, who, self.rules.node):
                log.debug("device %s: %s", rec.get("mac"), rec)
            self.clients.save()
            self.status["clients_known"] = len(self.clients)
        elif t == "aps_end":
            log.info("node reported its AP table; %d AP radios known", len(self.aps))
            self.aps.save(force=True)
            self._save()
        elif t == "hello":
            # Unprompted hello: the node rebooted, so its uptime clock restarted.
            self._sync_clock(rec)
            self.rules.reset()
            self.status.update({"node": rec.get("node"), "fw_version": rec.get("ver")})
            log.info("node restarted: %s", rec)
        elif t == "err":
            log.warning("node error: %s", rec)
        return []

    def _save(self) -> None:
        try:
            self.status_file.write(self.status)
        except OSError as exc:
            log.warning("could not write status: %s", exc)

    def close(self) -> None:
        self.aps.save(force=True)
        self.clients.save(force=True)
        self.findings.close()
        self.frames.close()


# --------------------------------------------------------------------------- running

def build(cfg: dict, to_stdout: bool = False, clock=time.monotonic) -> Bridge:
    aps = ApBook(cfg.get("aps_file")).load()
    clients = ClientBook(cfg.get("clients_file")).load()
    if to_stdout:
        aps.path = None             # use what was learned before, but write nothing
        clients.path = None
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
    return Bridge(cfg, findings, frames, status, directory, clock=clock, aps=aps, clients=clients)


def _version(text: object) -> tuple:
    try:
        return tuple(int(x) for x in str(text).split(".")[:3])
    except ValueError:
        return (0,)


def run(cfg: dict, bridge: Bridge, stop: threading.Event) -> None:
    rescan = float(cfg["rescan_s"])
    silence = float(cfg["silence_s"])
    while not stop.is_set():
        link = serial_link.connect(cfg.get("port"))
        if link is None:
            bridge.searching()
            stop.wait(rescan)
            continue
        log.info("connected to node %s on %s (fw %s)", link.hello.get("node"), link.device, link.hello.get("ver"))
        bridge.connected(link.device, link.hello)
        if _version(link.hello.get("ver")) >= (0, 2, 0):
            link.send({"cmd": "aps"})       # learn every AP the node already knows
        why = "stopped"
        last = time.monotonic()
        try:
            while not stop.is_set():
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
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(levelname)s %(name)s: %(message)s")
    if args.self_test:
        return self_test()

    cfg = load_config(args.config, required=args.config != DEFAULT_CONFIG_PATH)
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
        run(cfg, bridge, stop)
    finally:
        bridge.close()
    log.info("stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
