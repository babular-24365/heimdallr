"""The privacy-safe --report. Made-up MACs, names and 192.0.2.x addresses."""

import io
import json
import os
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import report, service  # noqa: E402

NOW = 1795876659.0
MINE, NEIGHBOUR = "0a:11:22:33:44:01", "0e:99:88:77:66:55"
PHONE, LAPTOP = "02:aa:bb:cc:dd:01", "3c:aa:bb:cc:dd:02"
SECRETS = [MINE, NEIGHBOUR, PHONE, LAPTOP, "Office WiFi", "Cafe Guest", "Front desk laptop", "192.0.2.7"]


def write(path, data):
    Path(path).write_text(json.dumps(data), encoding="utf-8")


class ReportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        p = lambda n: os.path.join(d, n)
        self.cfg = service.load_config(None)
        self.cfg.update(ragnar_dir=p("ragnar"), status_file=p("status.json"), aps_file=p("aps.json"),
                        clients_file=p("clients.json"), trust_file=p("trusted.json"),
                        timeline_file=p("timeline.json"), watchtower_log=p("findings.jsonl"),
                        own_ssids=["Office WiFi"], focus_own_channels=True,
                        known={"0a:11:22": "Office AP"})
        self.cfg["alerts"]["watch"] = [LAPTOP]
        os.makedirs(p("ragnar"))
        Path(p("ragnar"), "heimdallr_view.py").write_text("import json\n\nVERSION = '0.5.0'\n")
        write(p("status.json"), {"state": "connected", "last_heard": NOW - 12, "fw_version": "0.3.0",
                                 "chip": "esp32c5", "focus_channels": [36], "sweep_s": 10,
                                 "heartbeat": {"up_ms": 7200000, "mgmt": 5000, "frames": 42, "dropped": 0,
                                               "n_channels": 13, "sweeps": 7}})
        write(p("aps.json"), {MINE: {"ssid": "Office WiFi", "ch": 36, "sec": "wpa2", "pmf": 1,
                                     "sec_changes": [{"ts": NOW - 3600, "sec": ["wpa2", "wpa2/wpa3"], "pmf": [1, 1]},
                                                     {"ts": NOW - 1800, "sec": ["wpa2/wpa3", "wpa2"], "pmf": [1, 1]},
                                                     {"ts": NOW - 30 * 86400, "sec": ["open", "wpa2"], "pmf": [0, 1]}]},
                              NEIGHBOUR: {"ssid": "Cafe Guest", "ch": 6, "sec": "open", "pmf": 0, "wps": 1, "tkip": False, "ft": False},
                              "0e:99:88:77:66:56": {"ssid": "", "hidden": True, "ch": 11, "sec": "wpa2", "pmf": 0}})
        write(p("trusted.json"), {"learned": {MINE: {"ssid": "Office WiFi", "how": "learned"}}})
        write(p("clients.json"), {
            PHONE: {"ssid": "Office WiFi", "bssid": MINE, "rsn": True, "pmf": 1, "match": "private"},
            LAPTOP: {"ssid": "Office WiFi", "bssid": MINE, "rsn": True, "pmf": 0, "name": "Front desk laptop",
                     "networks": ["Office WiFi"]},
        })
        write(p("timeline.json"), {LAPTOP: {"name": "Front desk laptop", "events": [
            {"ts": NOW - 50, "kind": "join"}, {"ts": NOW - 40, "kind": "kicked"}, {"ts": NOW - 30, "kind": "join"}]}})
        rows = [{"ts": NOW - 3600, "severity": "high", "detector": "deauth_flood", "src": MINE},
                {"ts": NOW - 3 * 86400, "severity": "high", "detector": "evil_twin", "src": NEIGHBOUR},
                {"ts": NOW - 60, "severity": "medium", "detector": "heimdallr_test"}]
        Path(p("findings.jsonl")).write_text("\n".join(json.dumps(r) for r in rows) + "\n")
        # A fake sysfs with the sensor and another USB serial device.
        self.sys = os.path.join(d, "sys", "class", "tty")
        for tty, vid, pid, prod in (("ttyACM0", "303a", "1001", "USB JTAG/serial debug unit"),
                                    ("ttyUSB0", "10c4", "ea60", "CP2102 USB to UART")):
            dev = os.path.join(d, "sys", "devices", tty, "usb")
            os.makedirs(os.path.join(dev, "tty"))
            for f, v in (("idVendor", vid), ("idProduct", pid), ("product", prod), ("serial", "SECRET-SERIAL")):
                Path(dev, f).write_text(v + "\n")
            os.makedirs(os.path.join(self.sys, tty))
            if os.name != "nt":                      # sysfs-style link; Windows needs admin rights for it
                os.symlink(os.path.join(dev, "tty"), os.path.join(self.sys, tty, "device"))

    def tearDown(self):
        self.tmp.cleanup()

    def runner(self, cmd):
        if cmd[:2] == ["systemctl", "is-active"]:
            return "active"
        if cmd[0] == "git":
            return "b983b12 2026-11-25"
        return None

    def build(self):
        return report.build_report(self.cfg, now=NOW, run=self.runner, sys_root=self.sys,
                                   os_release=os.path.join(self.tmp.name, "none"),
                                   model_path=os.path.join(self.tmp.name, "none"))

    def test_counts_and_versions(self):
        out = self.build()
        for want in ("Bridge service:  active", "Ragnar:          b983b12 2026-11-25", "Ragnar patch:    0.5.0 applied",
                     "Firmware:        0.3.0 on esp32c5", "Uptime:          2.0 h",
                     "42 deauth/disassoc", "focused on 1 of your channel(s)", "Your networks:   1",
                     "Channel focus:   on, sweep on", "Handshake watch: on", "Leak check:      off",
                     "Sweep:           one other channel every 10 s, 7 visit(s) so far", "Watch/ignore/known entries: 1 / 0 / 1",
                     "Radios:          3", "Hidden:          1",
                     "Security changed: 2 time(s) on 1 radio(s) in 7 days", "WPS on:          1, TKIP allowed: 0, 802.11r: 0", "Your radios:     1 (1 trusted)",
                     "Seen joining:    2", "would lose Wi-Fi 1", "ready 1", "Private address: 1",
                     "Timeline:        1 device(s), events: join 2, kicked 1",
                     "Last 24 h:       1 (high 1)", "Last 7 days:     2 (high 2)"):
            self.assertIn(want, out)

    def test_nothing_identifying(self):
        out = self.build().lower()
        for s in SECRETS:
            self.assertNotIn(s.lower(), out)
        self.assertEqual(report.MAC_RE.findall(out), [])
        self.assertNotIn("secret-serial", out)

    @unittest.skipIf(os.name == "nt", "needs symlinks like Linux sysfs")
    def test_usb_devices_without_serial_numbers(self):
        devs = report.usb_serial_devices(self.sys)
        self.assertEqual(devs, ["ttyACM0 303a:1001 USB JTAG/serial debug unit",
                                "ttyUSB0 10c4:ea60 CP2102 USB to UART"])

    def test_mask_and_log_tail(self):
        names = report.known_names(self.cfg)
        self.assertLess(names.index("Front desk laptop"), names.index("Office AP"))   # longest first
        log = ("deauth from %s (Front desk laptop, 192.0.2.7) on Office WiFi; again %s; AP %s\n"
               % (LAPTOP, LAPTOP.upper(), MINE))
        masked = report.mask(log, names)
        for s in SECRETS:
            self.assertNotIn(s.lower(), masked.lower())
        self.assertEqual(masked.count("MAC-1"), 2)       # same address, same placeholder
        self.assertIn("MAC-2", masked)
        self.assertIn("IP-1", masked)
        tail = report.log_tail(self.cfg, run=lambda cmd: log)
        self.assertIn("best-effort", tail)
        self.assertNotIn("Front desk laptop", tail)
        self.assertIn("not available", report.log_tail(self.cfg, run=lambda cmd: None))

    def test_cli(self):
        cfg_path = os.path.join(self.tmp.name, "heimdallr.json")
        write(cfg_path, {"status_file": self.cfg["status_file"], "aps_file": self.cfg["aps_file"]})
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(service.main(["--config", cfg_path, "--report"]), 0)
        self.assertIn("Heimdallr report", buf.getvalue())
        self.assertIn("Radios:          3", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
