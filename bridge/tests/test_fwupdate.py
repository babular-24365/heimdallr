"""Firmware updates from the tab: the image checks, the readiness check and the
updater's steps, with esptool, systemctl and the sensor faked. No network, no
serial ports, nothing outside a temporary folder."""

import hashlib
import json
import os
import re
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import firmware, selfupdate, updates  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
MIN = "456dd8d5836ef675875b4d345c40971d53951cf8"
DEV = "/dev/ttyACM0"
SERIAL = "02:00:00:00:00:01"


def image(version, chip=firmware.CHIP_ID, project="heimdallr", size=4096, magic=0xE9):
    data = bytearray(size)
    data[0] = magic
    data[1] = 4
    struct.pack_into("<H", data, 12, chip)
    struct.pack_into("<I", data, 32, 0xABCD5432)
    data[48:48 + len(version)] = version.encode()
    data[80:80 + len(project)] = project.encode()
    return bytes(data)


def manifest(fw="0.7.1", sha=None, **over):
    doc = {"schema": 1, "bridge": "9.0.0", "patch": "9.1.0", "firmware": fw, "ragnar_min": MIN}
    if sha:
        doc["firmware_sha256"] = sha
    doc.update(over)
    return json.dumps(doc).encode()


class ImageTest(unittest.TestCase):
    def test_a_heimdallr_image(self):
        self.assertEqual(firmware.app_info(image("0.7.1")), {"version": "0.7.1", "project": "heimdallr"})

    def test_a_partition_read_back_whole(self):
        data = image("0.7.0") + b"\xff" * (firmware.APP_SIZE - 4096)
        self.assertEqual(firmware.app_info(data)["version"], "0.7.0")

    def test_anything_else_is_refused(self):
        for data, why in ((image("0.7.1", chip=5), "another chip"), (image("0.7.1", magic=0x7F), "not an ESP32"),
                          (image("0.7.1", project="blinky"), "not Heimdallr"), (b"\xe9" * 100, "too short"),
                          (image("0.7.1", size=firmware.APP_SIZE + 1), "bigger")):
            with self.assertRaises(ValueError, msg=why) as cm:
                firmware.app_info(data)
            self.assertIn(why, str(cm.exception))

    def test_the_real_layout(self):
        """The app goes where the CI release's manifest puts it, in ESP-IDF's
        default single-app table (factory app at 0x10000, 1 MB)."""
        for f in (ROOT / "firmware").glob("sdkconfig.defaults*"):
            text = f.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"(?m)^CONFIG_PARTITION_TABLE_(CUSTOM|TWO_OTA|SINGLE_APP_LARGE)=y",
                                "%s changes the partition table: update firmware.py" % f.name)
        self.assertEqual((firmware.APP_OFFSET, firmware.APP_SIZE), (0x10000, 0x100000))
        pkg = (ROOT / "tools" / "package_firmware.py").read_text(encoding="utf-8")
        self.assertIn('"heimdallr.bin": "app"', pkg)
        self.assertIn('"heimdallr-%s-%s.bin" % (ver, PARTS[src])', pkg)
        self.assertEqual(updates.FIRMWARE_URL.format(v="0.7.1").rsplit("/", 2)[1:], ["fw-0.7.1", "heimdallr-0.7.1-app.bin"])

    def test_release_json_and_installer(self):
        doc = json.loads((ROOT / "release.json").read_text(encoding="utf-8"))
        self.assertRegex(doc.get("firmware_sha256", ""), r"^[0-9a-f]{64}$",
                         "release.json needs the SHA-256 of heimdallr-<firmware>-app.bin (the release's SHA256SUMS)")
        install = (ROOT / "bridge" / "install.sh").read_text(encoding="utf-8")
        self.assertIn("ESPTOOL_VER=%s " % updates.ESPTOOL_VERSION, install)
        self.assertIn('"esptool==$ESPTOOL_VER"', install)
        self.assertIn('ET="$PREFIX/esptool"', install)
        self.assertEqual(updates.ESPTOOL_DIR, "/opt/heimdallr/esptool")


class ManifestTest(unittest.TestCase):
    def test_keeps_a_valid_checksum(self):
        sha = "ab" * 32
        self.assertEqual(updates.parse_manifest(manifest(sha=sha))["firmware_sha256"], sha)
        self.assertNotIn("firmware_sha256", updates.parse_manifest(manifest(sha="nope")))
        self.assertNotIn("firmware_sha256", updates.parse_manifest(manifest()))


class ReadinessTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.et = os.path.join(self.tmp.name, "esptool")
        exe = os.path.join(self.et, "bin", "esptool")
        os.makedirs(os.path.dirname(exe))
        Path(exe).write_text("#!/bin/sh\n")
        os.chmod(exe, 0o755)
        self.sensor = {"state": "connected", "device": DEV, "chip": "esp32c5", "fw_version": "0.7.0"}

    def tearDown(self):
        self.tmp.cleanup()

    def test_ready(self):
        r = updates.firmware_readiness(self.sensor, updates.parse_manifest(manifest(sha="ab" * 32)), self.et)
        self.assertEqual((r["ok"], r["problems"], r["device"]), (True, [], DEV))

    def test_every_problem(self):
        sensor = dict(self.sensor, state="searching")
        r = updates.firmware_readiness(sensor, updates.parse_manifest(manifest()), os.path.join(self.tmp.name, "none"))
        self.assertFalse(r["ok"])
        text = " ".join(r["problems"])
        self.assertIn("esptool isn't installed", text)
        self.assertIn("isn't connected", text)
        self.assertIn("no checksum for firmware 0.7.1", text)
        self.assertIn("web flasher", text)

    def test_another_chip(self):
        r = updates.firmware_readiness(dict(self.sensor, chip="esp32s3"), None, self.et)
        self.assertIn("only the XIAO ESP32-C5", r["problems"][0])

    def test_no_checksum_matters_only_with_an_update(self):
        r = updates.firmware_readiness(dict(self.sensor, fw_version="0.7.1"), updates.parse_manifest(manifest()), self.et)
        self.assertTrue(r["ok"])

    def test_the_check_carries_it(self):
        seen = []

        def fw_ready(sensor, latest):
            seen.append((sensor, latest))
            return {"ok": False, "problems": ["The sensor isn't connected"]}
        res = updates.check({"ragnar_dir": ""}, "0.7.0", now=1.0, fetcher=lambda url: manifest(),
                            rc=lambda c: 1, out=lambda c: None, ready=lambda d: {"ok": True, "problems": []},
                            sensor={"state": "searching"}, fw_ready=fw_ready)
        self.assertEqual(res["fw_ready"], {"ok": False, "problems": ["The sensor isn't connected"]})
        self.assertEqual(seen[0][0]["fw_version"], "0.7.0")
        self.assertEqual(seen[0][1]["firmware"], "0.7.1")
        lines = "\n".join(updates.describe(res, ""))
        self.assertIn("Firmware updates from the tab: not possible right now", lines)
        self.assertIn("web flasher", lines)

    def test_a_broken_firmware_check_doesnt_break_the_check(self):
        res = updates.check({"ragnar_dir": ""}, "0.7.0", now=1.0, fetcher=lambda url: manifest(),
                            rc=lambda c: 1, out=lambda c: None, ready=lambda d: {"ok": True, "problems": []},
                            fw_ready=lambda s, l: 1 / 0)
        self.assertTrue(res["ok"])
        self.assertFalse(res["fw_ready"]["ok"])

    def test_ready_advice(self):
        res = updates.check({"ragnar_dir": ""}, "0.7.0", now=1.0, fetcher=lambda url: manifest(),
                            rc=lambda c: 1, out=lambda c: None, ready=lambda d: {"ok": True, "problems": []},
                            fw_ready=lambda s, l: {"ok": True, "problems": []})
        lines = "\n".join(updates.describe(res, ""))
        self.assertIn("press Update on the tab's Firmware card", lines)
        self.assertIn("--update-firmware", lines)
        self.assertIn("Firmware updates from the tab: ready.", lines)

    def test_the_checker_passes_the_sensor_on(self):
        got = []
        c = updates.UpdateChecker(None, clock=lambda: 10_000.0,
                                  checker=lambda cfg, fw, now=None, previous=None, sensor=None: got.append(sensor) or {})
        self.assertTrue(c.poll({"update_check_request": {"at": 9_999}}, "0.7.0", sensor={"state": "connected"}))
        c._thread.join(5)
        self.assertEqual(got, [{"state": "connected"}])
        self.assertEqual(updates.sensor_of({"state": "connected", "device": DEV, "chip": "esp32c5",
                                            "fw_version": "0.7.0", "node": "x"}),
                         {"state": "connected", "device": DEV, "chip": "esp32c5", "fw_version": "0.7.0"})


class FakePi:
    """systemctl, esptool and the sensor. The sensor runs whatever app image
    was last written; the bridge, when started, reports it."""

    def __init__(self, t, running="0.7.0"):
        self.t = t
        self.flash = image(running)
        self.calls = []
        self.bridge_up = True
        self.status = {"state": "connected", "device": DEV, "chip": "esp32c5", "fw_version": running,
                       "connected_since": t[0] - 1000}
        self.fail_read = self.fail_write = self.fail_restore = False
        self.boots = True                   # does a newly written image come up?
        self.serial = SERIAL
        self.writes = 0

    def run(self, cmd, cwd=None, timeout=120):
        self.calls.append(list(cmd))
        if cmd[0] == "systemctl" and cmd[1] == "stop":
            self.bridge_up = False
            self.status = dict(self.status, state="stopped")
            return 0, ""
        if cmd[0] == "systemctl" and cmd[1] == "start":
            self.bridge_up = True
            self.t[0] += 5
            version = firmware.app_info(self.flash)["version"]
            if self.boots or self.writes != 1:
                self.status = dict(self.status, state="connected", fw_version=version, connected_since=self.t[0])
            else:
                self.status = dict(self.status, state="searching")
            return 0, ""
        if cmd[0].endswith("esptool"):
            assert not self.bridge_up, "esptool ran while the bridge held the port"
            assert cmd[1:7] == ["--chip", "esp32c5", "--port", DEV, "--before", "default-reset"], cmd
            if "read-flash" in cmd:
                if self.fail_read:
                    return 2, "A fatal error occurred: Failed to connect to ESP32-C5"
                i = cmd.index("read-flash")
                assert cmd[i + 1:i + 3] == ["0x10000", "0x100000"], cmd
                Path(cmd[i + 3]).write_bytes(self.flash + b"\xff" * (firmware.APP_SIZE - len(self.flash)))
                return 0, "Read 1048576 bytes"
            if "write-flash" in cmd:
                i = cmd.index("write-flash")
                assert cmd[i + 1] == "0x10000", cmd
                self.writes += 1
                if (self.writes == 1 and self.fail_write) or (self.writes == 2 and self.fail_restore):
                    return 2, "A fatal error occurred: Packet content transfer stopped"
                data = Path(cmd[i + 2]).read_bytes()
                self.flash = data.rstrip(b"\xff") if self.writes > 1 else data
                return 0, "Hash of data verified."
        return 0, ""


class FirmwareUpdaterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        tmp = Path(self.tmp.name)
        self.et = tmp / "esptool"
        exe = self.et / "bin" / "esptool"
        exe.parent.mkdir(parents=True)
        exe.write_text("#!/bin/sh\n")
        os.chmod(exe, 0o755)
        self.t = [1_800_000_000.0]
        self.pi = FakePi(self.t)
        self.new = image("0.7.1", size=8192)
        self.sha = hashlib.sha256(self.new).hexdigest()
        self.served = {updates.MANIFEST_URL: manifest(sha=self.sha),
                       updates.FIRMWARE_URL.format(v="0.7.1"): self.new}
        self.fetched = []
        self.findings = []
        self.status_path = tmp / "update-status.json"
        self.fwdir = tmp / "firmware"

    def tearDown(self):
        self.tmp.cleanup()

    def fetch(self, url, max_bytes=None, timeout=None):
        self.fetched.append((url, max_bytes))
        if url not in self.served:
            raise OSError("404")
        return self.served[url]

    def sleep(self, s):
        self.t[0] += s

    def updater(self):
        return selfupdate.FirmwareUpdater(
            {"ragnar_dir": "", "watchtower_log": None}, esptool_dir=str(self.et), firmware_dir=str(self.fwdir),
            read_status=lambda: self.pi.status, serial_of=lambda dev: self.pi.serial,
            write_finding=self.findings.append, run=self.pi.run, status_path=str(self.status_path),
            fetch=self.fetch, clock=lambda: self.t[0], sleep=self.sleep)

    def esptool_calls(self):
        return [c[c.index("--before") + 2:] for c in self.pi.calls if c[0].endswith("esptool")]

    def systemctl(self):
        return [c[1] for c in self.pi.calls if c[0] == "systemctl"]

    def test_updates_the_sensor(self):
        st = self.updater().update(request_at=123)
        self.assertEqual(st["state"], "done", st["message"])
        self.assertEqual(st["what"], "firmware")
        self.assertEqual([s["state"] for s in st["steps"].values()], ["ok"] * 5)
        self.assertEqual(self.pi.status["fw_version"], "0.7.1")
        self.assertEqual(self.esptool_calls()[0][:3], ["--after", "no-reset", "read-flash"])
        self.assertEqual(self.esptool_calls()[1][:4], ["--after", "hard-reset", "write-flash", "0x10000"])
        self.assertEqual(self.systemctl(), ["stop", "start"])
        self.assertEqual(self.fetched[1], (updates.FIRMWARE_URL.format(v="0.7.1"), firmware.APP_SIZE))
        self.assertEqual((self.fwdir / "heimdallr-0.7.1-app.bin").read_bytes(), self.new)
        self.assertTrue((self.fwdir / "previous-app.bin").exists(), "the old firmware is kept")
        saved = json.loads(self.status_path.read_text())
        self.assertEqual((saved["state"], saved["request_at"]), ("done", 123))
        f = self.findings[0]
        self.assertEqual((f["severity"], f["detector"]), ("low", "sensor_paused"))
        self.assertIn("from 0.7.0 to 0.7.1", f["summary"])
        self.assertIn("Attacks in that time weren't seen", f["summary"])
        self.assertIn("If nobody here started this update", f["summary"])

    def test_already_up_to_date(self):
        self.served[updates.MANIFEST_URL] = manifest(fw="0.7.0", sha=self.sha)
        st = self.updater().update()
        self.assertEqual(st["state"], "nothing")
        self.assertIn("Already up to date: firmware 0.7.0. Ready for firmware updates", st["message"])
        self.assertEqual(self.pi.calls, [])
        self.assertEqual(self.findings, [], "nothing paused, nothing logged")

    def test_refused_without_esptool_or_checksum(self):
        for served, word in ((manifest(), "no checksum"), (manifest(sha=self.sha), "esptool isn't installed")):
            self.served[updates.MANIFEST_URL] = served
            if word.startswith("esptool"):
                (self.et / "bin" / "esptool").unlink()
            st = self.updater().update()
            self.assertEqual(st["state"], "refused")
            self.assertIn(word, st["message"])
        self.assertEqual(self.pi.calls, [], "nothing stopped, nothing flashed")

    def test_refused_when_the_sensor_isnt_connected(self):
        self.pi.status = {"state": "searching", "device": DEV, "fw_version": "0.7.0"}
        st = self.updater().update()
        self.assertEqual(st["state"], "refused")
        self.assertIn("isn't connected", st["message"])

    def test_a_bad_download_flashes_nothing(self):
        for data, word in ((self.new[:-1] + b"x", "doesn't match the checksum"),
                           (image("0.7.2"), "says it's 0.7.2"),
                           (image("0.7.1", chip=9), "isn't Heimdallr firmware for the ESP32-C5")):
            self.served[updates.FIRMWARE_URL.format(v="0.7.1")] = data
            if not word.startswith("doesn't"):
                self.served[updates.MANIFEST_URL] = manifest(sha=hashlib.sha256(data).hexdigest())
            st = self.updater().update()
            self.assertEqual(st["state"], "failed")
            self.assertIn(word, st["message"])
            self.assertEqual(st["steps"]["download"]["state"], "failed")
            self.assertEqual(st["steps"]["flash"]["state"], "skipped")
        self.assertEqual(self.pi.calls, [], "the bridge was never stopped")

    def test_download_failure(self):
        del self.served[updates.FIRMWARE_URL.format(v="0.7.1")]
        st = self.updater().update()
        self.assertEqual(st["state"], "failed")
        self.assertIn("Couldn't download firmware 0.7.1", st["message"])

    def test_no_backup_no_flash(self):
        self.pi.fail_read = True
        st = self.updater().update()
        self.assertEqual(st["state"], "refused")
        self.assertIn("Couldn't read the sensor's firmware", st["message"])
        self.assertEqual(self.systemctl(), ["stop", "start"], "the bridge is started again")
        self.assertFalse(any("write-flash" in c for c in self.esptool_calls()))
        self.assertEqual(len(self.findings), 1, "the pause is still logged")

    def test_a_moved_sensor_isnt_flashed(self):
        u = self.updater()
        seen = iter([SERIAL, "02:00:00:00:00:99"])
        u.serial_of = lambda dev: next(seen)
        st = u.update()
        self.assertEqual(st["state"], "refused")
        self.assertIn("isn't on %s any more" % DEV, st["message"])
        self.assertEqual(self.esptool_calls(), [])
        self.assertEqual(self.systemctl(), ["stop", "start"])

    def test_no_serial_number(self):
        u = self.updater()
        u.serial_of = lambda dev: None
        st = u.update()
        self.assertEqual(st["state"], "refused")
        self.assertIn("USB serial number", st["message"])

    def test_a_failed_write_puts_the_old_firmware_back(self):
        self.pi.fail_write = True
        st = self.updater().update()
        self.assertEqual(st["state"], "rolled_back", st["message"])
        self.assertIn("firmware 0.7.0 was put back", st["message"])
        self.assertEqual(self.pi.status["fw_version"], "0.7.0")
        self.assertEqual(firmware.app_info(self.pi.flash)["version"], "0.7.0")
        self.assertIn("previous-app.bin", self.esptool_calls()[-1][-1])

    def test_firmware_that_doesnt_come_up_is_rolled_back(self):
        self.pi.boots = False
        st = self.updater().update()
        self.assertEqual(st["state"], "rolled_back", st["message"])
        self.assertIn("didn't come back with firmware 0.7.1", st["message"])
        self.assertEqual(self.pi.status["fw_version"], "0.7.0")
        self.assertEqual(self.systemctl(), ["stop", "start", "stop", "start"])
        self.assertEqual(st["steps"]["verify"]["state"], "failed")

    def test_when_even_the_rollback_fails(self):
        self.pi.fail_write = self.pi.fail_restore = True
        st = self.updater().update()
        self.assertEqual(st["state"], "failed")
        self.assertIn("web flasher", st["message"])
        self.assertIn("bootloader wasn't touched", st["message"])
        self.assertTrue(self.pi.bridge_up, "the bridge is never left stopped")
        self.assertIn("The sensor isn't answering yet", self.findings[0]["summary"])

    def test_unexpected_errors_restart_the_bridge(self):
        u = self.updater()
        u.flash = lambda plan: (_ for _ in ()).throw(RuntimeError("disk full"))
        st = u.update()
        self.assertEqual(st["state"], "failed")
        self.assertIn("disk full", st["message"])
        self.assertTrue(self.pi.bridge_up)


class RequestTest(unittest.TestCase):
    def test_what_to_update(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "update-request.json")
            for body, what in (({"at": 5, "what": "firmware"}, "firmware"), ({"at": 5}, "software"),
                               ({"at": 5, "what": "rm -rf"}, "software")):
                Path(p).write_text(json.dumps(body))
                self.assertEqual(selfupdate.read_request(p), {"found": True, "at": 5, "what": what})
            self.assertFalse(selfupdate.read_request(p)["found"])

    def test_the_unit_documents_both(self):
        unit = (ROOT / "bridge" / "systemd" / "heimdallr-update.service").read_text(encoding="utf-8")
        self.assertIn("--update-firmware", unit)
        self.assertIn("--update --from-request", unit)


if __name__ == "__main__":
    unittest.main()
