"""Finding the node and reading its lines, with fake ports and a fake /sys tree."""

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from heimdallr_bridge import serial_link as sl  # noqa: E402

HELLO = b'{"t":"hello","fw":"heimdallr","ver":"0.1.0","chip":"esp32c5","node":"heimdallr-test"}\n'


class FakePort:
    def __init__(self, device, chunks):
        self.device = device
        self.chunks = list(chunks)
        self.written = []
        self.closed = False

    def read(self, timeout):
        if not self.chunks:
            return b""
        item = self.chunks.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def write(self, data):
        self.written.append(data)

    def close(self):
        self.closed = True


class Ticker:
    """A clock that moves forward each time it is read."""

    def __init__(self, step=0.5):
        self.t = 0.0
        self.step = step

    def __call__(self):
        self.t += self.step
        return self.t


class SerialLinkTest(unittest.TestCase):
    def test_parse_line(self):
        self.assertEqual(sl.parse_line('  3.2s  {"t":"hb"}'), {"t": "hb"})
        self.assertIsNone(sl.parse_line("ESP-ROM boot text"))
        self.assertIsNone(sl.parse_line('{"t":"hb"'))
        self.assertIsNone(sl.parse_line("[1,2]"))

    def test_handshake_keeps_frames_that_arrive_first(self):
        port = FakePort("p", [b'{"t":"df","src":"02:00:00:00:00:01"}\n{"t":"h', b'b"}\n' + HELLO])
        link = sl.handshake(port, clock=Ticker(0.01))
        self.assertIsNotNone(link)
        self.assertEqual(port.written, [sl.HELLO_CMD])
        self.assertEqual(link.hello["node"], "heimdallr-test")
        self.assertEqual([r["t"] for r in link.records(0)], ["df", "hb"])

    def test_handshake_rejects_other_boards(self):
        port = FakePort("p", [b'{"t":"hello","fw":"something-else"}\n', b"garbage\n"])
        self.assertIsNone(sl.handshake(port, timeout=1.0, clock=Ticker()))

    def test_records_split_across_reads(self):
        port = FakePort("p", [HELLO])
        link = sl.handshake(port, clock=Ticker(0.01))
        port.chunks = [b'{"t":"df","co', b'unt":2}\njunk\n{"t":"hb"}\n']
        self.assertEqual(list(link.records(0)), [])
        self.assertEqual(list(link.records(0)), [{"t": "df", "count": 2}, {"t": "hb"}])

    def test_records_raise_when_device_lost(self):
        port = FakePort("p", [HELLO])
        link = sl.handshake(port, clock=Ticker(0.01))
        port.chunks = [OSError("device disconnected")]
        with self.assertRaises(OSError):
            list(link.records(0))

    def test_connect_skips_busy_and_foreign_ports(self):
        ports = {
            "/dev/ttyACM0": FakePort("/dev/ttyACM0", [b'{"t":"hello","fw":"other"}\n']),
            "/dev/ttyACM1": FakePort("/dev/ttyACM1", [HELLO]),
            "/dev/ttyACM2": FakePort("/dev/ttyACM2", [HELLO]),
        }
        orig = sl.handshake
        sl.handshake = lambda port, timeout=3.0: orig(port, timeout=0.5, clock=Ticker(0.1))
        try:
            link = sl.connect(None,
                              list_candidates=lambda: sorted(ports),
                              opener=lambda d: ports[d],
                              in_use=lambda d: [4242] if d == "/dev/ttyACM1" else [])
        finally:
            sl.handshake = orig
        self.assertEqual(link.device, "/dev/ttyACM2")
        self.assertTrue(ports["/dev/ttyACM0"].closed)            # foreign board closed again
        self.assertEqual(ports["/dev/ttyACM1"].written, [])      # busy port never touched

    def test_stuck_sensor_is_reset_once_in_a_while(self):
        clock = Ticker(0.0)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sensors.json")
            mem = sl.SensorMemory(path, clock=lambda: clock.t)
            serials = {"/dev/ttyACM0": "AA:BB:CC:00:00:01", "/dev/ttyACM1": "AA:BB:CC:00:00:02"}

            class ResettablePort(FakePort):
                resets = 0

                def reset(self):
                    ResettablePort.resets += 1

            orig = sl.handshake
            sl.handshake = lambda port, timeout=3.0: orig(port, timeout=0.5, clock=Ticker(0.1))

            def attempt(chunks0, chunks1=()):
                ports = {"/dev/ttyACM0": ResettablePort("/dev/ttyACM0", chunks0),
                         "/dev/ttyACM1": ResettablePort("/dev/ttyACM1", list(chunks1))}
                return sl.connect(None, list_candidates=lambda: sorted(ports), opener=lambda d: ports[d],
                                  in_use=lambda d: [], memory=mem, serial_of=serials.get)
            try:
                self.assertEqual(attempt([HELLO]).device, "/dev/ttyACM0")      # answers: remembered
                self.assertEqual(sl.SensorMemory(path).load().knows("AA:BB:CC:00:00:01"), True)
                attempt([])                                                   # silent: reset
                self.assertEqual(ResettablePort.resets, 1)
                clock.t += 60
                attempt([])                                                   # too soon for another
                self.assertEqual(ResettablePort.resets, 1)
                self.assertEqual(mem.stuck(), [{"device": "/dev/ttyACM0", "silent_s": 60, "resets": 1}])
                clock.t += 61
                attempt([])
                self.assertEqual(ResettablePort.resets, 2)
                attempt([b"garbage\n"])                                      # talking: never reset
                self.assertEqual(ResettablePort.resets, 2)
                attempt([HELLO])
                self.assertEqual(mem.stuck(), [])                             # back: forgotten
            finally:
                sl.handshake = orig
            # ttyACM1 (another Espressif board, never answered as a sensor) was silent every time
            self.assertNotIn("AA:BB:CC:00:00:02", mem._known)

    def test_unknown_board_is_never_reset(self):
        mem = sl.SensorMemory(None)

        class Port(FakePort):
            def reset(self):
                raise AssertionError("reset a board that never answered as a sensor")
        orig = sl.handshake
        sl.handshake = lambda port, timeout=3.0: orig(port, timeout=0.5, clock=Ticker(0.1))
        try:
            port = Port("/dev/ttyACM0", [])
            self.assertIsNone(sl.connect(None, list_candidates=lambda: ["/dev/ttyACM0"], opener=lambda d: port,
                                         in_use=lambda d: [], memory=mem, serial_of=lambda d: "11:22"))
        finally:
            sl.handshake = orig
        self.assertTrue(port.closed)
        self.assertEqual(mem.stuck(), [])

    def test_connect_none_found(self):
        self.assertIsNone(sl.connect(None, list_candidates=lambda: [], opener=None, in_use=lambda d: []))

    def test_linux_candidates_from_sysfs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sys_tty = root / "class" / "tty"
            for name, vid in (("ttyACM0", "303a"), ("ttyACM1", "10c4"), ("ttyUSB0", "303A"), ("ttyS0", None)):
                usb = root / "devices" / name / "usb1"
                iface = usb / "1-1.1.0"   # real name is "1-1:1.0"; ':' isn't allowed on Windows
                iface.mkdir(parents=True)
                if vid:
                    (usb / "idVendor").write_text(vid + "\n")
                (sys_tty / name).mkdir(parents=True)
                try:  # sysfs links each tty to its device; Windows may not allow symlinks
                    os.symlink(str(iface), str(sys_tty / name / "device"), target_is_directory=True)
                except (OSError, NotImplementedError):
                    self.skipTest("symlinks not available")
            self.assertEqual(sl.linux_candidates(str(sys_tty), "/dev"),
                             [os.path.join("/dev", "ttyACM0"), os.path.join("/dev", "ttyUSB0")])

    @unittest.skipUnless(sys.platform.startswith("linux"), "needs /proc-style symlinks")
    def test_other_users(self):
        with tempfile.TemporaryDirectory() as tmp:
            dev = Path(tmp) / "ttyACM0"
            dev.write_text("")
            proc = Path(tmp) / "proc"
            for pid, target in (("100", dev), ("200", Path(tmp) / "other"), ("300", dev)):
                (proc / pid / "fd").mkdir(parents=True)
                os.symlink(str(target), str(proc / pid / "fd" / "3"))
            self.assertEqual(sorted(sl.other_users(str(dev), str(proc), own_pid=300)), [100])


if __name__ == "__main__":
    unittest.main()
