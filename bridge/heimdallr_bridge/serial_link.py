"""Find a Heimdallr node on USB and read its JSON lines.

* **Finding it.** Candidates are USB serial ports with Espressif's vendor ID
  (303a). Each is opened and asked ``{"cmd":"hello"}``; only a port that answers
  ``{"t":"hello","fw":"heimdallr"}`` is kept. Other Espressif boards are closed
  again untouched.
* **Staying out of the way.** On Linux a port that another process already has
  open (Ragnar's CYD link, its wardriving monitor, a terminal) is skipped, and a
  port we hold is locked (``flock`` plus ``TIOCEXCL``) so well-behaved programs
  leave it alone.
* **Unsticking it.** After a reboot of the host, an ESP32-C5's USB output can
  stay stuck while its firmware keeps running (light blinking, nothing sent).
  A sensor that has answered before (remembered by its USB serial number in
  ``/var/lib/heimdallr/sensors.json``) and now sends nothing at all is reset
  through its USB port's control lines (DTR low, RTS pulsed: the same remote
  reset the flashing tools use), at most once every ``RESET_EVERY_S``. Other
  Espressif boards are never reset.
* **No extra packages on Linux.** The port is driven with ``termios`` from the
  standard library. Elsewhere (Windows, for development) pyserial is used.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Callable, Dict, Iterator, List, Optional

log = logging.getLogger("heimdallr.serial")

ESPRESSIF_VID = "303a"
HELLO_CMD = b'{"cmd":"hello"}\n'
RESET_EVERY_S = 120          # at most one remote reset per sensor in this time
SILENT_FORGET_S = 60         # a silent sensor not tried again in this time has gone


# --------------------------------------------------------------------------- discovery

def _usb_attr_for_tty(tty_dir: Path, name: str) -> Optional[str]:
    """Walk up from /sys/class/tty/<name>/device to the USB device holding
    ``idVendor``, and read its attribute ``name``."""
    try:
        node = (tty_dir / "device").resolve()
    except OSError:
        return None
    for _ in range(6):
        if (node / "idVendor").is_file():
            try:
                return (node / name).read_text().strip()
            except OSError:
                return None
        if node.parent == node:
            break
        node = node.parent
    return None


def _usb_vid_for_tty(tty_dir: Path) -> Optional[str]:
    vid = _usb_attr_for_tty(tty_dir, "idVendor")
    return vid.lower() if vid else None


def usb_serial(device: str, sys_root: str = "/sys/class/tty") -> Optional[str]:
    """The USB serial number of the board on ``device`` (an ESP32's is its MAC)."""
    if sys.platform.startswith("linux"):
        return _usb_attr_for_tty(Path(sys_root) / os.path.basename(os.path.realpath(device)), "serial")
    try:
        from serial.tools import list_ports  # type: ignore
    except ImportError:
        return None
    for p in list_ports.comports():
        if p.device == device:
            return p.serial_number
    return None


class SensorMemory:
    """Sensors that have answered before, by USB serial number, and the ones
    that are plugged in but silent now. Only a remembered sensor is ever reset."""

    def __init__(self, path: Optional[str] = None, clock: Callable[[], float] = time.monotonic) -> None:
        self.path = Path(path) if path else None
        self._clock = clock
        self._known: List[str] = []
        self._reset_at: Dict[str, float] = {}
        self._silent: Dict[str, dict] = {}

    def load(self) -> "SensorMemory":
        if self.path is not None and self.path.is_file():
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                self._known = [s for s in data.get("serials", []) if isinstance(s, str)]
                # A Bridge restart must not start a second USB reset window.
                resets = data.get("reset_at", {})
                if isinstance(resets, dict):
                    for serial in self._known:
                        stamp = resets.get(serial)
                        if type(stamp) in (float, int) and 0 <= time.time() - stamp < RESET_EVERY_S:
                            self._reset_at[serial] = self._clock() - (time.time() - stamp)
            except (OSError, ValueError, AttributeError):
                pass
        return self

    def knows(self, serial: Optional[str]) -> bool:
        return bool(serial) and serial in self._known

    def answered(self, serial: Optional[str]) -> None:
        if not serial:
            return
        self._silent.pop(serial, None)
        if serial in self._known:
            return
        self._known = (self._known + [serial])[-8:]
        self._save()

    def _save(self) -> None:
        if self.path is not None:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                tmp = self.path.with_name(self.path.name + ".tmp")
                now, wall = self._clock(), time.time()
                resets = {s: wall - (now - t) for s, t in self._reset_at.items()
                          if s in self._known and now - t < RESET_EVERY_S}
                tmp.write_text(json.dumps({"serials": self._known, "reset_at": resets}), encoding="utf-8")
                os.replace(tmp, self.path)
            except OSError as exc:
                log.warning("cannot save %s: %s", self.path, exc)

    def silent(self, serial: str, device: str) -> bool:
        """A known sensor sent nothing; True if it may be reset now."""
        now = self._clock()
        s = self._silent.get(serial)
        if s is None or now - s["last"] > SILENT_FORGET_S:
            s = self._silent[serial] = {"device": device, "since": now, "resets": 0}
        s["last"], s["device"] = now, device
        last = self._reset_at.get(serial)
        return last is None or now - last >= RESET_EVERY_S

    def did_reset(self, serial: str) -> None:
        self._reset_at[serial] = self._clock()
        self._save()
        if serial in self._silent:
            self._silent[serial]["resets"] += 1

    def stuck(self) -> List[dict]:
        """Known sensors plugged in and silent: device, seconds silent, resets tried."""
        now = self._clock()
        return [{"device": s["device"], "silent_s": round(now - s["since"]), "resets": s["resets"]}
                for s in self._silent.values() if now - s["last"] <= SILENT_FORGET_S]


def linux_candidates(sys_root: str = "/sys/class/tty", dev_root: str = "/dev") -> List[str]:
    """Espressif USB serial ports (ttyACM*/ttyUSB*), sorted by name."""
    base = Path(sys_root)
    if not base.is_dir():
        return []
    found = []
    for tty in sorted(base.iterdir()):
        if not (tty.name.startswith("ttyACM") or tty.name.startswith("ttyUSB")):
            continue
        if _usb_vid_for_tty(tty) == ESPRESSIF_VID:
            found.append(str(Path(dev_root) / tty.name))
    return found


def other_users(device: str, proc_root: str = "/proc", own_pid: Optional[int] = None) -> List[int]:
    """PIDs (other than ours) that have ``device`` open. Best effort: processes we
    may not inspect are skipped, so run as the same user as Ragnar (root)."""
    own_pid = os.getpid() if own_pid is None else own_pid
    try:
        target = os.path.realpath(device)
    except OSError:
        return []
    pids = []
    try:
        entries = os.listdir(proc_root)
    except OSError:
        return []
    for entry in entries:
        if not entry.isdigit() or int(entry) == own_pid:
            continue
        fd_dir = os.path.join(proc_root, entry, "fd")
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                if os.path.realpath(os.path.join(fd_dir, fd)) == target:
                    pids.append(int(entry))
                    break
            except OSError:
                continue
    return pids


def pyserial_candidates() -> List[str]:
    try:
        from serial.tools import list_ports  # type: ignore
    except ImportError:
        return []
    return sorted(p.device for p in list_ports.comports() if p.vid == int(ESPRESSIF_VID, 16))


def candidates() -> List[str]:
    return linux_candidates() if sys.platform.startswith("linux") else pyserial_candidates()


# --------------------------------------------------------------------------- transports

class PosixPort:
    """Raw, non-blocking tty via termios. Modem lines are left as the kernel sets
    them on open (DTR and RTS together), which never resets an ESP32's USB port."""

    def __init__(self, device: str) -> None:
        import fcntl
        import termios

        self.device = device
        self._fd = os.open(device, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        try:
            fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            attrs = termios.tcgetattr(self._fd)
            attrs[0] = 0                                                  # iflag
            attrs[1] = 0                                                  # oflag
            attrs[2] = (attrs[2] & ~(termios.CSIZE | termios.PARENB | termios.HUPCL)) \
                | termios.CS8 | termios.CREAD | termios.CLOCAL            # cflag
            attrs[3] = 0                                                  # lflag
            attrs[6][termios.VMIN] = 0
            attrs[6][termios.VTIME] = 0
            termios.tcsetattr(self._fd, termios.TCSANOW, attrs)
            fcntl.ioctl(self._fd, termios.TIOCEXCL)
        except Exception:
            os.close(self._fd)
            raise

    def read(self, timeout: float) -> bytes:
        import select

        ready, _, _ = select.select([self._fd], [], [], timeout)
        if not ready:
            return b""
        data = os.read(self._fd, 4096)
        if not data:
            raise OSError("device disconnected")
        return data

    def write(self, data: bytes) -> None:
        os.write(self._fd, data)

    def reset(self) -> None:
        """Restart the ESP32 through its USB port: DTR low, RTS high (chip held
        in reset), then RTS low (normal boot, since DTR stays low)."""
        import fcntl
        import struct
        import termios

        def line(bit: int, on: bool) -> None:
            fcntl.ioctl(self._fd, termios.TIOCMBIS if on else termios.TIOCMBIC, struct.pack("I", bit))
        line(termios.TIOCM_DTR, False)
        line(termios.TIOCM_RTS, True)
        time.sleep(0.2)
        line(termios.TIOCM_RTS, False)
        time.sleep(0.2)

    def close(self) -> None:
        try:
            os.close(self._fd)
        except OSError:
            pass


class PySerialPort:
    """pyserial transport, used off Linux. DTR/RTS are released before opening,
    since asserting them on Windows can put the board in download mode."""

    def __init__(self, device: str) -> None:
        import serial  # type: ignore

        self.device = device
        self._s = serial.Serial()
        self._s.port = device
        self._s.baudrate = 115200
        self._s.timeout = 0
        self._s.dtr = False
        self._s.rts = False
        self._s.open()

    def read(self, timeout: float) -> bytes:
        self._s.timeout = timeout
        return self._s.read(4096)

    def write(self, data: bytes) -> None:
        self._s.write(data)

    def reset(self) -> None:
        self._s.dtr = False
        self._s.rts = True
        time.sleep(0.2)
        self._s.rts = False
        time.sleep(0.2)

    def close(self) -> None:
        try:
            self._s.close()
        except Exception:
            pass


def open_port(device: str):
    return PosixPort(device) if os.name == "posix" else PySerialPort(device)


# --------------------------------------------------------------------------- lines

def parse_line(text: str) -> Optional[dict]:
    """A JSON object from a line, ignoring anything before the first '{'."""
    brace = text.find("{")
    if brace < 0:
        return None
    try:
        rec = json.loads(text[brace:])
    except ValueError:
        return None
    return rec if isinstance(rec, dict) else None


class Link:
    """An open, verified connection to one Heimdallr node."""

    def __init__(self, port, hello: dict, pending: List[dict]) -> None:
        self.port = port
        self.device = port.device
        self.hello = hello
        self._pending = list(pending)
        self._buf = b""

    def records(self, timeout: float = 1.0) -> Iterator[dict]:
        """Records received within ``timeout``; raises OSError if the device goes away."""
        while self._pending:
            yield self._pending.pop(0)
        chunk = self.port.read(timeout)
        if not chunk:
            return
        self._buf += chunk
        if len(self._buf) > 65536:                       # runaway line: drop it
            self._buf = self._buf[-4096:]
        while b"\n" in self._buf:
            raw, self._buf = self._buf.split(b"\n", 1)
            rec = parse_line(raw.decode("utf-8", errors="replace"))
            if rec is not None:
                yield rec

    def send(self, obj: dict) -> None:
        self.port.write((json.dumps(obj, separators=(",", ":")) + "\n").encode())

    def close(self) -> None:
        self.port.close()


def handshake(port, timeout: float = 3.0, clock: Callable[[], float] = time.monotonic) -> Optional[Link]:
    """Ask for hello; return a Link if a Heimdallr node answers, else None.
    Lines that arrive first (buffered frames) are kept for the caller. Sets
    ``port.heard`` if anything at all came back."""
    port.heard = False
    port.write(HELLO_CMD)
    deadline = clock() + timeout
    buf = b""
    pending: List[dict] = []
    while clock() < deadline:
        chunk = port.read(0.2)
        if not chunk:
            continue
        port.heard = True
        buf += chunk
        while b"\n" in buf:
            raw, buf = buf.split(b"\n", 1)
            rec = parse_line(raw.decode("utf-8", errors="replace"))
            if rec is None:
                continue
            if rec.get("t") == "hello" and rec.get("fw") == "heimdallr":
                return Link(port, rec, pending)
            pending.append(rec)
            if len(pending) > 500:
                pending.pop(0)
    return None


def connect(port_setting: Optional[str] = None,
            list_candidates: Callable[[], List[str]] = candidates,
            opener: Callable[[str], object] = open_port,
            in_use: Callable[[str], List[int]] = other_users,
            memory: Optional[SensorMemory] = None,
            serial_of: Callable[[str], Optional[str]] = usb_serial) -> Optional[Link]:
    """Find and open a Heimdallr node: the configured port, else any Espressif
    port that is not in use and answers hello. With ``memory``, a sensor that
    answered before and now sends nothing at all is reset (see the module notes)."""
    devices = [port_setting] if port_setting else list_candidates()
    for device in devices:
        users = in_use(device)  # always [] off Linux, where opening is exclusive anyway
        if users:
            log.debug("skipping %s: in use by pid %s", device, users)
            continue
        try:
            port = opener(device)
        except Exception as exc:  # busy, permissions, vanished
            log.debug("cannot open %s: %s", device, exc)
            continue
        try:
            link = handshake(port)
        except Exception as exc:
            log.debug("handshake failed on %s: %s", device, exc)
            link = None
        serial = serial_of(device) if memory is not None else None
        if link is not None:
            if memory is not None:
                memory.answered(serial)
            return link
        if memory is not None and memory.knows(serial) and not getattr(port, "heard", True):
            if memory.silent(serial, device) and hasattr(port, "reset"):
                log.warning("the sensor on %s is plugged in but sends nothing; resetting it through its "
                            "USB port", device)
                try:
                    port.reset()
                    memory.did_reset(serial)
                except Exception as exc:
                    log.warning("could not reset %s: %s", device, exc)
        port.close()
        log.debug("%s is not a Heimdallr node", device)
    return None
