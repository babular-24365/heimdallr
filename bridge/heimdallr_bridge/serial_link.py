"""Find a Heimdallr node on USB and read its JSON lines.

* **Finding it.** Candidates are USB serial ports with Espressif's vendor ID
  (303a). Each is opened and asked ``{"cmd":"hello"}``; only a port that answers
  ``{"t":"hello","fw":"heimdallr"}`` is kept. Other Espressif boards are closed
  again untouched.
* **Staying out of the way.** On Linux a port that another process already has
  open (Ragnar's CYD link, its wardriving monitor, a terminal) is skipped, and a
  port we hold is locked (``flock`` plus ``TIOCEXCL``) so well-behaved programs
  leave it alone.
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
from typing import Callable, Iterator, List, Optional

log = logging.getLogger("heimdallr.serial")

ESPRESSIF_VID = "303a"
HELLO_CMD = b'{"cmd":"hello"}\n'


# --------------------------------------------------------------------------- discovery

def _usb_vid_for_tty(tty_dir: Path) -> Optional[str]:
    """Walk up from /sys/class/tty/<name>/device to the USB device holding idVendor."""
    try:
        node = (tty_dir / "device").resolve()
    except OSError:
        return None
    for _ in range(6):
        vid_file = node / "idVendor"
        if vid_file.is_file():
            try:
                return vid_file.read_text().strip().lower()
            except OSError:
                return None
        if node.parent == node:
            break
        node = node.parent
    return None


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
    Lines that arrive first (buffered frames) are kept for the caller."""
    port.write(HELLO_CMD)
    deadline = clock() + timeout
    buf = b""
    pending: List[dict] = []
    while clock() < deadline:
        chunk = port.read(0.2)
        if not chunk:
            continue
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
            in_use: Callable[[str], List[int]] = other_users) -> Optional[Link]:
    """Find and open a Heimdallr node: the configured port, else any Espressif
    port that is not in use and answers hello."""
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
        if link is not None:
            return link
        port.close()
        log.debug("%s is not a Heimdallr node", device)
    return None
