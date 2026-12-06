"""What a Heimdallr firmware image is, so nothing else gets flashed.

The sensor's flash layout is ESP-IDF's single-app table: bootloader at 0x2000,
partition table at 0x8000, settings (NVS) at 0x9000 and the app at 0x10000,
1 MB. A one-click firmware update writes only the app, the same file the web
flasher writes when "Erase everything first" is unticked, so the sensor keeps
its settings and its bootloader.

An app image starts with ESP-IDF's image header (magic 0xE9, the chip ID at
byte 12) and, 32 bytes in, the app description (magic 0xABCD5432) with the
version string at byte 48 and the project name at byte 80.
"""

from __future__ import annotations

import struct
from typing import Dict

APP_OFFSET = 0x10000
APP_SIZE = 0x100000             # the factory app partition of ESP-IDF's single-app table
CHIP = "esp32c5"                # what the sensor's hello says (CONFIG_IDF_TARGET)
CHIP_ID = 23                    # ESP_CHIP_ID_ESP32C5 in the image header
PROJECT = "heimdallr"

_IMAGE_MAGIC = 0xE9
_DESC_MAGIC = 0xABCD5432


def _cstr(raw: bytes) -> str:
    return raw.split(b"\0", 1)[0].decode("ascii", "replace")


def app_info(data: bytes) -> Dict[str, str]:
    """The version and project of a Heimdallr app image for the ESP32-C5.
    Raises ValueError for anything else. Trailing 0xFF (a partition read back
    whole) is fine."""
    if len(data) < 256:
        raise ValueError("too short to be a firmware image")
    if len(data) > APP_SIZE:
        raise ValueError("bigger than the sensor's app partition (%d bytes)" % len(data))
    if data[0] != _IMAGE_MAGIC:
        raise ValueError("not an ESP32 app image")
    chip = struct.unpack_from("<H", data, 12)[0]
    if chip != CHIP_ID:
        raise ValueError("built for another chip (ID %d), not the ESP32-C5" % chip)
    if struct.unpack_from("<I", data, 32)[0] != _DESC_MAGIC:
        raise ValueError("has no app description")
    project = _cstr(data[80:112])
    if project != PROJECT:
        raise ValueError("is %r, not Heimdallr firmware" % project)
    return {"version": _cstr(data[48:80]), "project": project}
