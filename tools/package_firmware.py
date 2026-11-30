"""Package a firmware build for the web flasher and a release.

    python tools/package_firmware.py [--firmware firmware] [--out flasher]

Run after `idf.py build` and `idf.py merge-bin -o heimdallr-merged.bin` in the
firmware folder. Writes into <out>/firmware/ the three parts the web flasher
writes (bootloader, partition table, app: separately, so the sensor's saved
settings in NVS survive an update) and one merged image for offset 0, writes
<out>/manifest.json for them, and <out>/firmware/SHA256SUMS. Offsets come from
the build's flash_args; the version from PROJECT_VER in firmware/CMakeLists.txt.
Used by the Firmware workflow and by tools/build-flasher.ps1.
"""

import argparse
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

PARTS = {"bootloader/bootloader.bin": "bootloader",
         "partition_table/partition-table.bin": "partitions",
         "heimdallr.bin": "app"}


def version(firmware):
    m = re.search(r'PROJECT_VER\s+"([^"]+)"', (firmware / "CMakeLists.txt").read_text(encoding="utf-8"))
    if not m:
        sys.exit("PROJECT_VER not found in firmware/CMakeLists.txt")
    return m.group(1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--firmware", default="firmware")
    ap.add_argument("--out", default="flasher")
    a = ap.parse_args()
    fw, out = Path(a.firmware), Path(a.out)
    build = fw / "build"
    ver = version(fw)
    dest = out / "firmware"
    dest.mkdir(parents=True, exist_ok=True)
    for old in dest.glob("heimdallr-*.bin"):
        old.unlink()

    parts = []
    for line in (build / "flash_args").read_text(encoding="utf-8").splitlines():
        m = re.match(r"^(0x[0-9a-fA-F]+)\s+(\S+)$", line.strip())
        if not m:
            continue                     # the first line holds the flash settings
        offset, src = m.groups()
        if src not in PARTS:
            sys.exit("unexpected part in flash_args: " + src)
        name = "heimdallr-%s-%s.bin" % (ver, PARTS[src])
        shutil.copyfile(build / src, dest / name)
        parts.append({"path": "firmware/" + name, "offset": offset})
    if len(parts) != 3:
        sys.exit("expected 3 parts in flash_args, found %d" % len(parts))
    merged = "heimdallr-%s.bin" % ver
    shutil.copyfile(build / "heimdallr-merged.bin", dest / merged)

    # Same layout as before, one part per line.
    lines = ['{', '  "name": "Heimdallr",', '  "version": "%s",' % ver, '  "chip": "ESP32-C5",',
             '  "parts": [',
             ",\n".join('    { "path": "%s", "offset": "%s" }' % (p["path"], p["offset"]) for p in parts),
             '  ],', '  "merged": "firmware/%s"' % merged, '}']
    text = "\n".join(lines) + "\n"
    json.loads(text)                     # stays valid JSON
    (out / "manifest.json").write_bytes(text.encode("utf-8"))

    names = sorted(p.name for p in dest.glob("heimdallr-*.bin"))
    sums = "".join("%s  %s\n" % (hashlib.sha256((dest / n).read_bytes()).hexdigest(), n) for n in names)
    (dest / "SHA256SUMS").write_bytes(sums.encode("utf-8"))
    print("version %s: %s" % (ver, ", ".join(names)))
    print(sums, end="")


if __name__ == "__main__":
    main()
