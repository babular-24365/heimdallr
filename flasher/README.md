# Web flasher

A one-page installer: open it in Chrome or Edge, click **Install Heimdallr**,
pick the XIAO ESP32-C5's port once, confirm, and it installs. No ESP-IDF
needed. It's built directly on Espressif's
[esptool-js](https://github.com/espressif/esptool-js) (0.7.1, which supports
the ESP32-C5), with no install dialog of its own:

1. **Install Heimdallr** opens the browser's port picker (Espressif boards only).
2. It connects, checks the board is an ESP32-C5, and says what it's about to do.
3. **Install** writes the firmware with a progress bar, then restarts the board.
4. **Install complete** → **Done**.

**Erase everything first** is an unticked option. Without it, the bootloader,
partition table and app are written separately and the sensor's saved
settings (NVS: node name, channels, dwell, focus, sweep) survive an update. With it,
the whole board is erased first.

| File | What it is |
|---|---|
| `index.html` | The page |
| `manifest.json` | What to flash: the version, the chip, the three parts with their offsets, and the merged image's name |
| `firmware/heimdallr-<version>-{bootloader,partitions,app}.bin` | The three parts the page writes (offsets from the build's `flash_args`: 0x2000, 0x8000, 0x10000). Committed, so GitHub Pages can serve them. |
| `firmware/heimdallr-<version>.bin` | All three merged into one image for offset 0, for `esptool` on the command line. Committed. |

## Build the image

From the repository root, in PowerShell:

```powershell
. .\tools\idf-env.ps1
.\tools\build-flasher.ps1
```

It builds the firmware, copies the three parts and a merged image into
`flasher\firmware\`, and writes `manifest.json` for them. The version comes from `PROJECT_VER` in
`firmware\CMakeLists.txt`.

## Try it locally

Browsers only allow USB access on secure pages, which includes `localhost`:

```powershell
python -m http.server 8766 --bind 127.0.0.1 --directory flasher
```

Then open <http://localhost:8766> in Chrome or Edge.

## Publish

Hosted on GitHub Pages from `main`: <https://babular-24365.github.io/heimdallr/flasher/>.
Any HTTPS static host works; publish `firmware/*.bin` with the page, since the
manifest's paths are relative to it. On a firmware release, rebuild, delete the
previous version's `.bin` files and commit the new ones with the manifest. The page loads esptool-js from jsDelivr, pinned to 0.7.1.

## Status

- **Tested 2026-11-27** on a new XIAO ESP32-C5 (local server, Chrome): one port
  prompt, install, "Install complete".
- The board doesn't restart by itself afterwards on every computer: the reset
  over the USB serial line doesn't always reach the C5, which is common with
  web flashers. The "Install complete" screen says to tap **RESET** if the
  LED isn't pulsing within a few seconds.
- The previous version used Tasmota's fork of ESP Web Tools, which asked for
  the port twice, showed a device dashboard with a file-system button, and
  asked for a port again after installing.
