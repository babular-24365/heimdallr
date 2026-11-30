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
| `manifest.json` | What to flash: the version, the chip, the three parts with their offsets, and the merged image's name. Written by the build, not committed |
| `firmware/heimdallr-<version>-{bootloader,partitions,app}.bin` | The three parts the page writes (offsets from the build's `flash_args`: 0x2000, 0x8000, 0x10000). Not committed: each release has them |
| `firmware/heimdallr-<version>.bin` | All three merged into one image for offset 0, for `esptool` on the command line |
| `firmware/SHA256SUMS` | The SHA-256 of each image |

## How a release is built

GitHub Actions builds the firmware from this repository's source
([`.github/workflows/firmware.yml`](../.github/workflows/firmware.yml)), in
Espressif's own ESP-IDF Docker image (`espressif/idf:v5.5.6`). Nothing is
built on a laptop or committed as a binary.

- **Every push or pull request that changes the firmware** builds it. The
  images are kept on the run's page as the `heimdallr-firmware` artifact.
- **A tag `fw-<version>`** (the same as `PROJECT_VER` in
  `firmware/CMakeLists.txt`, or the build stops) builds it and publishes a
  [GitHub Release](https://github.com/babular-24365/heimdallr/releases) with
  the images, `manifest.json` and `SHA256SUMS`.
- **The page on GitHub Pages** is this folder from `main` with the latest
  release's images. It's redeployed after each release, when the page
  changes, or with **Run workflow**. (Settings > Pages > Source must be
  **GitHub Actions**.)

To release: bump `PROJECT_VER` and the changelog, push, download the
`heimdallr-firmware` artifact from that run, flash it on a board (unzip it
into `flasher/` and see *Try it locally*), check it, then push the tag:

```powershell
git tag fw-0.6.0
git push origin fw-0.6.0
```

## Verify a release

The build is reproducible (`CONFIG_APP_REPRODUCIBLE_BUILD`): no date, time or
folder paths go into the image, so building the same tag in the same image
gives the same bytes. To check a release yourself, with Docker:

```sh
git clone https://github.com/babular-24365/heimdallr && cd heimdallr
git checkout fw-0.6.0
docker run --rm -v "$PWD:/project" -w /project espressif/idf:v5.5.6 bash -c \
  'cd firmware && idf.py set-target esp32c5 && idf.py build && idf.py merge-bin -o heimdallr-merged.bin && cd .. && python tools/package_firmware.py --out /tmp/out && cat /tmp/out/firmware/SHA256SUMS'
```

The sums should match the release's `SHA256SUMS`. To check a download
instead, put it next to `SHA256SUMS` and run `sha256sum -c SHA256SUMS`.

## Build it yourself

To test a change on your own board before it's released, from the
repository root, in PowerShell:

```powershell
. .\tools\idf-env.ps1
.\tools\build-flasher.ps1
```

It builds the firmware and runs `tools/package_firmware.py`, the same step
the workflow runs: the three parts, a merged image and `SHA256SUMS` go into
`flasher\firmware\`, and `manifest.json` into `flasher\`. The version comes
from `PROJECT_VER` in `firmware\CMakeLists.txt`.

## Try it locally

Browsers only allow USB access on secure pages, which includes `localhost`:

```powershell
python -m http.server 8766 --bind 127.0.0.1 --directory flasher
```

Then open <http://localhost:8766> in Chrome or Edge.

## Publish

Hosted on GitHub Pages by the Firmware workflow: <https://babular-24365.github.io/heimdallr/flasher/>.
Any HTTPS static host works; publish a release's `.bin` files in `firmware/`
and its `manifest.json` next to the page, since the manifest's paths are
relative to it. The page loads esptool-js from jsDelivr, pinned to 0.7.1.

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
