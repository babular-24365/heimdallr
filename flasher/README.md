# Web flasher

A one-page installer: open it in Chrome or Edge, click **Install Heimdallr**,
pick the XIAO ESP32-C5's port. No ESP-IDF needed. It uses
[ESP Web Tools](https://github.com/Jason2866/esp-web-tools) (Tasmota's fork,
pinned to 12.3.2, which ships a flashing stub for the ESP32-C5).

| File | What it is |
|---|---|
| `index.html` | The page |
| `manifest.json` | What to flash: one merged image at offset 0 for `ESP32-C5` |
| `firmware/heimdallr-<version>.bin` | The merged image (bootloader at 0x2000, partition table at 0x8000, app at 0x10000). Built, not committed. |

## Build the image

From the repository root, in PowerShell:

```powershell
. .\tools\idf-env.ps1
.\tools\build-flasher.ps1
```

It builds the firmware, merges it into `flasher\firmware\heimdallr-<version>.bin`
and points `manifest.json` at it. The version comes from `PROJECT_VER` in
`firmware\CMakeLists.txt`.

## Try it locally

Browsers only allow USB access on secure pages, which includes `localhost`:

```powershell
python -m http.server 8766 --bind 127.0.0.1 --directory flasher
```

Then open <http://localhost:8766> in Chrome or Edge.

## Publish

Any HTTPS static host works, for example GitHub Pages serving this folder.
Publish the built `firmware/*.bin` with the page; the manifest's path is
relative to it.

## Status

- The page, the manifest and the image layout are checked; the install
  component loads and detects Web Serial.
- **Not yet tested:** an actual flash of a XIAO ESP32-C5 through the page.
