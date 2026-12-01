# Heimdallr

A passive 2.4/5 GHz Wi-Fi sensor kit for [Ragnar](https://github.com/PierreGode/Ragnar): deauth tracing, evil-twin and rogue-AP alerts, a security grade for each of your networks, and PMF readiness. It runs on a Seeed XIAO ESP32-C5 and reports each deauth/disassoc frame's sender, target, reason code, PMF status and signal strength, so deauth alerts can be traced to a source instead of just counted.

NOTE: 30/11/2026 - As of right now Heimdallr is in testing. If you decide to pull it and try it out please help me out and fill out the test questionnaire in the Issues area.

## Quick start

Heimdallr only listens. Use it on networks you own or are authorized to monitor.

You need a Seeed XIAO ESP32-C5, a USB-C **data** cable and a Raspberry Pi running Ragnar.

### Compatibility

| | |
|---|---|
| Current versions | Firmware 0.6.0 · bridge 0.13.0 · Ragnar patch 0.14.0 |
| Tested on hardware | Ragnar `3e1688f` (2026-11-29) on a Raspberry Pi 4 (4 GB, clean install) and on a Raspberry Pi 5 (8 GB, 2026-11-30), each with a XIAO ESP32-C5 |
| Firmware builds | [![Firmware](https://github.com/babular-24365/heimdallr/actions/workflows/firmware.yml/badge.svg)](https://github.com/babular-24365/heimdallr/actions/workflows/firmware.yml) Built from source by GitHub Actions with ESP-IDF in Espressif's Docker image, as a reproducible build; each [release](https://github.com/babular-24365/heimdallr/releases) lists the images' SHA-256, and the web flasher installs the latest one. See [Verify a release](flasher/README.md#verify-a-release). |
| Checked daily | [![Ragnar compatibility](https://github.com/babular-24365/heimdallr/actions/workflows/ragnar-compat.yml/badge.svg)](https://github.com/babular-24365/heimdallr/actions/workflows/ragnar-compat.yml) Every day CI applies the patch to Ragnar's newest `main` and runs the tests; the run names the Ragnar commit it checked. Green: the patch fits the newest Ragnar. Red: hold off updating Ragnar until the patch is updated. |

1. **Flash the sensor.** Open the [web flasher](https://babular-24365.github.io/heimdallr/flasher/) in Chrome or Edge, click **Install Heimdallr** and pick the XIAO's port. (Or build with ESP-IDF: see [Building the firmware](#building-the-firmware).)
2. **Plug the XIAO into the Pi** and get this repository onto it:
   ```bash
   git clone https://github.com/babular-24365/heimdallr.git ~/heimdallr
   ```
3. **Install the bridge.** It finds the sensor by itself and starts with Ragnar:
   ```bash
   cd ~/heimdallr/bridge && sudo bash install.sh
   ```
4. **Add the Heimdallr Nodes tab to Ragnar.** Keep a copy of the patch in your home folder, so it can be undone later:
   ```bash
   cp ~/heimdallr/ragnar/heimdallr-nodes.patch ~/
   cd /home/ragnar/Ragnar
   git apply --check ~/heimdallr-nodes.patch   # no error: lines
   git apply ~/heimdallr-nodes.patch
   sudo systemctl restart ragnar
   ```
5. **Tell it which networks are yours.** Reload Ragnar's web UI with **Ctrl+F5**, open **Ragnar Mesh → Heimdallr Nodes → Settings** and tick your networks.

### Updating Heimdallr

[CHANGELOG.md](CHANGELOG.md) says which parts each release changes. Get it onto the Pi, then update only those:

```bash
cd ~/heimdallr && git pull
cd bridge && sudo bash install.sh     # bridge: settings, trust and history are kept
```

- **Ragnar patch** changed: undo the old one, then apply the new one, as in [ragnar/README.md](ragnar/README.md#upgrade-from-an-earlier-version-of-the-patch).
- **Firmware** changed: flash the XIAO again with the web flasher (leave **Erase everything first** unticked).

`python3 -m heimdallr_bridge --report` (in `~/heimdallr/bridge`) shows the versions running.

If you have the AI integration set up in Ragnar, or plan to, read [Heimdallr - AI Insights Integration](#heimdallr---ai-insights-integration) first.

On a freshly installed Ragnar, `git apply --check` may print `warning: … has type 100755, expected 100644` for `web/index_modern.html` and `web/scripts/ragnar_modern.js`. That's harmless: Ragnar's installer marks every file executable. Apply the patch anyway; only `error:` lines mean it doesn't fit. If it prints errors, your Ragnar has moved past the version the patch was made for: leave the patch off (the bridge still sends findings to Watchtower) and see [ragnar/README.md](ragnar/README.md). Each part's README has the details; [docs/TESTING.md](docs/TESTING.md) walks through checking that everything works.

Once it's running, read [Understanding what Heimdallr shows](docs/UNDERSTANDING.md): your access points broadcast networks you never set up, and restarts cause short-lived alarms. It explains what's normal and what deserves a closer look.

## Building the firmware

Releases are built by GitHub Actions; to rebuild one and check it matches, see [Verify a release](flasher/README.md#verify-a-release). To build it yourself on Windows, install ESP-IDF v5.5.6 with Espressif's EIM, then dot-source `tools\idf-env.ps1` and run `tools\build-flasher.ps1` (see [firmware/README.md](firmware/README.md)).

## Heimdallr - AI Insights Integration

If Ragnar's AI integration is on (OpenAI or a self-hosted model such as Ollama), the patch adds:
- **Explain** on each finding
- **Explain with AI** on a device's timeline
- **Plan with AI** for requiring PMF on a network
- two chat tools, so the assistant can answer questions about what Heimdallr has seen
- a Wi-Fi sensor section in the Dashboard and Wi-Fi Defense analyses

The buttons only appear when the AI integration is on.

**On a self-hosted model, let the Dashboard finish first.** Opening the Dashboard starts Ragnar's AI Insights, and a local model answers one request at a time. Wait until the Dashboard's AI cards have loaded before using Explain or Plan with AI, or the request queues behind them. Ragnar gives each AI request up to 3 minutes; if one still times out, wait a minute and try again.

Only shortened MAC addresses (last three bytes) reach the model, never full addresses or IPs. The AI only explains: Heimdallr's own rules decide what's an alert.

## What's in this repository

| Part | Status |
|---|---|
| [firmware/](firmware/) | Sniffer firmware (0.6.0): deauth/disassoc frames, AP beacons with a signal baseline, AP restarts, device joins, WPS / TKIP / 802.11r, Karma, beacon-flood, fake channel-switch and join-flood counters, a slow sweep of other channels during channel focus, frame captures for Ragnar's Wi-Fi Defense; JSON lines over USB |
| [bridge/](bridge/) | Pi service that finds the sensor, names devices from Ragnar, writes Watchtower findings, learns your APs (evil-twin, clone and downgrade alerts), detects Karma APs, beacon and join floods and fake channel switches, records PMF readiness and a per-device timeline, runs Wi-Fi Defense captures on the sensor; installer and systemd unit. |
| [ragnar/](ragnar/) | Prototype patch for Ragnar: a Heimdallr Nodes tab under Ragnar Mesh (findings, access points with trust and a network report card, PMF readiness, device timeline, settings) and Ragnar AI integration (Explain, PMF rollout plan, chat tools, Dashboard and Wi-Fi Defense analyses), and the sensor as a Wi-Fi Defense capture source, so that tab works without a USB monitor adapter. Under Ragnar's licence; see [ragnar/NOTICE.md](ragnar/NOTICE.md). |
| [docs/DESIGN.md](docs/DESIGN.md) | Design and Ragnar integration notes |
| [flasher/](flasher/) | Web flasher: install the firmware from Chrome or Edge, no ESP-IDF needed |
| [docs/UNDERSTANDING.md](docs/UNDERSTANDING.md) | Understanding what Heimdallr shows: hidden and system networks, the "your AP" hints, restart alarms, keeping the list tidy |
| [docs/TESTING.md](docs/TESTING.md) | Test plan for outside testers |
| [CHANGELOG.md](CHANGELOG.md) | What each version of the firmware, bridge and Ragnar patch brought |

## Licence

Heimdallr's firmware, bridge and docs are under the [MIT licence](LICENSE). The Ragnar patch in [ragnar/](ragnar/) modifies Ragnar's own source, so it stays under [Ragnar's licence](https://github.com/PierreGode/Ragnar/blob/main/LICENSE) (non-commercial use, attribution kept); see [ragnar/NOTICE.md](ragnar/NOTICE.md). Ragnar is by Pierre Gode.
