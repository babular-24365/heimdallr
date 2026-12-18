# Heimdallr

A passive 2.4/5 GHz Wi-Fi sensor kit for [Ragnar](https://github.com/PierreGode/Ragnar): deauth tracing, evil-twin and rogue-AP alerts, a security grade for each of your networks, and PMF readiness. It runs on a Seeed XIAO ESP32-C5 and reports each deauth/disassoc frame's sender, target, reason code, PMF status and signal strength, so deauth alerts can be traced to a source instead of just counted.

NOTE: 30/11/2026 - As of right now Heimdallr is in testing. If you decide to pull it and try it out please help me out and fill out the test questionnaire in the Issues area.

## Quick start

Heimdallr only listens. Use it on networks you own or are authorized to monitor.

You need a Seeed XIAO ESP32-C5, a USB-C **data** cable and a Raspberry Pi running Ragnar.

### Compatibility

| | |
|---|---|
| Current versions | Firmware 0.7.1 · bridge 0.24.0 · Ragnar patch 0.20.1 |
| Needs Ragnar | `456dd8d` (PierreGode/Ragnar#1137, 2026-12-04) or newer for patches 0.15.3 to 0.20.1; patch 0.15.2 fits `964cb09` to `d3c3b1f`. On an older Ragnar, update Ragnar first (see [When updating the Ragnar service](#when-updating-the-ragnar-service)). A patch already applied keeps working until then |
| Tested on hardware | Firmware 0.7.1, bridge 0.23.0 and Ragnar patch 0.20.1 on a Raspberry Pi 4 (4 GB) with a XIAO ESP32-C5 (2026-12-17). The **Heimdallr software** update from patch 0.20.0 to 0.20.1 succeeded. Timeline's **Refresh**, **Clear list** and **Show all** buttons worked as expected. |
| Earlier hardware tests | Firmware 0.7.1, bridge 0.18.2 and patch 0.19.0 on a Raspberry Pi 4 (4 GB, Ragnar `0ad279b`, PierreGode/Ragnar#1144) with a XIAO ESP32-C5, all installed with the Update buttons: the software from 0.16.1 / 0.17.1, the firmware from 0.7.0 (flashed from the Pi) and Ragnar from `299fd4c`, with the patch kept (2026-12-07). First tested on a clean install with patch 0.15.3 and Ragnar `456dd8d` (2026-12-04) |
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
5. **Tell it which networks are yours.** Reload Ragnar's web UI with **Ctrl+F5**, open **Ragnar Mesh → Heimdallr Nodes → Monitoring**, tick your networks and choose **Save monitoring**.

### Updating Heimdallr

[CHANGELOG.md](CHANGELOG.md) says which parts each release changes. Run these on the Pi, in order, and skip the parts the release doesn't change.

To see what's out of date, open **Ragnar Mesh → Heimdallr Nodes → Settings → Updates** (bridge 0.15.0 and patch 0.16.0 or newer). The bridge checks every 6 hours, and each card's **How to update** lists the commands below for the parts that need them. From the command line, `cd /opt/heimdallr/bridge && sudo python3 -m heimdallr_bridge --check-updates` does the same, even when the tab is gone.

With bridge 0.16.0 and patch 0.17.0 or newer, the software card's **Update** button runs steps 1 and 2 for you (or `sudo python3 -m heimdallr_bridge --update` in `/opt/heimdallr/bridge`). It checks everything before changing anything, runs `git pull` in the checkout you installed from, and puts the old version back if a step fails. It needs a git checkout of `main` with no local changes, and the applied patch's copy in `~/heimdallr-nodes.patch`, as the steps below leave it. Get to 0.16.0 / 0.17.0 by hand the first time. From bridge 0.16.1, the card says **Ready for one-click updates** after each check, or what's in the way.

With bridge 0.17.0 and patch 0.18.0 or newer, the firmware card's **Update** button does step 4 from the Pi (or `sudo python3 -m heimdallr_bridge --update-firmware`). It downloads the release's app image, checks its SHA-256 against release.json, keeps a copy of the sensor's current firmware, writes only the app (the sensor keeps its settings) and puts the old firmware back if the new one doesn't come up. Nothing is watched for the few minutes it takes, and the pause is logged as a finding. It needs esptool, which install.sh puts in `/opt/heimdallr/esptool` (internet once, Python 3.10 or newer); the card says **Ready for firmware updates from here** or what's missing.

1. **Get the release and update the bridge.** Your settings, trust list and history are kept.
   ```bash
   cd ~/heimdallr && git pull
   cd bridge && sudo bash install.sh
   ```
2. **Ragnar patch changed: swap it.** `~/heimdallr-nodes.patch` is the version applied now, and it's needed to undo it. Copy the new one in under a different name, then check that the old one undoes cleanly:
   ```bash
   cp ~/heimdallr/ragnar/heimdallr-nodes.patch ~/heimdallr-nodes-new.patch
   cd /home/ragnar/Ragnar
   git apply -R --check ~/heimdallr-nodes.patch      # prints nothing = OK to undo
   ```
   If that printed nothing, swap them:
   ```bash
   git apply -R ~/heimdallr-nodes.patch              # undo the old version
   git apply --check ~/heimdallr-nodes-new.patch     # no error: lines
   git apply ~/heimdallr-nodes-new.patch
   mv ~/heimdallr-nodes-new.patch ~/heimdallr-nodes.patch
   sudo systemctl restart ragnar
   ```
   If the check prints errors, stop. A failed `git apply` changes nothing. The file in your home folder probably doesn't match what's applied; see [ragnar/README.md](ragnar/README.md#upgrade-from-an-earlier-version-of-the-patch).
3. **Check the versions:**
   ```bash
   cd ~/heimdallr/bridge && python3 -m heimdallr_bridge --report
   ```
4. **Firmware changed:** press **Update** on the firmware card (bridge 0.17.0 or newer), or flash the XIAO again from a PC with the web flasher. Leave **Erase everything first** unticked so it keeps its settings. When you plug it back into the Pi, if the tab doesn't see it within a minute even though its light is blinking, unplug it, wait 5 seconds, plug it back in, then run `sudo systemctl restart heimdallr-bridge`. (Since bridge 0.13.3 the bridge resets a sensor it already knows by itself when it stops answering, for example after the Pi reboots; a sensor it has never talked to still needs the replug.)
5. **Reload the web UI** with **Ctrl+F5**, so Ragnar's page picks up the new patch files.

#### When updating the Ragnar service

With bridge 0.18.0 and patch 0.19.0 or newer, use **Update** on the Ragnar card in Heimdallr Nodes → Settings → Updates (or `sudo python3 -m heimdallr_bridge --update-ragnar` in `/opt/heimdallr/bridge`). It checks that the patch fits the new Ragnar before changing anything, then does the steps below for you, runs Ragnar's own post-update script and restarts Ragnar, and puts the old version back if Ragnar doesn't stay up. Ragnar's own Update button can drop the patch, and with it the Heimdallr tab, when Ragnar changed the lines the patch edits.

By hand: Ragnar's updater expects its own files unmodified, so take the patch off first, then put it back:

```bash
cd /home/ragnar/Ragnar
git apply -R ~/heimdallr-nodes.patch            # 1. undo the patch
```

2. In Ragnar's web UI, run the update and let the service restart.

```bash
git log --oneline -1                            # 3. the Ragnar version you're now on
git apply --check ~/heimdallr-nodes.patch       # 4. no error: lines
git apply ~/heimdallr-nodes.patch
sudo systemctl restart ragnar
```

If step 4 prints `error:` lines, the patch doesn't fit the new Ragnar yet. Leave it off: the bridge still sends findings to Watchtower. Check [the Ragnar compatibility run](ragnar/README.md#automatic-checks) or open an issue.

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
