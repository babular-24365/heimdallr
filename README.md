# Heimdallr

A passive Wi-Fi deauthentication and disassociation sensor for [Ragnar](https://github.com/PierreGode/Ragnar). It runs on a Seeed XIAO ESP32-C5 (2.4 + 5 GHz) and reports each frame's sender, target, reason code, PMF status and signal strength, so deauth alerts can be traced to a source instead of just counted.

| Part | Status |
|---|---|
| [firmware/](firmware/) | Phase 1: sniffer firmware, JSON lines over USB |
| [bridge/](bridge/) | Phase 2: Pi service that finds the sensor, names devices from Ragnar and writes Watchtower findings; installer and systemd unit. Running on the Ragnar Pi. |
| [ragnar/](ragnar/) | Prototype patch for Ragnar: a Heimdallr Nodes tab under Ragnar Mesh (status, findings, learned APs with trust, PMF readiness, settings). Earlier version applied and working on the Ragnar Pi. |
| [docs/DESIGN.md](docs/DESIGN.md) | Design and Ragnar integration notes |

To set up the build environment on Windows, install ESP-IDF v5.5.6 with Espressif's EIM, then dot-source `tools\idf-env.ps1` (see [firmware/README.md](firmware/README.md)).

Heimdallr only listens. Use it on networks you own or are authorized to monitor.
