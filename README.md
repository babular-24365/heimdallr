# Heimdallr

A passive 2.4/5 GHz Wi-Fi sensor kit for [Ragnar](https://github.com/PierreGode/Ragnar): deauth tracing, evil-twin alerts and PMF readiness. It runs on a Seeed XIAO ESP32-C5 and reports each deauth/disassoc frame's sender, target, reason code, PMF status and signal strength, so deauth alerts can be traced to a source instead of just counted.

| Part | Status |
|---|---|
| [firmware/](firmware/) | Sniffer firmware (0.3.0): deauth/disassoc frames, AP beacons, device joins; JSON lines over USB |
| [bridge/](bridge/) | Pi service that finds the sensor, names devices from Ragnar, writes Watchtower findings, learns your APs (evil-twin, clone and downgrade alerts), records PMF readiness and a per-device timeline; installer and systemd unit. |
| [ragnar/](ragnar/) | Prototype patch for Ragnar: a Heimdallr Nodes tab under Ragnar Mesh (findings, access points with trust, PMF readiness, device timeline, settings) and Ragnar AI integration (Explain, PMF rollout plan, chat tools, Dashboard and Wi-Fi Defense analyses). Under Ragnar's licence; see [ragnar/NOTICE.md](ragnar/NOTICE.md). |
| [docs/DESIGN.md](docs/DESIGN.md) | Design and Ragnar integration notes |
| [flasher/](flasher/) | Web flasher: install the firmware from Chrome or Edge, no ESP-IDF needed |
| [docs/TESTING.md](docs/TESTING.md) | Test plan for outside testers |
| [CHANGELOG.md](CHANGELOG.md) | What each version of the firmware, bridge and Ragnar patch brought |

To set up the build environment on Windows, install ESP-IDF v5.5.6 with Espressif's EIM, then dot-source `tools\idf-env.ps1` (see [firmware/README.md](firmware/README.md)).

Heimdallr only listens. Use it on networks you own or are authorized to monitor.

## Licence

Heimdallr's firmware, bridge and docs are under the [MIT licence](LICENSE). The Ragnar patch in [ragnar/](ragnar/) modifies Ragnar's own source, so it stays under [Ragnar's licence](https://github.com/PierreGode/Ragnar/blob/main/LICENSE) (non-commercial use, attribution kept); see [ragnar/NOTICE.md](ragnar/NOTICE.md). Ragnar is by Pierre Gode.
