# Heimdallr: design notes

A passive Wi-Fi deauthentication and disassociation sensor for Ragnar. A Seeed XIAO ESP32-C5 listens on 2.4 GHz and 5 GHz, reports each deauth/disassoc frame with its detail over USB, and a small bridge on the Ragnar Pi turns that into findings in Watchtower.

**Why it exists:** Ragnar's CYD node detects deauth floods but only reports a frame count. Tracing a source needs the sender address, BSSID, reason code, signal strength, channel, sequence number and PMF status. The CYD also only hears 2.4 GHz.

**Status:** design. Nothing built yet.

---

## 1. What we learned from Ragnar (PierreGode/Ragnar @ main, reviewed 2026-11-24)

### Watchtower
- Reads every `*.jsonl` in `/var/log/ragnar/` (`watchtower.py:232`, `:369-379`). The file name becomes the source name, so writing `/var/log/ragnar/heimdallr.jsonl` is enough for a new watcher to appear. A friendly UI label needs an entry in `DEFAULT_SOURCES` (`watchtower.py:67-228`).
- It tails from end of file, handles log rotation, and polls every 30 s by default.
- **Fields it reads** (`normalize()`, `watchtower.py:293-337`):
  - severity: `severity` (critical / high / medium / low / info)
  - time: `ts` (epoch or ISO-8601)
  - code: `codes[]`, `code` or `detector`
  - title: `summary`
  - `src` and `target`
  - `module`
- **Dedup key:** `source|codes|src|target`.
- **Paging:** findings at `high` or above go to Pushover, with a 300 s global cooldown.
- **Incident correlation** (`incident_engine.py:144-159`) recognises the code `deauth_flood` (category `wifi_dos`). It pulls MAC/IP entities from `src`, `target`, `station` and `bssid`. The CYD's `CYD-DEAUTH-FLOOD` code is not mapped, so its alerts never join an incident. **Heimdallr should use `detector: "deauth_flood"` and include `bssid`.**

### CYD path (what Heimdallr improves on)
- The CYD firmware counts deauth/disassoc frames but never reads their addresses, reason code or RSSI (`ragnar_cyd.ino:494-506`). The detail is on the radio and is discarded.
- It hops channels 1-13 at up to 120 ms per channel over about a 6 s report window, 2.4 GHz only.
- The alert fires when `deauths >= cyd_deauth_flood_threshold` in one window (`cyd_sensor.py:118-129`), with a code default of **15** (the doc says 8, which is stale). It re-alerts after 60 s.
- The CYD serial bridge is CYD-specific. It auto-detects CP210x / CH34x USB chips only. Heimdallr needs its own bridge.

### USB port conflict
- Ragnar's wardriving USB monitor treats Espressif USB devices (VID `303a`, "usb jtag") as a wardriving companion and opens them (`wardriving.py:3275-3276`). It skips ports registered in `serial_claims` (`wardriving.py:3330-3341`, `serial_claims.register(owner, provider)`).
- **Open question:** whether `serial_claims` works across processes or only inside the Ragnar process. If it's in-process only, a standalone bridge may need a small upstream change, or the port pinned and the companion auto-detect turned off.

### Forge packaging
- Ragnar's flashers use ESP Web Tools / esptool-js.
- The existing C5 node (`espnow_bridge_firmware/flasher/manifest-coordinator-c5.json`) uses:
  - `chipFamily: "ESP32-C5"`
  - a **single merged binary at offset 0x0**, built in CI (`build-rusense-flasher.yml:62-79`, `:137-151`)
  - merge layout: C5 bootloader at **0x2000**, partitions 0x8000, boot_app0 0xe000, app 0x10000
- The site publishes to GitHub Pages. Nothing in the repo references `ragnar.life/forge`, so how the Forge picks up new nodes is unconfirmed. Ask the maintainer.

### Ragnar conventions for watchers
- Each watcher has a doc, a `--self-test`, `tests/test_*.py` and a `scripts/<name>.service` systemd unit.
- Units run with DynamicUser and least-privilege capabilities.
- Config lives at `/etc/ragnar/<name>.json`, with an `<name>.example.json` in the repo.

### Licence
- Ragnar's `LICENSE` is a **custom dual licence**, not plain MIT:
  - **Part A:** MIT for the Bjorn-derived parts.
  - **Part B:** personal, educational and internal **non-commercial** use only; no sale; attribution and provenance markers must be kept.
- `CONTRIBUTING.md` still says MIT, which contradicts `LICENSE`.
- Implications for us:
  - Keep Heimdallr as **independent code** with its own licence. Don't copy Ragnar source into this repository.
  - Anything contributed upstream to Ragnar falls under Ragnar's licence.
  - Confirm with the owner that their internal use fits Part B.

---

## 2. Architecture

```
XIAO ESP32-C5 ──USB (JSON lines)──▶ heimdallr-bridge (Pi) ──▶ /var/log/ragnar/heimdallr.jsonl ──▶ Watchtower
  sniffs mgmt frames                 enriches + scores       └▶ /var/lib/heimdallr/frames.jsonl (raw, not watched)
```

The raw per-frame log must live **outside** `/var/log/ragnar/`, because Watchtower ingests every `.jsonl` there. Only scored findings go into the watched file.

## 3. Firmware (ESP-IDF, XIAO ESP32-C5)

- **Toolchain:** ESP-IDF 5.5 or newer. Confirm that promiscuous mode works on 5 GHz with the chosen release.
- **Capture:**
  - promiscuous mode, management frames only
  - deauth (subtype 0x0C) and disassoc (0x0A)
  - also beacons from configured "own" BSSIDs, to build the spoof-detection baseline
  - association requests, to learn each client's PMF capability (`RSN capabilities: MFPC/MFPR`)
- **Fields per frame:**
  - addr1 (dst), addr2 (src), addr3 (BSSID)
  - sequence number
  - reason code (plain only when not protected)
  - protected-frame bit
  - RSSI and channel
- **Channels:** a configurable list across 2.4 and 5 GHz, with configurable dwell. The default is to lock to the user's own AP channels, which gives the best capture rate.
- **Robustness:**
  - The sniffer callback only enqueues. A separate task formats output.
  - Identical frames are aggregated per second, with a `count` field.
  - Heartbeat every 30 s.
- **Serial protocol:** newline-delimited JSON over native USB-Serial-JTAG.
  - On boot: `{"t":"hello","fw":"heimdallr","ver":"x.y.z","chip":"esp32c5","node":"<id>"}`
  - Frames: `{"t":"df", ...}`. Beacon baseline: `{"t":"bb", ...}`. Heartbeat: `{"t":"hb", ...}`.
  - Commands in (`{"cmd":"cfg", ...}`) set the channel list, dwell and node ID. Settings are stored in NVS.
- **Identification:** the USB-Serial-JTAG product string is fixed by the chip, so the bridge identifies Heimdallr by its `hello` line, not by USB descriptors.

Example frame line:
```json
{"t":"df","sub":"deauth","src":"aa:bb:cc:11:22:33","dst":"ff:ff:ff:ff:ff:ff","bssid":"aa:bb:cc:11:22:33","reason":7,"prot":false,"rssi":-61,"ch":36,"seq":1834,"count":1,"up_ms":5123344}
```

## 4. Bridge (Python, on the Ragnar Pi)

- Uses pyserial. Finds the port by `/dev/serial/by-id/*303a*` plus the `hello` handshake, or a pinned port from config.
- **Config:** `/etc/ragnar/heimdallr.json`, holding:
  - port
  - own BSSIDs mapped to friendly AP names (local only, never committed)
  - thresholds
  - channel plan pushed to the node
- Writes all frames to `/var/lib/heimdallr/frames.jsonl`, with rotation.
- **Scoring:** writes findings to `/var/log/ragnar/heimdallr.jsonl` in Watchtower's schema:

| Severity | Rule |
|---|---|
| info, not written to Watchtower | Normal roaming teardown: own BSSID, reason 3/4/8, low rate |
| medium | Deauth rate from one source above the learned baseline |
| high | Broadcast deauth, or a flood over the threshold (`detector: "deauth_flood"`) |
| critical | Likely spoof: an unprotected deauth "from" an own BSSID to a client known to use PMF; or RSSI more than about 15 dB off that BSSID's beacon baseline; or a sequence-number discontinuity |

Example finding:
```json
{"ts":1795876659,"severity":"high","detector":"deauth_flood","summary":"Broadcast deauth flood from aa:bb:cc:11:22:33 on ch 36 (142 frames/10 s)","src":"aa:bb:cc:11:22:33","target":"ff:ff:ff:ff:ff:ff","bssid":"aa:bb:cc:11:22:33","module":"heimdallr:c5-lobby","rssi":-61,"ch":36,"reasons":{"7":142}}
```

- **Deployment:** a `heimdallr-bridge.service` systemd unit, following Ragnar's conventions (DynamicUser, `dialout` group for the serial port, no extra capabilities).
- **Load on the Pi:** a few text lines per event, which is negligible.

## 5. Forge distribution
- GitHub Actions builds the firmware and merges it into one binary (bootloader at 0x2000 for C5) with `SHA256SUMS`.
- Publish an ESP Web Tools manifest (`chipFamily: "ESP32-C5"`, single part at 0x0), modelled on `manifest-coordinator-c5.json`.
- Later: 2.4 GHz-only builds for the XIAO ESP32-S3 and C6.
- Open an issue on PierreGode/Ragnar describing the node and asking how Forge listings are added, before opening any pull request.

## 6. Phases
1. **Prototype:** firmware printing `df` lines. Validate against known roaming traffic.
2. **Integrate:** bridge, Watchtower findings, systemd unit, self-test.
3. **Expand:** PMF and beacon-baseline spoof scoring; several nodes across the Ragnar Mesh.
4. **Share:** CI builds, web-flasher manifest, docs, upstream conversation.

## 7. Open questions
- Does `serial_claims` work across processes?
- Does the ESP-IDF version we pick support promiscuous mode on 5 GHz on the C5?
- How does `ragnar.life/forge` source its listings?
- Which licence for this repository (MIT suggested)? Also confirm the owner's use against Ragnar's Part B terms.
