# Heimdallr: design notes

A passive Wi-Fi deauthentication and disassociation sensor for Ragnar. A Seeed XIAO ESP32-C5 listens on 2.4 GHz and 5 GHz, reports each deauth/disassoc frame with its detail over USB, and a small bridge on the Ragnar Pi turns that into findings in Watchtower.

**Why it exists:** Ragnar's CYD node detects deauth floods but only reports a frame count. Tracing a source needs the sender address, BSSID, reason code, signal strength, channel, sequence number and PMF status. The CYD also only hears 2.4 GHz.

**Status:** Phase 1 firmware done and tested on hardware. Phase 2 bridge service installed and running on the Ragnar Pi (2026-11-25): finds the sensor by itself, names devices from Ragnar's active network, recovers from unplug/replug, and runs alongside the CYD without interference. See section 8 for the Phase 2 decisions.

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
  - The owner's use: checked against Part B, no conflict found (2026-11-25).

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
- ~~Which licence for this repository?~~ MIT, copyright babular-24365 (2026-11-25). The Ragnar patch stays under Ragnar's licence; `ragnar/NOTICE.md` says so.
- Does Ragnar's wardriving monitor leave a port alone when another process holds it? Untested. Our deployment never runs wardriving and Heimdallr at the same time, so it's deferred; it matters for other users before a Forge release.

## 8. Phase 2 decisions (2026-11-25)

Goals: useful as a drop-in for any Ragnar user, ready to integrate into Ragnar later, and adjustable beyond attack alerts.

- **The node reports everything; the Pi decides.** Profiles and thresholds live in the bridge config, so changing them never needs a reflash, and a Ragnar settings page can drive them later.
- **Profiles:** `alert` (broadcast deauths, floods), `troubleshoot` (adds every disconnect as `info`, with names and plain-English reasons), `off`. Plus `watch`/`ignore` lists. Join and roaming frames (association/reassociation) for full roaming diagnosis are a later firmware addition.
- **AP handshake floods are `medium`:** a flood whose sender is the BSSID and whose reasons are all handshake/authentication ones (2, 15, 16, 17, 23) is reported as `deauth_ap_handshake` at `medium`, so it doesn't page. Seen on our network: an AP repeatedly removing two devices with reason 15. Any other or hidden reason restores `high`. Configurable, since reason codes can be faked.
- **Stale-session floods from your own APs are `medium` (bridge 0.11.0):** found in the office test of 2026-12-01: at arrival and after lunch, the owner's APs sent up to 60 deauths in 10 s with reason 6 ("class 2 frame from a nonauthenticated station") to devices that woke up or came back in range after being dropped as idle, and each one was a HIGH flood. Explain's signal check put the frames at the AP's own beacon signal. Now `deauth_ap_stale` at `medium`, only when every frame in the window is from a trusted radio of yours, sent as the AP, with reason 6 or 7, within the signal check's "close" margin of the AP's beacons. A forger would have to fake the reason and sit where the AP's signal matches; anything else in the window restores `high`. The summary asks the owner to check the AP's own log.
- **Stale-session floods judged as a burst (bridge 0.12.0):** the end of the office's morning break on 2026-12-01 still gave a `high` channel flood (137 frames, 4 senders). A diagnosis of the frame log showed: 72 and 103 frames from two APs 6 to 8 dB off their beacons (dev 1, so a 5 dB margin) as people walked between AP and sensor; reason 2 and 15 frames from a third; 6 PMF-protected frames; a device's protected logoff; and 55 reason-7 frames from a printer's Wi-Fi Direct radio, not trusted. Now each frame may be up to 10 dB off as long as at least half the burst (by frames) is within the close margin, so a transmitter elsewhere, which shifts every frame, still fails. Reason 2 and the handshake reasons fit from your AP; protected frames from your AP or a device logging off it fit because devices drop forged ones.
- **Neighbours' stale sessions and channel bleed (bridge 0.13.1):** the office's morning on 2026-12-02 gave two `high` floods made almost entirely of the owner's APs' stale-session deauths. At 08:33 (ch 6) 46 of 659 frames came from a neighbour's printer (Wi-Fi Direct, -91 dBm) clearing its own stale sessions; at 10:33 (ch 11) one frame of 508 was the owner's ch-6 AP heard on ch 11, 30 dB below its beacons. Both were found with `--why`. Now a frame sent as an AP the sensor has heard beaconing but that isn't the owner's fits by the same reason and signal test against its own beacons (an "n:" fit); a window of such frames alongside the owner's stays `medium`, and on its own is `low` `deauth_neighbour_stale`. Such a deauth can only disconnect that AP's own clients. Radios broadcasting one of the owner's networks untrusted, or marked not theirs, are never neighbours. A frame from a known AP heard on another 2.4 GHz channel (at most 5 away), weaker than its beacons and beyond `ap_stale_max_db`, is "bleed": left out of the window, which still needs at least one judged frame. Bleed is only used for frames that would otherwise fail on signal alone. The firmware's beacon baseline may include such bled beacons (it samples every beacon it hears, whatever channel it was tuned to); a later firmware could sample only on the beacon's own channel.
- **Zero-config by default:** the sensor is found by the `hello` handshake on Espressif USB ports, Ragnar's folder is detected by the installer, and the config file is optional.
- **Bridge implementation changes from section 4:**
  - Standard library only. On Linux the port is driven with `termios`, not pyserial, so nothing needs installing; pyserial is only used off Linux for development.
  - Runs as root rather than DynamicUser: it must see which processes hold a serial port (`/proc/*/fd`, same user as Ragnar), read Ragnar's data and write into `/var/log/ragnar`. The unit is otherwise locked down (`ProtectSystem=strict`, write access only to `/var/log/ragnar`, `/var/lib/heimdallr` and Ragnar's `data/networks`). That last one is needed because opening a WAL database, even read-only, makes SQLite create a `-shm` file when Ragnar hasn't left one; found on the Pi, where the first install couldn't open the active network's database. Running as root, SQLite gives that file the database's owner, so Ragnar is unaffected.
  - Starts and stops with `ragnar.service` (`PartOf`, `WantedBy`), and reconnects by rescanning rather than through udev.
  - Frame times come from the node's uptime, synced at the `hello` handshake, so buffered frames keep their real time and thresholds stay accurate.
- **Coexisting with the CYD:** ports already open in another process are skipped; held ports are locked (`flock`, `TIOCEXCL`). The CYD's CP210x/CH34x chip and the XIAO's native USB never overlap.
- **AP names for everyone (built):** firmware 0.2.0 parses beacons and probe responses and reports each AP radio (BSSID, SSID, channel, security, PMF) when first heard, on change, every 10 minutes, and on `{"cmd":"aps"}`. A per-BSSID 5 s limit in the capture callback keeps the load negligible. The bridge saves them in `/var/lib/heimdallr/aps.json` and names BSSIDs `"<SSID> AP (<band>, ch N)"`, adding the Ragnar device with the same first five bytes when there is one. `known` config entries still win. PMF from beacons is the groundwork for Phase 3 spoof scoring.
- **The Mesh list (changed, 2026-11-25):** instead of reporting through the CYD endpoint, Heimdallr gets its own **Heimdallr Nodes** tab under Ragnar Mesh. A prototype patch (`ragnar/heimdallr-nodes.patch`, made against Ragnar `08b5c7d2`, re-checked on `b983b12` on 2026-11-25, moved to `6d60234` on 2026-11-26) adds a read-only `GET /api/heimdallr/nodes` that reads the bridge's status, AP and findings files, and the tab that shows them. No tokens, and no change to the CYD. This is the version to propose upstream.
- **Watchtower pickup (fixed):** Watchtower skips a file's existing contents the first time it sees it, so a findings file created by its first finding lost that finding, and high findings were missing from Watchtower and the Dashboard. The bridge now creates the file at start. `--test-finding` writes one medium finding to check the whole path. The patch also gives Heimdallr a label in Watchtower's `DEFAULT_SOURCES`.
- **PMF readiness (built):** firmware 0.3.0 reports each device's association/reassociation request (its RSN capabilities: PMF none, capable, required), at most once per device every 10 s. The bridge keeps them in `clients.json`, named from Ragnar. A device is `ready`, `at_risk` (WPA2/3 without PMF), `unknown` (joined an AP with PMF off, where some devices don't offer it) or `not_applicable` (open/WPA). The Ragnar tab gained bubble sub-tabs (Findings, Access Points, PMF Readiness) and an always-visible at-a-glance card.
- **Your own networks and settings in the tab (built):** `own_ssids` marks your networks. Radios broadcasting them are trusted when the network is added and for a 15-minute learning window; afterwards a radio sharing a trusted radio's first five address bytes is trusted automatically (low finding), and anything else is a high `evil_twin` finding. Trust/Untrust overrides. Optional `focus_own_channels` pushes your channels to the sensor and restores its list when turned off; `focus_sweep` (default on, firmware 0.5.0) has it visit one channel outside the list every 10 s, so focus never makes an impersonator on another channel invisible. Ragnar's Settings section writes `/etc/ragnar/heimdallr.json` through `POST /api/heimdallr/settings`; the bridge watches the file and applies changes live. No firmware change.
- **Spoofs of your own APs from settings changes (built, no firmware change):** the sensor already re-reports a radio when its channel, security or PMF changes, and its 5 s per-BSSID sampling means a cloned address shows as the settings flipping back and forth. For trusted radios of your networks the bridge raises `own_ap_clone` (high) when a radio returns to settings it had within 10 minutes, `own_ap_downgrade` (high) for weaker security or PMF, and `own_ap_settings` (low) for other security/PMF changes. Channel-only changes are ignored unless they flip back. Evil-twin findings now compare PMF as well as security. A clone with identical settings on the same channel needs the signal baseline (next firmware update).
- **Device timeline (built, no firmware change):** joins and roams from `sta` reports and unicast deauth/disassoc frames (`df`) between a device and an AP become per-device events (`join`, `roam` with `from`, `kicked`, `left`) in `timeline.json`, merged within a minute. Broadcast deauths stay with the alert rules. Ragnar's Timeline section loads it from its own endpoint (`GET /api/heimdallr/timeline`), so the 15 s status poll stays small.
- **Ragnar's AI (built, Ragnar patch only):** follows Ragnar's own AI pattern so it works with OpenAI or a self-hosted model (Ollama etc.). An **Explain** button on each finding and **Explain with AI** on a device's timeline call `analyze_heimdallr()` with evidence from `heimdallr_view.ai_context()`: the finding, the APs involved (security, PMF, whether they're yours), the affected devices' timelines around it, PMF readiness and related findings. The chat assistant gains two read-only tools, `get_heimdallr` and `get_heimdallr_device`, plus `docs/heimdallr.md` for its documentation search. MAC addresses are shortened to their last three bytes before reaching any model. The AI only explains; Heimdallr's rules still decide severity and alerts. Buttons only show when Ragnar's AI is on. Tested on a Pi with Ollama (qwen2.5 3B, GPU): chat worked first time; Explain timed out at Ragnar's 20 s when queued behind other AI requests, so it got its own 90 s with no retry and asks for about 200 words. Ragnar later raised its own timeout to 180 s with one retry (`9675d5c`, 2026-11-26), so from patch 0.6.0 on `6d60234` Heimdallr uses Ragnar's and the per-call override is gone. A 3B model then answered but misread the evidence (invented a reason code's meaning, called the owner's own AP an attacker, copied the escaped ellipsis in shortened MACs), so the context now leads with `key_facts`: plain sentences worked out in code (who sent the frames and whether that radio is yours or the same AP as one of yours, reason codes with their meanings, PMF on that network, how many affected devices rejoined within 10 minutes). Reason codes always carry their meaning, and MACs are written `xx:xx:xx:` plus the last three bytes. On the real hidden-network flood the facts first called the sender a stranger: that AP builds an extra network's BSSID by setting the locally administered bit and changing the fourth byte (e.g. `0c:11:22:30:44:55` -> `0e:11:22:10:44:55`), which the five-byte family rule misses. The AI facts add a looser "very likely the same AP" tier (bytes 2, 3, 5, 6 equal, first byte equal apart from that bit); the bridge's automatic trust keeps the strict rule, since a looser one would make an impersonator easier to trust. With the right facts the 3B model still leaned "attack", and fairly so: without PMF a forger can use the AP's address. The facts now add a **signal check**, the deauths' RSSI against the AP's own beacon RSSI from `aps.json` (within 6 dB: consistent with the AP; 12 dB or more: a different transmitter; between: inconclusive). It's a rough, single-sample version of the firmware signal-baseline item, and the prompt tells the model to follow it, or to say the verdict is open and name what would settle it.
- **PMF rollout plan (built, Ragnar patch only):** **Plan with AI** in PMF Readiness sends one network's evidence (`heimdallr_view.pmf_plan_context()`) to `analyze_pmf_plan()`: its radios and their PMF settings, the devices that would lose Wi-Fi and the unknown ones, and key facts worked out in code (counts, how many days the sensor has watched, PMF off on some radios means "optional first", private-address devices, and that rarely-reconnecting devices may be missing until an off-hours AP restart). The answer covers Readiness, Blockers, Rollout steps and Watch-outs in about 250 words. Device names lose any IP address and Ragnar scan details before reaching the model (also applied to Explain).
- **Naming unidentified devices (built, Ragnar patch only):** tested on a real network, the plan's one at-risk unnamed device was a printer that Ragnar's scans had never found, so it couldn't be named in Asset Inventory either. PMF Readiness and Timeline now show an ⓘ hint on unnamed devices (unidentified vs private address) and a **Name** button that writes the bridge config's `known` (applied live). The tab reads `known` directly, so the name shows at once instead of at the device's next join; Ragnar's exact match still wins, as in the bridge. The wording never reassures on its own: an unnamed device is fine once identified and "possibly unauthorized" until then (a false positive beats an ignored threat). The AI gets the same as a per-device `note` and a key fact, and the PMF plan prompt now rules out guessing what an unnamed device is, lists all options per blocker (including wired), makes step 1 the first change, and draws Watch-outs from the key facts. Tried on the Pi with the printer named, the 3B model still called the network "ready" with 2 devices at risk, required PMF in step 1 and "reverted" it in step 5, and listed one of the network's own AP radios as a third blocker. So the verdict is now the first key fact (not ready / not confirmed / ready / already done), the steps come as a `rollout_order` list worked out in code, and the radios are under `access_points` with a fact saying they are never devices (patch 0.6.1). The next run got the verdict, blockers and order right, but wrote a bullet for the empty unknown list, quoted field names (`would_lose_wifi`) and blended the watch-outs; 0.6.2 leaves empty lists out, keeps field names out of the sentences it hands the model, and lists the watch-outs in code as well. With those, the 3B model still wrote "ready to require PMF, but it would cut off 2 devices"; from 0.6.3 Heimdallr writes the Readiness line itself (`pmf_plan_context()['readiness']`) and `analyze_pmf_plan()` puts it above the model's Blockers, Rollout steps and Watch-outs. Without the Readiness example at the top of the prompt the model dropped the "**Section** —" style for `###` headings and nested lists (Ragnar's formatter renders neither) and listed AP radios as steps, so 0.6.4 pins the format in the system prompt and the panel turns `#` headings into section titles. On a network with nothing at risk the model still filled Blockers, with a ready device from the examples and a device whose only name was its IP (stripped to "unnamed", so it was called possibly unauthorized). 0.6.5 writes "Blockers — None" itself when nothing blocks, drops the ready examples, and labels IP-only names "known to Ragnar by IP only". The model then merged the two blockers into one bullet and added "other unknown devices", so from 0.6.6 Heimdallr writes Blockers every time (`pmf_plan_context()['blockers']`). The rule for the plan: Heimdallr writes the facts (Readiness, Blockers), the AI writes the wording (Rollout steps, Watch-outs, both from lists worked out in code).
- **Staying compatible with Ragnar (0.7.0, 2026-11-27):** Ragnar bumps the `ragnar_modern.js?v=` cache version in `index_modern.html` with almost every script change, and the patch bumped the same line, so it stopped applying on 2026-11-26 and again on 2026-11-27. The page script now lives in `web/scripts/heimdallr.js` with its own deferred tag inside the patch's own tab block, and `ragnar_modern.js` keeps three small hooks (the Mesh view one guarded, since the deferred script loads later). A test fails if the patch ever changes Ragnar's cache version again.
- **Broadcast deauths by size (0.7.1):** a power-cycled AP's single broadcast deauth got a right, benign Explain, but one bullet called it "a classic attack pattern": that came from Heimdallr's own key fact, written for every broadcast finding. The fact now depends on the frame count (up to 3: routine AP behaviour; more: a flood). Heimdallr can't see an AP's power being cut; detecting AP restarts from beacon gaps would turn "consistent with a restart" into a fact (an idea for later).
- **Heimdallr in the Dashboard AI (built, Ragnar patch only):** rather than a new card, which would add another request to every Insights run and queue up a self-hosted model, the existing *Passive Monitoring & Wi-Fi Defense* card's posture data gains a compact `heimdallr` block (`heimdallr_view.posture_summary()`): sensor state, the last 24 hours of findings by severity and detector, the top three with their key facts, untrusted radios using your network names, and PMF readiness of your networks. The posture prompt adds a **Wi-Fi sensor** section only when the block is present; without Heimdallr the card is unchanged.
- **Heimdallr in the Wi-Fi Defense AI (built, Ragnar patch only):** Analyze with AI on the Wi-Fi Defense page gets the same compact Heimdallr block alongside the WIDS / airtime / isolation capture, under the name "Heimdallr Wi-Fi sensor". The prompt adds a **Heimdallr sensor** section: whether its findings match the capture (Heimdallr's MACs are shortened, so the model matches BSSIDs by their last three bytes), which senders are the owner's APs, untrusted radios and PMF readiness. Longer timeout only when present; without Heimdallr the analysis is byte-for-byte unchanged.
- **CI (2026-11-26):** GitHub Actions run the bridge tests on Python 3.11 and 3.13 on every push, and a daily **Ragnar compatibility** job applies the patch to the newest Ragnar and runs Ragnar's chat tests plus `ragnar/tests/test_patch.py` (the former scratch AI checks, now committed). Its first local run caught Ragnar device names with IPs leaking through the chat tools' PMF list. Auto-refreshing the patch as a pull request when upstream changes nearby lines is a possible next step; real conflicts would open an issue instead.
- **Earlier idea, not used:** Ragnar's Mesh → CYD Nodes list is fed by `POST /api/cyd/ingest` with a device token, so the bridge can appear there without changing Ragnar. That endpoint also runs the CYD deauth-flood check on the reported count, so the bridge reports `deauths: 0` and keeps its detail in Watchtower. The proper version, a general sensor-node type, is for our test copy of Ragnar and a proposal upstream.
- **Integration path:** prototype Ragnar-side changes in a local clone of Ragnar first; a public fork and a proposal to the maintainer come once there's a working proof of concept.
- **The "element" device (resolved 2026-11-27):** the hidden network named after a Ragnar device called `element-<hex>` comes from the owner's own AP (that hostname is the AP's). Power-cycling showed the owner's APs make extra networks' addresses by setting the locally administered bit and changing the fourth byte, and the UniFi controller doesn't list those addresses. So the AI's "very likely the same AP" tier was right, and the strict five-byte rule the bridge uses for automatic trust misses them: an extra network of the owner's own AP raised evil-twin alerts until trusted by hand. Automatic trust stays strict (an impersonator can choose any address); patch 0.7.2 instead hints in Access Points that such a radio "looks like another network of your AP", and labels hidden ones "your AP's hidden network". After Start fresh showed the full picture, the owner's UniFi APs turned out to use a second pattern as well: the **first byte** changed and the last five bytes equal (e.g. `0a:11:22:33:44:55` → `86:11:22:33:44:55`), plus named networks (`element-<hex>`) that still broadcast with Mesh Connect off. From 0.9.1 `_likely_sibling` accepts either pattern (with the locally administered bit set on one address), Access Points labels such named networks "a network of your AP", and the AI facts use the same rule.

## 9. AP restart detection (designed and built 2026-11-27: firmware 0.4.0, bridge 0.8.0, patch 0.10.0)

**Why.** Explain on a power-cycled AP's broadcast deauth could only say "consistent with a restart"; Heimdallr can't see power being cut. If the sensor notices an AP stop beaconing and come back, that becomes a fact ("your AP restarted 40 s before this finding"), and a small model can state the cause with confidence.

**What the firmware does today.** `ap.c` keeps a table of up to 128 radios with `last_ms` (last time heard), but prints an `ap` line only when a radio is new, changes name, channel or security, or every 10 minutes as a refresh. The callback passes each BSSID on at most every 5 s. So the bridge can't see a gap shorter than 10 minutes: **this needs firmware**.

**Firmware (fits with the signal-baseline work).**
- The hopper counts dwells per channel (`visits[ch]`, bumped after each dwell). A table entry remembers `visits[ch]` when last heard.
- A radio is **gone** when it hasn't been heard for `GONE_MS` (20 s) *and* the sensor has dwelt on its channel at least `MIN_VISITS` (6) times since. Beacons come every ~102 ms, so six full dwells (250 ms each by default) without one means the radio really stopped. A radio whose channel isn't being listened to (channel focus elsewhere) is never declared gone: unknown, not down.
- Print once: `{"t":"ap","why":"gone","bssid":…,"ch":…,"silent_ms":…}`. When it's heard again: `why":"back"` with `down_ms`.
- Cost: a small array and two fields per entry; no extra radio time.

**Bridge.**
- Only for **your own** radios (trusted); neighbours flap at the edge of range and aren't the point. Weak radios (below about −85 dBm) are skipped too.
- `aps.json` keeps the last few `restarts` per radio: `{down_ts, up_ts}`; the Timeline shows them under the AP.
- When several radios of one physical AP go and come back together, it's one restart of that AP.
- **Findings (prefer a false positive):** an own AP silent for more than a few minutes is a `low` finding ("Your AP … stopped broadcasting"). If *every* radio heard on one channel goes silent at once while other channels are fine, that's a `medium` "possible jamming or interference on ch N".
- **Explain / posture:** a key fact when the finding's sender restarted within a few minutes of it ("this AP stopped beaconing at 10:45:58 for 74 s, likely a restart or power loss"), and "restarts in the last 24 h" in the Dashboard block.

**Evidence from a real restart (2026-11-27).** Power-cycling the owner's APs one by one produced, within about a minute: three `medium` single-frame broadcast deauths (reason 2) from the APs themselves, a `high` deauth flood from a client to the restarting AP (39 frames in 10 s: the client giving up on an AP that vanished), two `high` `own_ap_downgrade` findings and a `high` `own_ap_clone` on the same radios. While booting, an AP briefly beacons with different security/PMF before its configuration is applied, which reads as a downgrade and then as two transmitters. All of them are false positives caused by the restart. So restart detection should also annotate findings on a radio within a minute or two of its `back`: "happened while this AP was restarting (it came back N s earlier); APs advertise default settings while booting". Following the false-positive-over-missed-threat rule, they stay findings, but the Explain facts and the summary say so, and a clone/downgrade that persists after the boot window still alerts normally.

**Edge cases to test.** An AP moving channel (auto-channel/DFS) is heard on the new channel and reported as `changed`, not gone, if the new channel is in the hop list; if it isn't, it reads as gone (acceptable: it did leave) until the slow sweep hears it on its new channel, and channel focus then follows it. The sensor's own restart starts a fresh table, so nothing is reported. Test by power-cycling one AP with channel focus on and off.

## 10. Clearing what Heimdallr remembers (2026-11-27)

**Built (bridge 0.6.0, patch 0.8.0): Forget old radios.** Asked for after switching off UniFi's Mesh Connect, whose hidden networks then stay in the AP list for 30 days. The tab can't edit the bridge's files (the bridge holds them in memory), so it writes a one-time `forget_request` `{older_than_s, at}` into the config, which the bridge already reloads live. The cutoff is `at - older_than_s`, fixed at the click, so applying it again (after a restart, or on the next config change) can't remove anything heard since. At least 10 minutes, because the node re-reports a radio it still hears only every 10 minutes. Learned trust is kept: forgetting a radio of yours that was merely quiet must not turn it into an evil twin when it's heard again.

**Built (bridge 0.7.0, patch 0.9.0): Start fresh.** Asked for after Forget old radios left the mesh radios in place (they were still being reported). It works with today's firmware: the node re-reports every radio it still hears within 10 minutes, inside the reopened 15-minute learning window, and never re-reports one that has gone. The request is carried out once: the bridge keeps the last `at` in the trust file. A **Last heard** column shows which radios are still on air. **Still planned with the next firmware** (makes the refill immediate): have the node report its whole AP table with how long ago each radio was heard (an `age_ms` in `aps` dump lines, which restart detection needs too), so the list refills at once without bringing back radios that have gone.

**As built (2026-11-27).** Firmware 0.4.0 adds `age_ms`, a beacon signal baseline (`rssi_avg`, `rssi_dev`, `rssi_n`: running average and mean absolute deviation, weight 1/8 per sample, beacons only) and `gone` / `back` (with `down_ms`) to `ap` lines, and `dump_gone` to table dumps. The hopper reports listening time per channel (`hd_ap_listened`), which "gone" requires. On the bench the first version (20 s silent, 1.5 s listened, -85 dBm) reported Wi-Fi Direct printers at the edge of range gone and back every minute; the final rule is 3 s listened, -80 dBm, at least 3 beacons, and no `DIRECT-` groups: zero false reports in 6.5 minutes, and a real AP power cycle caught on both of its radios. Bridge 0.8.0 keeps `gone_since` and `restarts` in `aps.json`, ignores gone radios when checking, notes a restart on findings within 3 minutes (same physical AP by the five-byte rule), and asks for a table dump on Start fresh. Patch 0.10.0 shows it in Access Points and gives Explain a Restart check and a baseline-based signal check (close: within max(4, 2 x dev + 3) dB; different transmitter: at least max(12, 3 x dev + 6) dB off).


## 11. Network report card and more attack detectors (designed and built 2026-11-29: firmware 0.5.0, bridge 0.9.0, patch 0.12.0; released 2026-11-30 together with section 12, after a daytime hardware test)

**Why.** Heimdallr already hears every beacon around it, but only reads the security type and PMF from them. The same beacons say whether WPS is on, whether old TKIP encryption is still allowed and whether fast roaming is on: the first things a Wi-Fi security assessment checks. And deauth is only one way to attack Wi-Fi: rogue-AP tools answer for any network name a device asks for (Karma), flood the air with fake networks, fake a channel switch to pull devices off an AP, or flood an AP with join requests. All of it can be seen by listening, so Heimdallr stays passive.

Two parts, no new tab: a **report card** at the top of Access Points, with badges on each radio, and **four new detectors** in Findings. They ship together with the slow sweep for channel focus (firmware 0.5.0, bridge 0.9.0, patch 0.12.0), so testers reflash once. A third idea, listing the network names devices ask for, was dropped: it's privacy-heavy for what it adds.

### 11.1 What each radio advertises (firmware)

New fields on `ap` lines, read from beacons and probe responses:

| Field | Read from | Values |
|---|---|---|
| `wps` | WPS element (vendor 00-50-F2, type 4) | 0 off, 1 on, 2 on and currently accepting a device (Selected Registrar) |
| `wps_locked` | WPS AP Setup Locked attribute | true when the AP has locked PIN entry, for example after failed attempts |
| `tkip` | RSN or WPA element: pairwise or group cipher TKIP (00-0F-AC:2) | true / absent |
| `ft` | RSN AKM 3, 4 or 9 (802.11r fast roaming) | true / absent |

`wps`, `tkip` and `ft` count as a settings change (`why":"changed"`), like security and PMF today, so the bridge's change check sees them. `wps` going between 1 and 2 doesn't: that's someone pressing the WPS button, not a settings change. Cost: a few bytes per table entry and a little more parsing; no extra radio time.

### 11.2 Grading

Per radio, from the worst thing it advertises:

| Grade | When |
|---|---|
| **weak** | Open (not Enhanced Open), WEP, WPA1, TKIP allowed, or WPS on |
| **fair** | WPA2/WPA3 transition mode, or WPA2-Personal with PMF off |
| **good** | WPA2-Personal with PMF on, Enterprise with PMF not required, or Enhanced Open (OWE) |
| **strong** | WPA3 (SAE) or Enterprise with PMF required |

- **A network's grade is its worst radio's.** One forgotten AP with WPS on makes the whole network weak, which is exactly what the card is there to catch.
- **Inconsistent radios** are called out on the card ("1 of 4 radios differs: WPS on"), even when the grade doesn't change.
- **Informational, no grade change:** hidden network ("hiding the name adds no security; devices ask for it by name wherever they go"), fast roaming (802.11r), and `wps_locked`.
- **What the grade can't see:** the password's strength, or which login method an Enterprise network uses. The card says so in its footnote, so "strong" isn't read as "nothing to check".
- **Only your networks are graded.** Neighbours' radios get the badges in the list, but no card row.
- Grading is done in the tab from `aps.json`, like trust is today, so changing the rules needs only a patch update.

**Changes to your networks become findings, not just a worse grade.** `own_ap_downgrade` today fires on weaker security or PMF; it is extended to WPS turned on and TKIP turned on, with the same restart notes. A static weakness that was always there is shown on the card, not alerted on every hour.

### 11.3 The report card (Access Points)

Above the radio list, one line per network of yours:

```
Your networks                                       Grade
Office WiFi   4 radios   WPA2/WPA3 transition       fair      [show radios]
Guest         2 radios   WPA2 · WPS on (1 radio)    weak      [show radios]
Lab           1 radio    WPA3 · PMF required        strong    [show radios]
```

- **Show radios** filters the list below to that network, scrolls to it, and lists the radios causing the grade first.
- Each issue has a hover text with why it matters and the fix (table below).
- **Explain with AI** (when the AI integration is on) writes a short assessment of all your networks: what to fix, in priority order. Same verified-facts approach as Explain on a finding.
- The Dashboard's Wi-Fi sensor block gets one line per network with its grade, and the chat tool can answer "how secure is my Wi-Fi?".

Badge wording:

| Badge | Hover text |
|---|---|
| Open | Anyone nearby can join, and traffic isn't encrypted. Use WPA2 or WPA3, or Enhanced Open (OWE) for a guest network. |
| WEP / WPA1 | Broken encryption: can be cracked in minutes. Change to WPA2 or WPA3. |
| TKIP | Old encryption still allowed for devices that ask for it. Allow AES (CCMP) only. |
| WPS on | Its PIN can often be guessed, which gives away the Wi-Fi password. Turn WPS off on this AP. |
| WPS active | Someone pressed the WPS button: for about two minutes, any device can join. If nobody here did, find out who. |
| Transition | Accepts both WPA2 and WPA3, so an attacker can push devices down to WPA2. Needed while older devices remain; PMF Readiness shows which. |
| PMF off | Devices can be knocked off with forged deauths. See PMF Readiness. |
| 802.11r | Fast roaming. Fine on its own; noted because some older devices fail to join with it on. |
| Hidden | Hiding the name adds no security, and devices ask for it by name wherever they go. |

### 11.4 New detectors (Findings)

All four are findings like the deauth ones: Watchtower, the Dashboard, Explain and Clear, filtered by the alert profile. Thresholds start conservative and are tuned on the bench, the way restart detection was. Following the "prefer a false positive" rule, each one's known innocent cause is named in the finding instead of being suppressed.

**Karma / MANA AP (`karma_ap`, high).** A rogue AP answers devices' requests for *any* network name, pretending to be whatever they remember. A real radio answers for one name.
- *Firmware:* per radio, the distinct network names (a 32-bit hash each, up to 8) in its probe responses and beacons over 60 s; a hidden network's blank name doesn't count, so its one real name is still one. When it reaches 3, print `{"t":"karma","bssid":…,"names":N,"ch":…}`, at most once a minute per radio.
- *Bridge:* high finding: "One radio answered as N different networks: a rogue AP impersonating networks devices remember". If one of the names is yours, it says so: that also raises `evil_twin`.
- *Privacy:* the finding has the count and whether any of the names were yours, not the names themselves: those are networks other people's devices remember, often their homes.
- *Innocent causes:* none known for one radio address; APs with several networks give each its own address. Checked on the bench with every AP around before shipping.

**Beacon flood (`beacon_flood`, medium, high if any fake uses your network name).** Tools that create hundreds of fake networks to hide a rogue AP or jam device network lists.
- *Firmware:* count radios heard for the first time per 60 s, and how many have a locally administered (random) address. Report the counts in the heartbeat. The AP table keeps 128 radios, so a flood is counted without filling the table with fakes: new radios beyond what the table can hold are counted, not stored.
- *Bridge:* a finding when at least 30 new radios appear in a minute, at least 3 times the usual rate, and at least half have random addresses.
- *Innocent causes:* the sensor's own boot, Start fresh, the first full pass of the slow sweep (all skipped for 10 minutes), and carrying the sensor somewhere new. A busy event nearby gives many new radios but with real addresses, so the random-address share keeps it apart.

**Fake channel switch (`csa_spoof`, high).** An attacker forges an AP's "I'm moving to channel N" announcement, so devices follow it to a channel where the AP isn't. Real APs announce moves too, mostly on 5 GHz DFS channels when they detect radar.
- *Firmware:* report the Channel Switch Announcement (element 37, extended 60) in beacons and action frames from any radio, bypassing the usual one-report-per-5-s limit: `{"t":"csa","bssid":…,"ch":…,"to":N,"count":C,"rssi":…}`.
- *Bridge:* for your radios, a low finding "Your AP announced a move from ch X to ch Y" (DFS radar or auto-channel). If the radio is still beaconing on the old channel 10 s after the announced switch, or the announcement's signal is far from the radio's baseline (the same rule Explain uses), it becomes **high**: "Fake channel switch: the AP didn't move".
- *Limits:* the sensor must be on the AP's channel to hear the announcement. With channel focus on, it is.

**Join flood (`join_flood`, high).** Tools that flood an AP with authentication or association requests from made-up devices, filling its client table so real devices can't join.
- *Firmware:* count authentication and association requests per AP over 10 s, with how many distinct senders and how many with random addresses. Report when an AP gets at least 50 from at least 20 senders.
- *Bridge:* high finding "N join requests from M devices in 10 s to your AP …", for your APs at high severity, others at medium.
- *Innocent causes:* every device rejoining after an AP restart. That's tens of real devices, so the restart note from section 9 applies, and the sender count stays at the size of your network, not hundreds.

### 11.5 What it costs

- **Firmware:** parsing a few more elements, a small per-radio name-hash set (128 x 8 x 4 bytes = 4 KB), and counters. The XIAO has room for it. Fits in 0.5.0 alongside the sweep.
- **Bridge:** four detectors and the extended downgrade check; no new files, the new fields go in `aps.json`.
- **Patch:** the card, the badges, the filter, Explain for the card, the Dashboard and chat lines.
- **Older firmware:** without the new fields, the card shows what it can grade (security and PMF) and says "update the firmware for WPS and TKIP checks"; the new detectors simply don't fire.

### 11.6 Testing

- **Unit tests** with made-up frames and lines for every rule, including each innocent cause.
- **Bench, false alarms first:** a day with every detector on and normal life around (AP restarts, Start fresh, the slow sweep's first pass, a busy hour) should give no Karma, beacon flood or join flood findings, and only true channel-switch notes.
- **Bench, real cases on your own equipment:** turn WPS on and off on a test AP or old router; switch a network to transition mode and back; force an AP channel change (DFS or a manual change) for the low channel-switch note. Karma, beacon floods and join floods need an attack tool, used only on equipment and networks you own, in a lab. If none is available, they ship with unit-test coverage and a note in the changelog that they haven't been seen live yet.

### 11.7 As built (2026-11-29)

Built as designed, with these differences:
- **Channel switches:** two detectors instead of one: `own_ap_channel_switch` (low) for an announcement from one of your APs, `csa_spoof` (high) when it's fake. Neighbours' announcements are ignored. The firmware does the "still on the old channel" check itself (it hears every beacon; the bridge only gets a line every 10 minutes per radio) and prints `stayed: true`.
- **Karma counting:** the firmware passes on at most one beacon per radio every 5 s; a probe response or beacon with a different name from the same radio skips that limit, so a Karma AP's names are all counted. Once a radio has used two names in the window, its `ap` line keeps the first name instead of flipping between them.
- **Beacon flood quiet times:** after the sensor starts (heartbeat uptime under 10 minutes) and when the bridge turns the slow sweep on. Start fresh doesn't need one: it clears the bridge's list, not the sensor's, so nothing is "first heard" again.
- **Join floods:** while an AP is flooded and for a minute after, its join requests aren't printed as `sta` lines, so made-up devices don't fill PMF Readiness.
- **Explain:** each new detector gets its own key fact, and the deauth signal check and PMF facts are left out for them.
- **Explain with AI on the card:** Heimdallr writes the Grades section and the order of fixes; the model words the steps (the PMF plan's approach).


## 12. The sensor as a capture source for Wi-Fi Defense (designed and built 2026-11-29: firmware 0.6.0, bridge 0.10.0, patch 0.13.0; tested on hardware and released 2026-11-30)

**Why.** Ragnar's Wi-Fi Defense tab (deauth and beacon floods, evil twins, Karma, auth floods, attack-tool SSIDs, ESP32 soft-APs, the HaleHound verdict) needs a USB adapter in monitor mode. The Pi's own Wi-Fi can't do monitor mode, so without an extra adapter the tab does nothing. The XIAO is already listening in monitor mode on 2.4 and 5 GHz. Letting Wi-Fi Defense use it gives that tab to every Heimdallr user, with no extra hardware.

**How Wi-Fi Defense works today (Ragnar `wifi_defense.py`).** A scan captures for a window (15 s by default) on one channel or hopping. Each management frame becomes a small record: kind (beacon, probe response, deauth, auth, …), sender, receiver, BSSID, network name, channel, signal, reason code, the protected-frame bit, a coarse security label and a time. One function, `analyze()`, turns the list of records into detections. It doesn't need the frames themselves. So the XIAO doesn't have to send raw packets: it can send those records, and `analyze()` runs unchanged (apart from the beacon-flood changes in 12.9, which apply to adapters as well). Every detector, the report, Analyze with AI and the HaleHound verdict then work as they do with an adapter.

### 12.1 How a scan with the sensor works

1. **Choosing it.** "Heimdallr sensor (XIAO)" appears in Wi-Fi Defense's **Monitor adapter** list while the bridge is connected. Enable/Disable monitor do nothing for it: the sensor is always listening.
2. **Request.** Scan writes a capture request (an id, the seconds, a channel or "hop") to a file the bridge watches, the way settings reach the bridge today. It goes in `/run/heimdallr/`, which lives in memory.
3. **Sensor.** The bridge sends `{"cmd":"capture","s":15,"ch":0}`. For the window, the sensor prints one short line per frame (12.2) as well as doing its usual work. With "hop", it keeps its normal channel plan, including channel focus if that's on. With a pinned channel, it stays on that channel for the window and then goes back to what it was doing.
4. **Result.** The bridge writes the lines to `/run/heimdallr/capture-<id>.jsonl`, then a "done" line with counts. Ragnar turns each line into a record, deletes the file, and calls `analyze()` with Wi-Fi Defense's own baseline and thresholds. The result lists the channels actually heard and says "Heimdallr sensor" as the source.

Continuous scans and Trust current APs go through the same path. So does the 24/7 HaleHound watch, if it scans the same way (to check while building).

### 12.2 Frame lines (firmware)

`{"t":"f","k":12,"s":"…","d":"…","b":"…","ch":6,"r":-61,"rc":7,"p":0,"ms":1234}`. `k` is the management subtype. `ss` (network name) and `sec` (open, wep, wpa, wpa2/3) are added for beacons and probe responses. That's about 100 to 150 bytes a line.

- **What's sent.** Every deauth, disassociation, authentication, (re)association request and probe response: the frames that attacks are made of. Beacons are limited to one per radio per second, with a count `n` of the ones that weren't sent. Ragnar counts them back into its "beacons" column.
- **Limit.** At most 400 lines a second (about 60 KB/s over USB). Above that, beacons are dropped first. The "done" line reports how many frames were dropped. When any were, the result says so: "the sensor dropped N frames, so counts are a lower bound". A flood is still a flood.
- **Not included.** Data frames, which is why 12.3's airtime, isolation and deep-scan tools don't work with the sensor.
- **Cost.** A ring buffer and a printing task while a capture runs. Nothing changes when no capture is running.

### 12.3 What works, and what doesn't

| Wi-Fi Defense feature | With the sensor |
|---|---|
| Deauth/disassoc flood, beacon flood (incl. random-address share), evil twin / duplicate SSID, Karma, attack-tool SSID, ESP32 open soft-AP, auth flood, spoofed BSSID, open lure | Yes. `analyze()` is unchanged |
| HaleHound verdict, Report, Analyze with AI, Trust current APs, Continuous | Yes |
| Airtime & link quality, Client isolation | No: they need data frames and their rates. The buttons say "needs a USB monitor adapter" |
| Deep scan (PMKID, handshakes, PNL leaks) | No for now: it needs EAPOL frames. Those are rare, so a later version could send just those |
| Attack tools named from sequence numbers or frame durations (Marauder, Deauther, aireplay-ng, bettercap), forged beacons, BSSID clones, drone Remote ID (Ragnar `456dd8d`+) | No: the sensor doesn't send those header fields. The mdk4 check works (frame kinds and reasons). The scan note and the AI say these weren't checked (patch 0.15.3) |
| 6 GHz | No: the C5 has no 6 GHz radio |
| Per-AP security detail (WPS, ciphers, PHY) | Coarse label only. Heimdallr's report card already covers this for your networks |

### 12.4 Living with Heimdallr's own job

- Heimdallr's detectors keep running during a capture. Its findings and Wi-Fi Defense's are separate: the same deauth flood can show up in both, as it would with an adapter.
- **Pinned channel.** For the window, Heimdallr only hears that channel. If channel focus was on, a timeline note records the gap ("Wi-Fi Defense capture on ch 11 for 15 s"). A pinned capture can last up to 120 s, Wi-Fi Defense's maximum.
- **Hop.** Nothing changes for Heimdallr. The capture hears whatever the plan or focus covers, and the result lists those channels, so a focused sensor's narrow view isn't mistaken for a full sweep.
- **One capture at a time.** A second request waits for the first to finish.

### 12.5 Where the code goes

- **Firmware (0.6.0):** the `capture` command, frame lines, rate limit and drop counter. The cfg reply gets `capture: true`.
- **Bridge (0.10.0):** watches for requests, sends the command, writes the capture file and the "done" line, and times out (seconds + 10 s) if the sensor goes quiet. Older firmware gets "update the sensor firmware to use it with Wi-Fi Defense", and the adapter shows greyed out.
- **Patch (0.13.0):**
  - A new file, `heimdallr_capture.py`: request, wait, read, and convert lines to records.
  - Small hooks in `wifi_defense.py`:
    - `list_monitor_capable()` adds the sensor.
    - `do_scan()` and `learn_baseline()` use it in place of `_capture_recover()` when it's chosen.
    - Monitor enable/disable, airtime and isolation return a clear message for it.
  - The hooks are a few lines in a busy Ragnar file. A "capture source" hook upstream would remove them, which makes it a good item for the proposal to Pierre.
- **Release.** Built on top of 0.5.0 / 0.9.0 / 0.12.0 in the same test folder (see 12.8).

### 12.6 Privacy

Frame lines carry neighbours' addresses and network names, as Wi-Fi Defense's own captures do. They live only in `/run` (memory), and Ragnar deletes each file once it has read it. Nothing goes into Heimdallr's logs, `aps.json` or findings. Tests use made-up addresses.

### 12.7 Testing

- **Unit:**
  - Line to record conversion, the beacon count expanded back.
  - The drop note.
  - The bridge's request, timeout and older-firmware paths.
  - `analyze()` fed from a fake capture file.
  - Wi-Fi Defense's own self-test frames, turned into lines, must give the same detections as through scapy.
- **Bench, side by side:** with a USB monitor adapter and the XIAO on the same pinned channel, the two scans should agree on APs and detections. The XIAO hears fewer frames only when it drops some, and the "done" line says how many.
- **Bench, busy air:** a 2.4 GHz scan somewhere crowded, to check the 400 lines/s limit and how many frames get dropped.
- **Bench, attacks:** only on your own equipment, in a lab, as in 11.6.

### 12.8 As built (2026-11-29)

Built as designed, with these differences:
- **Pinned channel:** uses the sensor's own focus, with `"why":"capture"`, so the Heimdallr tab's Channel tile shows "N · focus" (from the 30 s heartbeat), like any focus. At the end the sensor goes back to its channel plan. A focus that was on before the capture isn't resumed; auto focus starts again if the attack is still going. Frames from another channel in the moment before the radio retunes are left out.
- **No timeline note.** The timeline is per device, so a capture doesn't fit there. Instead the bridge keeps `last_capture` in `status.json` (channel, length, lines, frames dropped, any error), and the focus line records the pinned channel.
- **Enable monitor** with the sensor chosen answers "No need: the Heimdallr sensor is always listening". In the Airtime and Isolation lists the sensor is greyed out ("needs a USB adapter here").
- **Covered by the same path, as hoped:** Trust current APs, the HaleHound 24/7 watch, and Ragnar's CYD "Wi-Fi Defense scan" action all go through `do_scan()`. The CYD action can pick the sensor when there's no USB adapter. It asks for a deep scan, which the sensor doesn't do, so it gets a normal one.
- **Tests without scapy:** Wi-Fi Defense's own test scenarios (deauth flood, beacon flood, Karma, evil twin, auth flood) are written out once as sensor lines and once as scapy-style records. `analyze()` must find the same detections, counts and airspace numbers from both.
- **Release:** the test folder holds one firmware image, so it now has the combined build: 0.5.0's work plus this. One hardware test covers both.

### 12.9 First office test: the beacon-flood rule (2026-11-30)

The first scan with the sensor in a busy office said **Under Attack**. The only critical finding was Wi-Fi Defense's beacon-flood rule: at least 18 BSSIDs heard and at least half of them randomized (locally administered). 12 of the 23 were. Flood tools draw random addresses, but enterprise APs also give their guest and IoT networks a randomized BSSID derived from the radio's own address (only the first byte changes), and Wi-Fi Direct printers and TVs and some public hotspots use randomized addresses too. The sensor hears both bands in one scan, so it reached 18 BSSIDs where a one-band adapter probably wouldn't. The ESP32 attack-tool and Pineapple verdicts were mostly fed by that finding.

Splitting the scan by band alone would have hidden it (11 and 12 BSSIDs, under 18), but both bands were still at 50% or more randomized, so one more mesh node would trip it again. The patch changes the rule in `analyze()` instead, for adapters and the sensor alike:
- **Derived BSSIDs don't count.** A randomized BSSID whose bytes 2-4 match a factory (global) BSSID heard in the same scan is that radio's guest/IoT network. Only the unmatched ones count towards the randomized share. In the office scan that's 6 of 23 (26%). A flood tool's random addresses don't line up with a radio that's there, so a real flood still counts in full. The trade-off: a tool that copies a nearby radio's middle bytes into every fake address would get under this part of the rule; the absolute limits (100 SSIDs or 150 BSSIDs) still apply.
- **Checked per band too.** The same 18-BSSID / 50% test runs on each band on its own, and the finding says which band and its busiest channel. A flood tool sits on one channel, so it stands out against its own band even when a busy other band keeps the overall share under 50%. This makes the rule more sensitive, not less.
- **What the card shows:** the per-band lines, and how many randomized BSSIDs were left out as guest/IoT networks. `airspace` gains `vap_bssids`, and `random_bssids` / `la_ratio` now count only the unmatched ones.
- **Band column** in Access Points seen. 6 GHz is labelled only when the capture knows the frequency (an adapter's radiotap header); the sensor doesn't hear 6 GHz.

Left as is on purpose: the **Open Wi-Fi lure** card for a common free-Wi-Fi name (`xfinitywifi` and others). It's informational, never an alarm, and trusting a name could hide a real lure for someone else; probing the portal is the way to confirm. **Duplicate SSID** cards are informational too and are what **Trust current APs** is for: press it a few times, because each scan hears a different set of channels and the baseline adds them up.

### 12.10 Evil twins on networks that aren't yours (2026-11-30)

After the 12.9 fix and one **Trust current APs**, the next scan still said critical: an evil twin on a neighbour's guest network, from two radios the first scan hadn't heard. Wi-Fi Defense doesn't know which networks are yours; Trust current APs trusts every network it heard, so any network's new radio reads as an evil twin. (Ragnar has a separate own-network check, against the network the Pi is connected to, but that's only one of the several networks an office runs.)

Heimdallr already has a list of your networks (the Nodes tab's settings, `own_ssids`, which drives the **Yours?** column). The patch uses it after every Wi-Fi Defense scan, with an adapter or the sensor (`heimdallr_capture.mark_neighbour_twins()`):
- **Your networks:** unchanged. A radio that isn't trusted is a critical evil twin.
- **Networks that aren't yours:** the finding stays, as a warning (`neighbour_twin`, "Untrusted radio on a network that isn't yours"), with "press Trust current APs to add it. If you can't identify it, treat it as an evil twin."
- **No list of your networks set** (or Ragnar without Heimdallr): unchanged.
- **Scores:** the ESP32 attack-tool verdict doesn't score it, as it doesn't score a duplicate SSID; the Pineapple verdict scores it as a duplicate SSID (8, against 16 for an evil twin). The Report labels it "NOT YOUR NETWORK".

## 13. Deep scan with the sensor: handshakes, PMKIDs and leaked network lists (designed 2026-12-01: firmware 0.7.0, bridge 0.14.0, patch 0.15.0)

Goal: everything Ragnar's Wi-Fi Defense **deep scan** gives with a monitor-mode adapter also works with the sensor, with nothing to set up, and Heimdallr itself watches for the same attacks around the clock.

### 13.1 What Ragnar's deep scan needs

A deep scan (`do_scan(deep=True)`) captures management frames plus EAPOL data frames and feeds every raw frame to Ragnar's `wifiwatch` (`python/wifiwatch.py`, `WifiWatch.handle(raw, ts)`). Wi-Fi Defense keeps only the three detectors its normal scan doesn't have (`_WIFIWATCH_KEEP`):

| wifiwatch detector | Severity there | Frames it needs | Fires when |
|---|---|---|---|
| `pmkid_harvest` | critical | EAPOL message 1 from the AP, with or without a PMKID in its key data | any message 1 carries a PMKID |
| `handshake_harvest` | critical | deauth/disassoc frames, then EAPOL messages to and from that device | 2+ handshake messages for a device within 10 s of a deauth to it |
| `pnl_leak` | warning | probe requests with a network name | one device (not a randomized address) asks for 4+ different names within 5 minutes |

The sensor sends management frames only (`WIFI_PROMIS_FILTER_MASK_MGMT` in `main.c`), and its capture lines leave out probe requests, so today `heimdallr_capture.do_scan()` returns a normal scan with "deep scan not available with the Heimdallr sensor (it needs EAPOL frames)".

### 13.2 Rule one: never collect anything crackable

A captured 4-way handshake (nonces + MIC) or a PMKID is exactly what an attacker cracks offline for the Wi-Fi password. Heimdallr must detect those being collected without collecting them itself. The firmware therefore sends a **summary** of each EAPOL-Key frame and drops the rest on the sensor:
- which message (1-4, from the Key Information bits, the same way wifiwatch works it out)
- whether message 1 carries a PMKID (a yes/no, never the 16-byte value)
- the device, the AP, the direction, protected or not, channel, signal, time
- never the nonces, MIC, replay counter, key data or the PMKID itself

Nothing that leaves the sensor, and so nothing in a log, a finding, a report or the AI's context, can be used to crack a password.

### 13.3 Firmware 0.7.0

- **Data frames, EAPOL only.** The promiscuous filter adds `WIFI_PROMIS_FILTER_MASK_DATA`. The receive callback checks a data frame in a few byte comparisons (frame type, MAC header length from the DS and QoS bits, LLC/SNAP `AA AA 03 00 00 00 88 8E`) and returns at once for anything else, before any copy or queue. Encrypted data never gets past the first check (protected bit set).
- **New line `"t":"eap"`:** `{"t":"eap","msg":1,"pmkid":true,"sta":"…","bssid":"…","to_ap":false,"ch":11,"rssi":-61,"up_ms":…}`. Always on, outside captures too: joins happen a few times a minute at most, so the line rate is small. Rate cap: 20 lines a second, with a `eap_dropped` count in the heartbeat.
- **Probe requests (only when the leak check is on, 13.6):** in a capture with `"deep":true` (13.4), the capture sends `f` lines for probe requests with their network name, like the other management frames. Outside captures, the sensor sends a probe-request summary only for devices the bridge has asked about (13.5, `pnl_watch`), never for every passer-by. With the leak check off, the sensor sends no probe requests at all.
- **Heartbeat:** `data_seen` (data frames checked), `eap_seen`, `eap_dropped`, so a busy channel's load shows in `--report`.
- **Config:** `eapol` (default on) and `pnl` (default **off**), settable over serial like `sweep_s`. Older bridges ignore the new lines.
- **Unknown to test first:** the cost of looking at every data frame on a busy office channel. The callback must stay well under the frame rate; if it doesn't, the plan B is to check only frames short enough to be EAPOL-Key (under about 300 bytes), which drops nearly all bulk data at the length check.

### 13.4 Wi-Fi Defense deep scan with the sensor (patch 0.15.0)

Turnkey means: tick **Deep scan** with the sensor chosen and get the same cards as with an adapter.
- `heimdallr_capture.do_scan(deep=True)` sends `{"cmd":"capture",…,"deep":true}`. The capture then includes EAPOL summaries, and probe requests when the leak check is on. With it off, the deep scan runs the handshake and PMKID checks only and the result says "Saved-network leak check is off (Heimdallr Settings)", so a clean result isn't mistaken for "no leaks".
- The patch builds a minimal 802.11 frame from each summary (a probe request with its SSID element; a deauth with its reason; an EAPOL-Key frame with the right Key Information bits and, for a PMKID, a PMKID KDE filled with zeros) and feeds it to the same `WifiWatch` (`wifi_defense._new_wifiwatch()`), then folds the results in with `_wifiwatch_detections()`. wifiwatch itself is not changed, so Ragnar's cards, scores and Report work as they do with an adapter.
- The zeroed PMKID and absent nonces are fine for wifiwatch: it only checks that a PMKID element is there.
- The "deep scan not available" note goes away for firmware 0.7.0+; older firmware keeps it, with "update the sensor's firmware to 0.7.0".
- The HaleHound 24/7 watch and Ragnar's CYD action already ask for a deep scan; with 0.7.0 they get one from the sensor too.
- Wi-Fi Defense's own rules are kept as they are, including their critical ratings. Heimdallr's sharper versions (13.5) explain the difference: on a busy network, wifiwatch's `handshake_harvest` also fires on ordinary reconnects after an AP's own deauths, and its `pmkid_harvest` on any AP that includes a PMKID. The deep-scan cards get a Heimdallr note when the bridge's verdict for the same device and time is milder ("Heimdallr: this followed your AP's own stale-session deauth"), never by hiding the card.

### 13.5 Always-on detectors in the bridge (bridge 0.14.0)

Heimdallr watches for these all day, with rules that know which APs are yours and which deauths were your APs' own:

- **`pmkid_exposed` (low, once a day per radio):** one of your radios includes a PMKID in handshake message 1. That's an AP setting (PMKSA caching or fast roaming), not an attack, but it means anyone in range can get something crackable without a device joining. Report card badge "PMKID". Fix: a long random passphrase, or WPA3.
- **`pmkid_harvest` (high):** your AP sends message 1 with a PMKID to a device that never answers with message 2 within 2 seconds, for 3 or more devices within a minute, or 3 or more times to one device. That's the pattern of PMKID-grabbing tools: they join, take message 1 and leave. One or two unanswered (a device walking out of range) is `medium`, following the rule that a false positive beats a missed attack. The sensor may miss a weak device's message 2, so the finding says how many devices the sensor did hear answering.
- **`handshake_harvest` (high):** a device completes 2+ handshake messages within 10 seconds of a deauth to it, **and that deauth didn't fit the stale-session rule** (from an address that isn't your trusted radio, at the wrong signal, a broadcast flood, or a reason that isn't stale-session). That's deauth-and-capture. After your own AP's genuine stale-session deauth, the reconnect is normal and only adds a line to the `deauth_ap_stale` finding: "N devices reconnected with a full handshake".
- **`pnl_leak` (low, only when the leak check is on):** one of **your** devices (seen joining your networks, with a fixed address) asks for 4+ different network names within 5 minutes. Those names are what an evil twin would copy to lure it. Fix: forget old networks on the device, and turn off auto-join for open ones. Passers-by and randomized addresses are ignored by the always-on detector (13.7).

Each gets Explain facts and a fixed **Check** line (section 13.6), a Watchtower finding and a `--why`-style breakdown where it helps (`--why` gains the handshake that followed each deauth).

### 13.6 The Nodes tab, Explain and Settings

- **Findings:** the four detectors above, with the usual Explain button.
- **Check lines (fixed text):**
  - `pmkid_harvest`: "Look for a device you don't know joining your network around this time. If the AP's client list shows nobody new, a tool grabbed the PMKID: change the network's password to a long random one, or move to WPA3."
  - `handshake_harvest`: "The deauth before this handshake wasn't your AP's own. If your AP's log doesn't show disconnecting this device, someone forced it to reconnect to capture its handshake: treat it as an attack, and make sure the password is long and random."
  - `pmkid_exposed`: "Not an attack. If the password is long and random, the PMKID can't be cracked in practice. If it isn't, change it, or use WPA3."
  - `pnl_leak`: "On that device, forget networks it no longer uses and turn off auto-join for open ones."
- **Report card:** badge "PMKID" on a radio that exposes one (counted under weaknesses only when the network uses a password, not Enterprise).
- **Timeline:** a device's handshakes show as "joined (full handshake)" or "handshake started, not finished", which also helps with "why does this laptop keep dropping".
- **Settings:** two tick boxes, greyed with "needs firmware 0.7.0" on older firmware:
  - "Watch handshakes (PMKID and handshake capture)": **on** by default. It records no names and nothing crackable.
  - "Check for leaked saved-network names": **off** by default, because it reads the network names devices ask for. Turning it on explains what it does and asks once. It covers both the always-on check of your devices and the probe requests in a sensor deep scan; turning it off again stops the sensor sending probe requests and leaves existing `pnl_leak` findings in place until cleared.
- **AI:** Explain gets counts and short MACs, never network names from probe requests and never handshake contents.

### 13.7 Privacy

- **EAPOL summaries:** kept in memory for the rules; written only into findings. The frames log keeps deauths only, as now.
- **Probe requests outside a capture:** the bridge sends the sensor the addresses of your own devices with fixed addresses (`pnl_watch`, refreshed when the list changes). The sensor summarizes only their probe requests, so passers-by's saved networks never leave it.
- **Probe requests in a deep scan:** every device's, as with an adapter. That's Ragnar's deep scan doing what it does, started by the owner, and it stays in the scan result.
- **Findings:** a `pnl_leak` finding names the networks (that's the point: the owner has to recognize them); `--report` counts only.
- **Not stored anywhere:** nonces, MICs, key data, PMKID values.

### 13.8 Compatibility and release

- Firmware 0.7.0, bridge 0.14.0, patch 0.15.0, released together after an office test, like 0.6.0.
- Older firmware with the new bridge: the detectors and the deep-scan option say "needs firmware 0.7.0". Newer firmware with an older bridge: `eap` lines are ignored (the bridge already skips unknown types).
- Built by the firmware workflow on a `fw-0.7.0` tag (the first real test of the release-to-main redeploy).

### 13.9 Tests

- **Unit:** the firmware's EAPOL parser against wifiwatch's on the same bytes (messages 1-4, PMKID present or not, QoS and non-QoS headers); bridge rules for each detector, including an office morning (stale deauths then normal reconnects: no `handshake_harvest`) and a forged deauth then handshake (high); the patch's frame builder fed to the real `WifiWatch`, which must give the same cards as the equivalent scapy frames (like 12.8's equivalence test).
- **Office, passive:** a morning arrival with `eap` lines flowing; every join shows as a full handshake; `data_seen` and `eap_dropped` on the busiest channel; whether your APs expose a PMKID (`pmkid_exposed`).
- **Office, optional and only with the owner's go-ahead:** a phone with a wrong password (message 1-2, no 3: "handshake started, not finished"); an authorized PMKID test against your own network with a tool on a laptop, to see `pmkid_harvest` fire.
- **Unknowns:** CPU load on a busy channel (13.3); how often the sensor misses a device's message 2; whether channel hopping misses handshakes (with channel focus on your channels it shouldn't).

### 13.10 Decisions for the owner

1. The saved-network leak check is opt-in (off by default, one setting for both the always-on check and the sensor's deep scan; decided 2026-12-01). When it's on: your own devices only for the always-on check, or also passers-by? Recommended: your own only (a deep scan still covers everyone on demand).
2. Wi-Fi Defense's own critical `handshake_harvest` and `pmkid_harvest` cards: keep them as Ragnar rates them, with a Heimdallr note when Heimdallr's sharper rule disagrees (as above), or have the patch apply Heimdallr's rule to the cards too? Recommended: keep Ragnar's rating, add the note; it's Ragnar's rule, and the note is a smaller change to suggest to Pierre.
3. The optional authorized PMKID test in the office: yes or no.

**Built 2026-12-01** (firmware 0.7.0, bridge 0.14.0, patch 0.15.0; untested on hardware), as designed, with these differences:
- **Firmware:** the EAPOL parser also skips the HT Control field (order bit on QoS data). Data frames are only received while `eapol` is on (the promiscuous filter is set from the settings). Frames over 400 bytes are dropped before parsing (plan B from 13.3, built in from the start: EAPOL-Key frames are far shorter). The capture adds eap lines through the bridge rather than the sensor's capture queue: the bridge writes them into the capture file with `ms` from the capture's start.
- **`pmkid_harvest`:** one unanswered message 1 is `medium` (at most once per AP per 10 minutes), 3 or more within a minute `high`. The office test decides whether one is too noisy (a weak device's message 2 the sensor misses).
- **`handshake_harvest`** looks at the latest deauth to the device, or the latest broadcast deauth from its AP, in the 10 s before. The bridge passes each deauth's stale-session fit (`rules.stale_check`) and whether it came from your radio within the signal limit.
- **Ragnar's card notes** only for `pmkid_harvest` (always) and `handshake_harvest` (when the deauth before it, in the same capture, came from your trusted radio as the AP with reason 2, 6 or 7). Not built: `--why` listing the handshake after each deauth.
- **No host tests of the C parser** (no host compiler here): the bridge and patch sides are unit-tested, including Ragnar's real wifiwatch firing on the frames the patch builds; the firmware parser is checked on the office air (TESTING 7c).

**Decided 2026-12-01:** (1) the leak check is opt-in, and when on, the always-on check covers your own devices only; a deep scan covers everyone, on demand. (2) Ragnar's own deep-scan cards keep Ragnar's rating, with a Heimdallr note when its rule disagrees. (3) The optional PMKID test is decided on the office test day, with the owner's go-ahead at the time.
