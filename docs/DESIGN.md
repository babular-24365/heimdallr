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
- **Your own networks and settings in the tab (built):** `own_ssids` marks your networks. Radios broadcasting them are trusted when the network is added and for a 15-minute learning window; afterwards a radio sharing a trusted radio's first five address bytes is trusted automatically (low finding), and anything else is a high `evil_twin` finding. Trust/Untrust overrides. Optional `focus_own_channels` pushes your channels to the sensor and restores its list when turned off. Ragnar's Settings section writes `/etc/ragnar/heimdallr.json` through `POST /api/heimdallr/settings`; the bridge watches the file and applies changes live. No firmware change.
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

## 9. Planned: AP restart detection (designed 2026-11-27, not built)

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

**Edge cases to test.** An AP moving channel (auto-channel/DFS) is heard on the new channel and reported as `changed`, not gone, if the new channel is in the hop list; if it isn't, it reads as gone (acceptable: it did leave). The sensor's own restart starts a fresh table, so nothing is reported. Test by power-cycling one AP with channel focus on and off.
