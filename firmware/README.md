# Heimdallr firmware

Passive deauthentication and disassociation sensor for the **Seeed XIAO ESP32-C5**, covering 2.4 GHz and 5 GHz. It only listens and never transmits. Each deauth or disassoc frame it hears is printed over USB as one JSON object per line.

## Build

From the repository root in PowerShell:

```powershell
. .\tools\idf-env.ps1
cd firmware
idf.py set-target esp32c5   # first time only
idf.py build
```

## Flash and watch

1. Plug in the XIAO ESP32-C5 with a USB-C data cable.
2. In Device Manager → Ports (COM & LPT), find its COM port. It shows as "USB Serial Device" or "USB JTAG/serial debug unit".
3. Flash and open the serial monitor:

```powershell
idf.py -p COM5 flash monitor
```

Replace `COM5` with your port. Press `Ctrl+]` to leave the monitor.

If the flash step can't connect, put the board in download mode: hold **BOOT**, tap **RESET**, release **BOOT**, then retry.

## What you should see

After boot (the ROM's own boot text may appear first; ignore any line that doesn't start with `{`):

```json
{"t":"hello","fw":"heimdallr","ver":"0.4.0","chip":"esp32c5","node":"heimdallr-a1b2c3","up_ms":312}
{"t":"cfg","node":"heimdallr-a1b2c3","dwell_ms":250,"channels":[1,6,11,36,40,44,48,149,153,157,161]}
```

Every 30 seconds:

```json
{"t":"hb","node":"heimdallr-a1b2c3","up_ms":30312,"mgmt":1459,"frames":4,"dropped":0,"lines":3,"out_dropped":0,"ch":44,"n_channels":11,"focus_ch":0,"aps":23,"joins":4,"heap":150000}
```

| Field | Meaning |
|---|---|
| `mgmt` | All management frames received cleanly, mostly AP beacons. This is the radio health check: it should climb steadily. |
| `frames` | Deauth/disassoc frames that passed validation |
| `dropped` | Frames lost because the internal queue was full (only during a heavy flood) |
| `out_dropped` | Lines skipped because no program on the host was reading the port. The firmware never stalls waiting for a reader. |
| `aps` | AP radios in the node's table (see below) |
| `joins` | Join requests reported since boot (see below) |

For each group of identical frames within one second:

```json
{"t":"df","sub":"deauth","src":"aa:bb:cc:11:22:33","dst":"12:34:56:78:9a:bc","bssid":"aa:bb:cc:11:22:33","reason":3,"prot":false,"rssi":-58,"rssi_min":-60,"rssi_max":-57,"ch":36,"seq":1834,"seq_last":1836,"count":3,"up_ms":51234}
```

| Field | Meaning |
|---|---|
| `sub` | `deauth` or `disassoc` |
| `src` / `dst` / `bssid` | Sender, receiver (`ff:ff:ff:ff:ff:ff` = broadcast to everyone), and the network's AP address |
| `reason` | 802.11 reason code. `null` when the frame is PMF-protected and therefore encrypted. |
| `prot` | `true` if the frame was PMF-protected. An unprotected deauth "from" your AP to a PMF client is a spoofing sign. |
| `rssi`, `rssi_min`, `rssi_max` | Signal strength in dBm (last, weakest, strongest in the group) |
| `ch` | Channel the node was listening on |
| `seq` … `seq_last` | Sequence numbers of the first and last frame in the group |
| `count` | How many identical frames were rolled into this line |

### AP radios

The node learns each AP radio (BSSID) from its beacons and probe responses, so a bridge can name deauth senders and BSSIDs without any setup:

```json
{"t":"ap","bssid":"aa:bb:cc:11:22:33","ssid":"Office WiFi","hidden":false,"ch":36,"rssi":-58,"rssi_avg":-57,"rssi_dev":2,"rssi_n":40,"sec":"wpa2","pmf":1,"why":"refresh","age_ms":3100,"up_ms":651234}
{"t":"ap","bssid":"aa:bb:cc:11:22:33","ssid":"Office WiFi","hidden":false,"ch":36,"rssi":-57,"rssi_avg":-57,"rssi_dev":2,"rssi_n":41,"sec":"wpa2","pmf":1,"why":"back","age_ms":0,"down_ms":74000,"up_ms":731234}
```

| Field | Meaning |
|---|---|
| `ssid` | Network name. A hidden network's name is kept once a probe response reveals it. |
| `hidden` | The AP's beacons hide the name |
| `ch` | The AP's channel, from its beacon (more accurate than the channel the node was tuned to) |
| `sec` | `open`, `wep`, `wpa`, `wpa2`, `wpa2/wpa3`, `wpa3`, `enterprise`, `owe` or `other` |
| `pmf` | Protected Management Frames: 0 off, 1 optional, 2 required. Groundwork for spotting forged deauths. |
| `rssi_avg`, `rssi_dev`, `rssi_n` | Signal baseline (0.4.0+): running average and mean absolute deviation of the AP's own beacons in dB, over `rssi_n` samples (about the last minute counts most). `null` until the first beacon (a radio first heard through a probe response). A deauth "from" the AP far outside it came from somewhere else. |
| `age_ms` | (0.4.0+) How long ago the radio was last heard, so a refresh or a table dump says exactly when |
| `why` | `new` (first heard), `changed` (name, channel or security changed), `refresh` (every 10 minutes), `gone` (stopped beaconing), `back` (heard again after `gone`, with `down_ms`: how long it was silent), `dump` / `dump_gone` (asked for with `{"cmd":"aps"}`; `dump_gone` for a radio reported gone) |

**Restart detection (0.4.0+).** A radio is reported `gone` when it hasn't been heard for 20 s *while the node listened on its channel for 3 s* (APs beacon about 10 times a second). A radio on a channel the node isn't visiting is never called gone. Nor is one weaker than -80 dBm or with fewer than 3 beacons in its baseline (radios at the edge of range miss beacons), nor a Wi-Fi Direct group (`DIRECT-...`), whose beacons come and go by design. Tested on an AP power cycle: both of its radios were reported gone together about 20 s after it went dark.

- **Light on the radio.** The capture callback passes on each AP at most once every 5 seconds, before parsing anything.
- **Bounded table.** The node keeps up to 128 radios; when it's full, the one heard longest ago is replaced.

### Report card fields

Each `ap` line also has `"wps"` (0 off, 1 on, 2 on and accepting a device now: someone pressed the button), `"wps_locked"`, `"tkip"` (TKIP still allowed) and `"ft"` (802.11r fast roaming). Changes to any of them print a `changed` line.

### Attack counters

```json
{"t":"karma","bssid":"…","ch":6,"names":4,"rssi":-60,"secs":60}
{"t":"csa","bssid":"…","ssid":"Office","ch":36,"to":100,"count":5,"src":"beacon","rssi":-55,"stayed":false}
{"t":"csa","bssid":"…","ssid":"Office","ch":36,"to":100,"stayed":true,"after_ms":12000,"rssi":-56}
{"t":"joins","bssid":"…","ch":6,"frames":312,"senders":32,"random":30,"rssi":-48,"secs":10}
```

- **karma:** one radio used this many network names within a minute (a real radio uses one; a hidden network's blank name doesn't count). The names aren't printed, and the `ap` line keeps the first one. Beacons and probe responses with a new name from the same radio skip the usual one-per-5-s limit, so they're all counted.
- **csa:** a channel switch announcement (in beacons, or spectrum-management and extended channel switch action frames), repeated at most every 5 s per radio. `stayed: true` when the radio was still beaconing on the old channel 10 s after the switch was due. Announcing beacons don't count towards the signal baseline, since they may be forged.
- **joins:** an AP that got at least 50 authentication or association requests from at least 20 devices in 10 s, at most once a minute. `senders` stops at 32. While it lasts, and a minute after, that AP's join requests aren't printed as `sta` lines.
- **Beacon floods:** the heartbeat's `new_aps` and `new_aps_rand` count radios first heard in the last full minute and how many had random addresses. Above 30 a minute, new random-address radios are counted but not stored or printed.

### Devices joining (PMF readiness)

When a device joins or roams to an AP, it says whether it supports Protected Management Frames. The node reports that, so the bridge can show which devices would lose Wi-Fi if PMF were required:

```json
{"t":"sta","sub":"assoc","mac":"12:34:56:78:9a:bc","bssid":"aa:bb:cc:11:22:33","ssid":"Office WiFi","rsn":true,"pmf":1,"sec":"wpa2","rssi":-61,"ch":36,"up_ms":51234}
```

| Field | Meaning |
|---|---|
| `sub` | `assoc` (first join) or `reassoc` (roam) |
| `rsn` | The device joined with WPA2/WPA3. `false` means open or old WPA, where PMF doesn't apply. |
| `pmf` | The device's own PMF support: 0 none, 1 supported, 2 required |
| `sec` | The security it chose: `wpa2`, `wpa3`, `enterprise`, ... |

Each device is reported at most once every 10 seconds. A device only appears when it joins or roams while the node is on that channel.

Errors appear as `{"t":"err","msg":"..."}`. For example, if a 5 GHz channel isn't allowed by the country setting, it's reported once and skipped.

## Status LED

The XIAO ESP32-C5's yellow user LED (GPIO27) fades in and out to show the node's state:

| LED | Meaning |
|---|---|
| A "lub-dub" heartbeat, about once a second | Online, and the radio is hearing Wi-Fi traffic |
| One slow, dim pulse every 3 seconds | Online, but no Wi-Fi management frames heard for 15 seconds |
| Off | Firmware not running, still starting, or stuck in download mode |

The LED starts only after the radio is set up, so a heartbeat means the sniffer is actually running. Pin, polarity and peak brightness (default 60%) are under `idf.py menuconfig` → **Heimdallr**. Set the pin to -1 to turn the LED off. The board's red LED is the charge indicator and isn't controlled by the firmware.

## Commands

Type or send one JSON object per line:

| Command | Effect |
|---|---|
| `{"cmd":"hello"}` | Reprints the hello line |
| `{"cmd":"get"}` | Prints current settings |
| `{"cmd":"set","channels":[1,6,36],"dwell_ms":250,"node":"c5-lobby"}` | Changes settings and saves them on the board; every field is optional |
| `{"cmd":"reset"}` | Returns to the built-in defaults |
| `{"cmd":"aps"}` | Prints every AP radio in the table (`"why":"dump"`), then `{"t":"aps_end"}`. The bridge sends this when it connects. |
| `{"cmd":"focus","ch":149,"secs":600}` | Stays on one channel for a set time without changing saved settings, then resumes. This is the hook for a Pi bridge or Ragnar to lock a channel. |
| `{"cmd":"focus","off":true}` | Ends any focus now and resumes the channel plan |
| `{"cmd":"set","focus_frames":40,"focus_secs":600}` | Auto focus trigger and duration (saved). `focus_frames: 0` turns auto focus off. |
| `{"cmd":"set","sweep_s":10}` | Slow sweep (saved): every 10 s, visit one channel outside the list for one dwell. `0` turns it off; otherwise 5 to 3600. |
| `{"cmd":"set","eapol":true,"pnl":false}` | Handshake summaries (`eapol`, on by default) and the saved-network leak check (`pnl`, off by default), both saved. See [Handshakes and saved networks](#handshakes-and-saved-networks). |
| `{"cmd":"pnl","macs":["aa:bb:cc:dd:ee:ff"]}` | The devices whose probe requests are summarized while `pnl` is on (up to 32, not saved; the bridge sends them). Answers `{"t":"pnl","devices":N}`. |
| `{"cmd":"capture","s":15,"ch":0,"id":"a1b2"}` | Wi-Fi Defense capture: one line per frame for `s` seconds (3 to 120); `ch` 0 keeps the channel plan, a channel number stays on it for the window. See [Wi-Fi Defense capture](#wi-fi-defense-capture). |
| `{"cmd":"capture","off":true}` | Ends a capture now |
| `{"cmd":"debug","on":true}` | Adds the frame length and first 64 raw bytes (`"raw"`) to each `df` line, for checking unexpected frames. Not saved; off after a reboot. |

**Tip:** locking to the channels your own APs use catches far more frames than cycling through all of them. A single channel, for example `{"cmd":"set","channels":[36]}`, means the node never misses a frame on that channel.

## Focus mode

Cycling finds **where** activity is, but on any one channel it catches only about 1 frame in 11. Focus mode closes that gap automatically:

- **Auto focus:** while cycling, the node stays on a channel for `focus_secs` (default 10 minutes) if either:
  - `focus_frames` deauth/disassoc frames (default 40) are seen on that channel within 10 seconds, or
  - any broadcast deauth is seen there.
- **Extended while active:** activity that stays above the trigger keeps the focus going. When it stops, the focus expires and cycling resumes.
- **Never overrides a lock:** auto focus never changes a manual single-channel lock.
- **Not from the sweep:** frames heard on a slow-sweep visit are reported as usual, but only channels in the list start an auto focus, so the sweep never pulls the node off your channels.
- **Manual focus:** `{"cmd":"focus",...}` locks a channel temporarily from outside, for example from the Pi bridge in response to a Watchtower alert.

Events:

```json
{"t":"focus","on":true,"ch":40,"why":"rate","frames":42,"secs":600}
{"t":"focus","on":false,"ch":40,"why":"expired"}
```

`why` is `rate`, `broadcast` or `manual` when a focus starts, and `expired`, `manual` or `rejected` when it ends. The heartbeat's `focus_ch` shows the current focus channel, or 0 for none.

One radio covers one channel at a time, so while focused the node hears nothing on other channels. For full coverage of both bands, use two nodes, one per band.

## Slow sweep

A channel list narrower than everything, such as your own APs' channels, leaves the other channels unheard: an impersonator of your network there would go unnoticed. With `sweep_s` set, every `sweep_s` seconds the node leaves its list for one dwell on a channel outside it, working through every 2.4 GHz channel (1 to 13) and every 5 GHz channel (36 to 64, 100 to 144 including DFS, 149 to 177) in turn, then comes back. Channels the radio rejects under the country code, such as 12 and 13 in the US, are skipped quietly.

At 10 seconds and the default 250 ms dwell, the list keeps about 97.5% of the listening time, and a full pass over the other channels takes a few minutes. A focus (auto or manual) pauses the sweep. The heartbeat shows `sweep_s` and `sweeps`, the number of visits so far. The Pi bridge turns the sweep on together with channel focus, unless `focus_sweep` is off.

## Wi-Fi Defense capture

Ragnar's Wi-Fi Defense tab can use the sensor instead of a USB adapter in
monitor mode: the Pi bridge passes it a `capture` command, and for the window
the sensor prints one line per management frame:

```json
{"t":"fstart","id":"a1b2","s":15,"ch":0}
{"t":"f","k":12,"s":"<sender>","d":"<receiver>","b":"<bssid>","ch":6,"r":-61,"ms":1234,"rc":7}
{"t":"f","k":8,"s":"<bssid>","d":"ff:ff:ff:ff:ff:ff","b":"<bssid>","ch":6,"r":-70,"ms":1300,"n":10,"ss":"Office WiFi","sec":"wpa2"}
{"t":"fdone","id":"a1b2","lines":812,"dropped":0,"secs":15,"ch":0,"why":"done","chs":[1,6,11,36]}
```

- **Fields:**
  - `k` is the management subtype: 0 association request, 2 reassociation request, 5 probe response, 8 beacon, 10 disassociation, 11 authentication, 12 deauthentication.
  - `p` is set when the frame is protected.
  - `rc` is the reason code (unprotected deauth and disassoc only).
  - `ms` is the time since the capture started.
  - Beacons and probe responses add the network name (`ss`) and its security (`sec`).
- **Beacons:** at most one per radio per second. `n` says how many beacons the line stands for.
- **Limits:** at most 400 lines a second. Beacons are dropped first, once the second has passed 300 lines, and `fdone` counts the frames dropped. Data frames are never sent, and probe requests only in a deep capture with the leak check on.
- **Channels:** with `ch` 0, the sensor keeps its channel plan, including any focus or sweep, and `chs` lists the channels it heard. With a channel number, it focuses there for the window (`"why":"capture"` in the focus line), then goes back to its plan.
- **Its own work** (deauth lines, AP reports, the detectors) carries on throughout.
- **Deep scan** (firmware 0.7.0): `"deep":true` in the command adds probe requests that name a network (`k` 4, with `ss`, no `sec`), only when the leak check (`pnl`) is on. Handshake messages come as `eap` lines meanwhile, see below. `fstart` says what's included: `"deep":true,"eapol":true,"probes":false`.

## Handshakes and saved networks

Firmware 0.7.0 also receives data frames, while `eapol` is on, and looks at each for a few bytes: anything that isn't an unencrypted EAPOL-Key frame of 400 bytes or less is dropped at once. Each 4-way handshake message becomes a **summary**:

```json
{"t":"eap","msg":1,"pmkid":true,"sta":"<device>","bssid":"<AP>","to_ap":false,"ch":11,"rssi":-61,"up_ms":123456}
```

- `msg` is the handshake message (1 to 4) from the Key Information bits; 0 for other EAPOL-Key frames (group key updates). `pmkid` says whether message 1 carries a PMKID.
- **Nothing crackable leaves the sensor:** no nonces, MIC, replay counter, key data or PMKID value. The bridge uses the summaries to spot PMKID grabbing and handshake capture.
- At most 20 lines a second; the rest are counted.

With the **leak check** on (`pnl`, off by default), probe requests that name a network, from the devices the bridge listed with `{"cmd":"pnl"}`, become lines too, each device and name at most once a minute:

```json
{"t":"probe","sta":"<device>","ss":"<network name>","ch":6,"rssi":-58,"up_ms":123456}
```

Other devices' probe requests never leave the sensor (except in a deep Wi-Fi Defense capture, above). The heartbeat adds `data` (data frames looked at), `eap`, `eap_dropped` and `probes`; the `cfg` line adds `"deep":true` and the two settings.

## Defaults

Set at build time with `idf.py menuconfig` → **Heimdallr**:

| Setting | Default |
|---|---|
| Channels | 1, 6, 11, 36, 40, 44, 48, 149, 153, 157, 161 |
| Dwell per channel | 250 ms |
| Country | US |
| Heartbeat | every 30 s |
| Aggregation window | 1 s |
| Auto focus trigger | 40 deauths on one channel in 10 s, or any broadcast deauth |
| Auto focus duration | 600 s |
| Slow sweep | off (the bridge turns it on with channel focus) |

## Frame validation

The radio sometimes hands over traffic whose first byte happens to look like a deauth. The firmware rejects a frame unless:

- the radio reports it was received without errors
- the To DS, From DS and More Fragments bits are clear, and the sender address isn't a group address
- the length is plausible for a deauth (128 bytes or fewer)
- **if protected:** the body starts with a valid CCMP/GCMP header (reserved byte 0, Ext IV bit set)
- **if unprotected:** the reason code isn't 0

In testing, a device near channel 149 sent regular bursts of non-Wi-Fi traffic whose first byte matched a deauth; the protected-frame header check removes them.

## Hardware test results (XIAO ESP32-C5, 2026-11-24)

| Check | Result |
|---|---|
| Boot, `hello`, `cfg`, heartbeats | Pass |
| Commands answered, settings saved | Pass |
| Reader attached late, no reset | Pass: output resumes, no stall |
| 5 GHz reception (ch 149) | Pass: about 49 management frames per second |
| False deauths after validation | 0 in 70 s on ch 149 (previously about 15 every 10 to 40 s) |
| Status LED heartbeat (GPIO27) | Pass: confirmed by eye |
| Real frames, 5 GHz (ch 149, locked) | Pass: 9 of a Windows laptop's PMF-protected disassocs to its AP (`netsh wlan disconnect`), correct addresses, valid CCMP header, RSSI about -43 dBm |
| Auto focus (trigger lowered to 3 for the test) | Pass: focused on ch 40 after 3 disassocs, then extended while activity continued |
| Manual focus, release, expiry | Pass: ch 149 released by command; ch 36 expired on time after 10 s |
| Auto focus expiring on its own | Not observed: activity kept extending it until the test ended it manually |
| Real frames, 2.4 GHz (cycling ch 1/6/11) | Pass: unprotected AP deauths with reason codes 6/7 to clients using randomized MACs (normal AP housekeeping) |

When flashing from a script, note that opening the port with DTR/RTS asserted can reset the C5 into download mode (`boot:0x8 (DOWNLOAD(UART0/USB))`, "waiting for download"). Unplugging and replugging recovers it.

## Known limits

- **Hopping misses frames.** While the node is on one channel, it misses the others.
- **No spoof scoring yet.** The node only reports; the Pi bridge scores. Spoof detection from beacon baselines and PMF is Phase 3.
- **APs only on channels it visits.** An AP is learned once the node hears its beacon, so with a short channel list it only learns the APs on those channels.
- **One radio, one channel at a time.** To cover 2.4 GHz and 5 GHz fully, use two nodes, each locked to one band.
