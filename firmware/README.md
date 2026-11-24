# Heimdall firmware (Phase 1)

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
{"t":"hello","fw":"heimdall","ver":"0.1.0","chip":"esp32c5","node":"heimdall-a1b2c3","up_ms":312}
{"t":"cfg","node":"heimdall-a1b2c3","dwell_ms":250,"channels":[1,6,11,36,40,44,48,149,153,157,161]}
```

Every 30 seconds:

```json
{"t":"hb","node":"heimdall-a1b2c3","up_ms":30312,"mgmt":1459,"frames":4,"dropped":0,"lines":3,"out_dropped":0,"ch":44,"n_channels":11,"heap":183000}
```

| Field | Meaning |
|---|---|
| `mgmt` | All management frames received cleanly, mostly AP beacons. This is the radio health check: it should climb steadily. |
| `frames` | Deauth/disassoc frames that passed validation |
| `dropped` | Frames lost because the internal queue was full (only during a heavy flood) |
| `out_dropped` | Lines skipped because no program on the host was reading the port. The firmware never stalls waiting for a reader. |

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

Errors appear as `{"t":"err","msg":"..."}`. For example, if a 5 GHz channel isn't allowed by the country setting, it's reported once and skipped.

## Commands

Type or send one JSON object per line:

| Command | Effect |
|---|---|
| `{"cmd":"hello"}` | Reprints the hello line |
| `{"cmd":"get"}` | Prints current settings |
| `{"cmd":"set","channels":[1,6,36],"dwell_ms":250,"node":"c5-lobby"}` | Changes settings and saves them on the board; every field is optional |
| `{"cmd":"reset"}` | Returns to the built-in defaults |
| `{"cmd":"debug","on":true}` | Adds the frame length and first 64 raw bytes (`"raw"`) to each `df` line, for checking unexpected frames. Not saved; off after a reboot. |

**Tip:** locking to the channels your own APs use catches far more frames than cycling through all of them. A single channel, for example `{"cmd":"set","channels":[36]}`, means the node never misses a frame on that channel.

## Defaults

Set at build time with `idf.py menuconfig` → **Heimdall**:

| Setting | Default |
|---|---|
| Channels | 1, 6, 11, 36, 40, 44, 48, 149, 153, 157, 161 |
| Dwell per channel | 250 ms |
| Country | US |
| Heartbeat | every 30 s |
| Aggregation window | 1 s |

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
| Capture of a real deauth | **Not yet confirmed** |

When flashing from a script, note that opening the port with DTR/RTS asserted can reset the C5 into download mode (`boot:0x8 (DOWNLOAD(UART0/USB))`, "waiting for download"). Unplugging and replugging recovers it.

## Known limits (Phase 1)

- **Hopping misses frames.** While the node is on one channel, it misses the others.
- **No spoof scoring yet.** Phase 1 doesn't score or flag anything; that's Phase 2 (Pi bridge) and Phase 3 (beacon baselines and PMF tracking).
- **Real-deauth capture not yet confirmed on hardware.** See the test results above.
