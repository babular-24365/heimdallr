# Heimdallr bridge (Pi side)

Runs on the Ragnar Pi. It reads a Heimdallr sensor on USB, names each device with what Ragnar already knows, and writes findings to Ragnar's Watchtower. Standard-library Python 3.7+; nothing to `pip install`.

See [Client identity](CLIENT-IDENTITY.md) for the local inventory schema,
name selection, data flow and change history.

## Sensor recovery

With Bridge 0.25.0 and patch 0.22.0, **Recover sensor** uses the existing
systemd update service and exclusive lock. It can restart a stopped Bridge.
Only the Bridge opens the port and resets known, silent sensors. The
two-minute reset cooldown survives a service restart. Recovery waits for
new reports and never starts a firmware flash.

## The bridge service

What it does:
1. **Finds the sensor on USB by itself.** It checks Espressif USB serial ports and keeps the one that answers Heimdallr's `hello`. After an unplug it keeps looking and reconnects when the sensor comes back.
2. **Names the devices** in each frame (see [Device names from Ragnar](#device-names-from-ragnar)).
3. **Logs every frame** to `/var/lib/heimdallr/frames.jsonl` (rotated at 20 MB, two old files kept). This file is outside Watchtower's folder on purpose.
4. **Writes findings** chosen by the alert profile to `/var/log/ragnar/heimdallr.jsonl`. Watchtower picks up any `.jsonl` file there, so no change to Ragnar is needed. The bridge creates this file as soon as it starts: Watchtower ignores whatever a file already holds the first time it sees it, so a file created by the first finding would lose that finding.
5. **Learns your APs** from the sensor's beacon reports and saves them in `/var/lib/heimdallr/aps.json`, so AP radios are named by their network with no config. List them with `python3 -m heimdallr_bridge.aps`. Radios not heard for 30 days are forgotten. With firmware 0.4.0 it also keeps each radio's signal baseline (`rssi_avg`, `rssi_dev`, `rssi_n`), exact last-heard times (`age_ms`), and AP restarts: a radio that stopped beaconing gets `gone_since`, and each return is kept in `restarts` (`{"down", "up"}`, the last five). Since 0.14.1 every change of a radio's security or PMF is kept in `sec_changes` (`{"ts", "sec": [was, now], "pmf": [was, now]}`, the last five), upgrades included, so a grade that moves can be explained; `--report` counts them for the last 7 days. A finding about an AP that stopped beaconing or came back within 3 minutes gets a note in its summary ("This AP restarted: it was silent for 50 s and came back 12 s ago …") and an `ap_restart` field; its severity stays. **Forget old radios** in Ragnar's Access Points forgets sooner: radios not heard for 15 minutes, an hour or a day (for example networks you've just switched off). It's a one-time request in the config (`forget_request`), counted from when you clicked, so applying it again after a restart changes nothing; radios still on air are re-reported within 10 minutes, and learned trust is kept so a radio of yours that was only quiet doesn't come back as an evil twin. **Start fresh** (Settings) goes further: it forgets the learned APs, PMF readiness, the timeline and the learned trust, then reopens the 15-minute learning window for your networks, and asks the sensor for its AP table (firmware 0.4.0 refills the list at once, leaving out radios that have gone; older firmware re-reports every radio it still hears within 10 minutes), so yours are learned again rather than alerted on. Settings, Trust / Untrust choices and device names stay.
6. **Records PMF readiness:** each device seen joining, its own PMF support, and its name from Ragnar, in `/var/lib/heimdallr/clients.json`. `python3 -m heimdallr_bridge.clients` prints, per network, which devices would lose Wi-Fi if PMF were required. A device that joined an AP with PMF turned off shows as "unknown", since some devices only offer PMF when the AP does.
7. **Knows your networks.** List them in `own_ssids` (or tick them under Settings in Ragnar's Heimdallr Nodes tab). Radios already broadcasting them are trusted, plus any heard in the next 15 minutes. After that:
   - a new radio on one of your existing APs (same first five address bytes) is trusted automatically, with a `low` finding
   - any other radio broadcasting your network name raises a `high` **evil twin** finding (`detector: "evil_twin"`), repeated hourly while it's heard and not trusted
   - `trusted_bssids` and `distrusted_bssids` (the Trust and Untrust buttons) override the learning
   - the evil-twin finding names any security or PMF difference from your network, e.g. `wpa2, no PMF (yours: wpa2, PMF optional)`
   - your trusted radios are watched for setting changes: a radio that switches back to settings it had within 10 minutes is two transmitters sharing its address (`own_ap_clone`, `high`); weaker security or PMF than before is `own_ap_downgrade` (`high`); any other security/PMF change is `own_ap_settings` (`low`). A channel change on its own is normal and not reported. Clone and downgrade repeat at most hourly per radio.
   - with firmware 0.5.0, **WPS** or **TKIP** turned on on one of your radios is a downgrade too ("now advertises weaker protection: WPS turned on"). Pressing the WPS button isn't. Moving from older firmware, which didn't report them, never reads as a change.
   Learned trust is kept in `/var/lib/heimdallr/trusted.json`.
   **Attacks beyond deauth** (firmware 0.5.0, `attacks.py`), written as findings unless the profile is Off:
   - `karma_ap` (high): one radio used 3 or more network names within a minute (the sensor sends the count, never the names)
   - `beacon_flood` (medium; high when a fake uses your network name): 30 or more radios first heard in a minute, 3 times the usual rate, half or more with random addresses; quiet for 10 minutes after the sensor starts or the slow sweep starts
   - `own_ap_channel_switch` (low) when one of your APs announces a channel switch; `csa_spoof` (high) when it stays on the old channel 10 s after the switch was due, or the announcement's signal is far from its usual one
   - `join_flood` (high for your APs, medium for others): 50 or more join requests from 20 or more devices in 10 s; restart notes apply
8. **Keeps a timeline per device** in `/var/lib/heimdallr/timeline.json`: when it joined which AP, roamed (and from where), was disconnected by the AP or left, with the reason in plain English. Repeats within a minute are merged with a count; 40 events per device, 300 devices, 7 days. Shown in the Timeline section of Ragnar's Heimdallr Nodes tab, or `python3 -m heimdallr_bridge.timeline [mac]`. The sensor hops channels, so it catches part of each device's story; channel focus catches far more.
   **Handshakes and saved networks** (firmware 0.7.0, `handshakes.py`): the sensor sends a summary of each 4-way handshake message (which one, and whether message 1 carries a PMKID; never anything crackable). For your own networks:
   - `pmkid_exposed` (low, once a day per radio): one of your radios puts a PMKID in handshake message 1 (PMKSA caching or fast roaming). Not an attack, but crackable offline with a weak password. The report card shows a **PMKID** badge on password networks.
   - `pmkid_harvest`: your AP sent message 1 with a PMKID to a device that never answered within 2 s, which is how PMKID-grabbing tools work. One is `medium` (the sensor may have missed a weak device's answer), 3 or more within a minute `high`.
   - `handshake_harvest`: a device completed 2+ handshake messages within 10 s of a deauth to it that wasn't your AP's own stale-session deauth: deauth-and-capture. `high`; `medium` when the deauth came from your AP at its own signal for another reason (a restart looks like that). After a genuine stale-session deauth the reconnect is normal and only counted.
   - `pnl_leak` (low, once a day per device), only with `pnl_check` on: one of your devices (fixed address) asked by name for 4+ networks that aren't yours within 5 minutes. The bridge sends the sensor the list of your devices; nobody else's requests are read.
   - `watch_handshakes` (default on) and `pnl_check` (default off) are the Settings tick boxes. The timeline shows "logged in (full handshake)" and "handshake started but not finished", which usually means a wrong password (noted when the device tries again, when the AP disconnects it within 10 s, or 30 s after message 2 with nothing more, since many APs reject a wrong password silently). A disconnect by the AP within 5 s of joining, with no handshake seen, says "right after joining: often a wrong password" (reasons 14, 15, 23) or "possibly" (reason 2).
9. **Can focus the sensor on your channels** (`focus_own_channels`). Deauth attacks on your network happen on your APs' channels, so listening only there catches far more. Turning it off restores the sensor's previous channel list. While focused, the **slow sweep** (`focus_sweep`, on by default) has the sensor visit one other channel every 10 seconds, so an impersonator of your network on another channel is still heard within a few minutes. It needs firmware 0.5.0 or later, and `--report` says when it's off or unavailable.
10. **Applies config changes live.** The bridge checks its config file every few seconds and applies changes to the alert profile, thresholds, AP names, your networks, trust and channel focus without a restart. The port, Ragnar's folder and file paths still need `sudo systemctl restart heimdallr-bridge`.
11. **Keeps a status file,** `/var/lib/heimdallr/status.json`: connected or searching, the port, the node name, firmware version and its latest heartbeat.
12. **Runs Wi-Fi Defense captures** (firmware 0.6.0, `capture.py`). With the Ragnar patch, Wi-Fi Defense can use the sensor instead of a USB monitor adapter. How it works:
    - Ragnar writes `capture-request.json` into `/run/heimdallr` (in memory; systemd creates the folder).
    - The bridge asks the sensor for the capture and writes its frame lines to `capture-<id>.jsonl`, then a closing `fdone` line.
    - Ragnar reads the file and deletes it.
    - If anything goes wrong (no sensor, older firmware, another capture running, a timeout, a disconnect), the file still ends with an `fdone` line carrying an `error`, so Ragnar shows why.
    - Frame lines carry neighbours' addresses and network names, so they never go to the frames log, the findings or `aps.json`. Files Ragnar never collected are removed after 10 minutes.
    - `status.json` keeps a summary of the last capture (`last_capture`).
13. **Checks for updates** (0.15.0, `updates.py`). Once a minute after it starts, then every 6 hours, it fetches `release.json` from this repository (one small file over HTTPS, at an address fixed in the code) and saves what it found to `/var/lib/heimdallr/updates.json`: the latest bridge, patch and firmware versions next to the installed ones, and whether this Ragnar is new enough for the latest patch. It only checks; nothing is downloaded or installed. `check_updates: false` turns the timed checks off; the tab's **Check for Updates** button still asks for one (`update_check_request`). A failed check keeps the last good answer and is tried again 15 minutes later.
14. **Updates itself and the Ragnar patch** (0.16.0, `selfupdate.py`), when the tab's **Update** button asks or with `sudo python3 -m heimdallr_bridge --update`. It runs the README's update steps with every check first: the latest versions from `release.json`; the checkout install.sh was run from (saved in `/opt/heimdallr/source`) must be on `main` with no local changes; the applied patch must come off cleanly with `~/heimdallr-nodes.patch`. Then `git pull --ff-only` (the new code must be the versions `release.json` names, and the new patch must fit Ragnar's own files, checked against its git index), install.sh (a copy of the old bridge is kept in `/var/lib/heimdallr/rollback`), and the patch swap, with a compile check of the patched Python and a check that Ragnar stays up after its restart. A "no" before anything changes leaves everything as it was; a failure after puts the old bridge or the old patch back (a failed patch step keeps the new bridge, which works with the old patch). git runs as the owner of the checkout and of Ragnar's folder. The tab writes `/var/lib/heimdallr/update-request.json`; `heimdallr-update.path` starts `heimdallr-update.service`, which runs the update as root outside the bridge's sandbox and writes its progress to `/var/lib/heimdallr/update-status.json`. Since 0.16.1 every update check also runs the updater's checks, read-only (`git --no-optional-locks`, so the sandboxed service writes nothing), and saves the answer in `updates.json` as `ready` (`{"ok", "problems"}`); the card shows it and hides the Update button while something's in the way.
15. **Flashes the sensor** (0.17.0, `selfupdate.FirmwareUpdater`, `firmware.py`), when the firmware card's **Update** button asks (`{"what": "firmware"}` in the request) or with `sudo python3 -m heimdallr_bridge --update-firmware`. Check: `release.json` names a newer firmware and its `firmware_sha256`, the sensor is connected and says it's an ESP32-C5, and esptool is installed (`/opt/heimdallr/esptool`, from install.sh). Download: `heimdallr-<version>-app.bin` from the GitHub release, at most 1 MB; its SHA-256 must match, and its image header must say ESP32-C5, project `heimdallr` and the expected version. Backup: the bridge stops (it holds the port) and esptool reads the app partition back (0x10000, 1 MB) to `/var/lib/heimdallr/firmware/previous-app.bin`, checked the same way; the sensor's USB serial number must still be the one seen before. Flash: esptool writes only the app at 0x10000, so the bootloader, the partition table and the settings in NVS stay; esptool verifies what it wrote. Verify: the bridge starts and must see the sensor answer with the new version within 2 minutes, or the copy is written back. The bridge is never left stopped. The pause is logged to the Watchtower log as a low `sensor_paused` finding with its times. Every update check also saves `fw_ready` (`{"ok", "problems"}`) in `updates.json` for the card.
16. **Updates Ragnar, keeping the patch** (0.18.0, `selfupdate.RagnarUpdater`), when the Ragnar card's **Update** button asks (`{"what": "ragnar"}`) or with `sudo python3 -m heimdallr_bridge --update-ragnar`. Check: `git fetch` in Ragnar's folder (as its owner); the newest commit on its branch must come after this one; the patch must be applied and come off cleanly with `~/heimdallr-nodes.patch`. Other changes in the folder (`git status` minus the patch's files; Ragnar writes its own config and databases there) are kept, unless the new Ragnar commit changes the same files: then nothing changes. Permission-only changes are ignored (`core.fileMode=false`), since Ragnar's installer runs `chmod -R 755` on its folder. When a newer Heimdallr release is out, the checkout is pulled and the bridge installed in the same run. The patch to put back must fit the new Ragnar, checked with `git apply --cached --check` against a scratch index (`GIT_INDEX_FILE`) read from the new commit; if it doesn't, nothing changes. Then: patch off, `git merge --ff-only`, patch on, a compile check, Ragnar's `scripts/post_update.sh --no-restart` (plus `--deps` when requirements.txt changed), `systemctl restart ragnar`, and Ragnar must stay up; otherwise the old commit (`git reset --keep`) and the old patch go back. Every update check also asks Ragnar's https `origin` for the newest commit on its branch (`git ls-remote`, read-only) and saves `ragnar.latest`/`ragnar.state` and `ragnar_ready` in `updates.json`.
17. **Pins the sensor for an Overwatch engagement** (0.20.0, `overwatch.py`). An engagement tool (Overwatch) writes `/var/lib/heimdallr/focus-request.json` (`focus_request_file`; root-owned, so written as root) while it runs an engagement: `{"engagement_id": "eng-42", "channel": 44, "secs": 600, "bssid": "02:aa:00:00:00:01"}` (`bssid` optional, `secs` 10-36000, default 600). The bridge reads it about once a second and sends the sensor `{"cmd": "focus", "ch": 44, "secs": 600}`: it stays on that channel for that long whatever the traffic, overriding its channel plan and auto focus (auto focus never takes over a pin; activity on the pinned channel can only extend it). Rewrite the file to renew; `{"off": true}` or deleting the file releases it at once. Every finding and frame-log line from the engagement's time gets `engagement_id`, `"overwatch": true` and `engagement_bssid`; an end-of-flood summary is matched by when its flood started, so it's tagged even when it lands after the release. The pin is sent again after a sensor restart or reconnect, and after a Wi-Fi Defense deep scan (which takes the radio while it runs) or the sensor's own timer ends it early. `status.json` shows the engagement under `overwatch`; a bad request is ignored, logged and shown there as `error`.
18. **Confirms a reconnect on a focused AP** (0.21.0, `handshakes.set_focus_bssid`). Reconnect-after-deauth detection (`handshake_harvest`) normally runs only for your own trusted networks. While an Overwatch focus with a `bssid` is active, the bridge turns it on for that one AP too (`FocusDesk.focus_bssid()` -> `HandshakeWatch.set_focus_bssid()`), for the life of the focus. It's detection enablement, not a trust assertion: the own-network PMKID advisories (`pmkid_exposed`, `pmkid_harvest`) stay own-network-only, nothing is reclassified, and it clears when the focus releases. The `handshake_harvest` finding is produced while the focus is active, so it carries the engagement's `engagement_id`.
19. **Runs a bounded Overwatch channel sweep** (0.21.1). A focus request may set `scan_sweep_s` instead of `channel`; the bridge temporarily enables the firmware's sweep outside its normal channel plan and disables automatic focus for the scan. It saves the previous sweep/focus settings in a recovery file, restores them when the request expires or is released, and restores them after reconnect if the bridge or sensor restarted during the scan. The firmware already knows the supported 2.4/5 GHz sweep list; no reflash is needed.
20. **Selects a per-install Ragnar patch channel** (0.21.2). `patch_channel` defaults to `ragnar-os`; an integration can set its own channel and checksum-verified catalog without forking the shared Bridge updater. The Ragnar update service keeps using the selected channel's patch through preflight, apply, health check and rollback.
21. **Refreshes the optional Ulfbehrt web runner during Bridge installs** (0.21.3). On an Ulfbehrt host with `/etc/heimdallr-red/runner.json`, the installer fast-forwards that integration checkout and installs its privileged web runner. Blue hosts have no such integration marker and use the normal Bridge install path.

It starts and stops with Ragnar (`ragnar.service`). It works with no config file at all.

### Install on the Ragnar Pi

With this repository cloned to `~/heimdallr` on the Pi (see the [installation guide](../README.md#install-heimdallr)):

```bash
cd ~/heimdallr/bridge && sudo bash install.sh
```

The installer:
- copies the bridge to `/opt/heimdallr/bridge`
- creates `/etc/ragnar/heimdallr.json` on first install, pointing at Ragnar's folder (an existing config is never overwritten)
- runs the self-test
- lets the locked-down service create SQLite's small `-shm` file under `<ragnar_dir>/data/networks`, which reading a WAL database can need (a drop-in in `/etc/systemd/system/heimdallr-bridge.service.d/`; the databases themselves are only read). If you change `ragnar_dir`, run the installer again.
- installs and starts `heimdallr-bridge.service`, tied to `ragnar.service` (or started at boot if there's no `ragnar.service`)
- for one-click updates (0.16.0): saves the checkout it was run from in `/opt/heimdallr/source` (only when it's a git checkout) and installs `heimdallr-update.path` and `heimdallr-update.service`, which run an update only when the tab asks for one
- for firmware updates from the tab (0.17.0): installs esptool 5.7.0 in its own virtual environment in `/opt/heimdallr/esptool` (needs internet once and Python 3.10 or newer; if it can't, it says so and everything else still works). Run again, it keeps an esptool of the right version.

Then:

```bash
journalctl -u heimdallr-bridge -f        # follow it
cat /var/lib/heimdallr/status.json       # current state
tail -f /var/log/ragnar/heimdallr.jsonl  # findings as Watchtower sees them
sudo bash install.sh uninstall           # remove (keeps config and logs)
```

To update: `cd ~/heimdallr && git pull`, then run `sudo bash install.sh` in `bridge` again. Config, trust and history are kept.

### Try it without installing

```bash
python3 -m heimdallr_bridge --self-test                    # check the alert rules
python3 -m heimdallr_bridge --stdout                       # live: print findings, write no files
python3 -m heimdallr_bridge --stdout --profile troubleshoot
python3 -m heimdallr_bridge --replay capture.log --stdout  # run a saved capture through it
sudo python3 -m heimdallr_bridge --test-finding            # check findings reach Watchtower
python3 -m heimdallr_bridge --report                       # setup report: versions, settings, counts
sudo python3 -m heimdallr_bridge --report --with-log       # plus the bridge log, addresses and names masked
sudo python3 -m heimdallr_bridge --why --ch 11 --since 10:00 --until 10:45   # why deauths there were HIGH
sudo python3 -m heimdallr_bridge --check-updates           # is a newer bridge, patch or firmware out?
sudo python3 -m heimdallr_bridge --update                  # install the latest bridge and patch (checks first, rolls back)
sudo python3 -m heimdallr_bridge --update-firmware         # flash the sensor with the latest firmware (keeps a copy, rolls back)
sudo python3 -m heimdallr_bridge --update-ragnar           # update Ragnar, keeping the Heimdallr patch (checks it fits first)
```

`--report` prints a setup report for testers and bug reports: versions (bridge, firmware, Ragnar, OS), USB serial devices (vendor/product IDs and names, never serial numbers), settings, and counts of APs, devices, timeline events and findings. It contains no MAC address, network name, IP address or device name, so it's safe to share as it is. `--with-log` adds the last 50 lines of the bridge's journal with MACs, IPs and every network and device name Heimdallr or Ragnar knows replaced by `MAC-n`, `IP-n`, `NAME-n`; that part is best-effort, so read it before sharing.

`--why` says why deauths counted as HIGH. It reads the frame log and checks every deauth/disassoc against the rule that rates your own APs' stale-session bursts `medium`, sender by sender: whether it's your radio, its reasons, its signal next to its beacons', and for each frame whether it fits or why not (not one of your trusted radios, a broadcast, another reason, a signal too far off). A flood is rated lower only when every frame in its 10 s window fits, so any frame that doesn't is enough to make it HIGH. `--ch` limits it to one channel; `--since` and `--until` take `HH:MM` (default: the last hour) and `--date` a `YYYY-MM-DD` day, all on the Pi's clock, which is often UTC while the web page shows your browser's time; since 0.19.0 `--why` names the time zone. Since bridge 0.13.2 each deauth in the frame log carries the verdict the bridge reached live (`fit`, `why`, and `base`, the beacon signal it compared with), and `--why` shows those: "its beacons then". Frames logged before that are checked against each radio's beacon signal as it is now, and `--why` says how many; if the sensor moved or restarted since, those can disagree with what the bridge decided at the time. It's read-only and safe to share as it is: MAC addresses are shortened to their last three bytes and no network names are printed. Explain on a deauth flood gives the command for that finding's channel and time. Since 0.14.2 each sender also lists its **bursts**: every 10 s stretch with a flood's worth of frames (`flood_frames`, 30), e.g. `07:02:10-07:02:19  34 frames: 12 at its signal, 22 a few dB off -> HIGH: fewer than half at its own signal`, so a HIGH whose frames all fit shows which burst tipped it. Bursts are grouped from their first frame, so their edges can differ a little from the bridge's sliding window. Since 0.14.3 it ends with one line about your window, such as `1 burst rated HIGH (1 with fewer than half at its own signal); 0 frames don't fit.`, and gives advice only when there's something to act on: what to do about frames that don't fit, or about a burst mostly off its AP's signal.

`--check-updates` runs the update check now, saves it like the service does, and prints each part's installed and latest version with what to run. It also works when the Heimdallr tab is missing: it says when the patch isn't applied, and when the latest patch needs a newer Ragnar. It installs nothing.

`--test-finding` appends one `medium` finding ("Heimdallr test finding: …") to the Watchtower log. Within Watchtower's poll interval (30 s by default) it should appear under **Network → Watchtower** and on the **Dashboard**. It's below Watchtower's default paging level (`high`), so it won't page. Clear it from Watchtower afterwards if you like.

Watchtower also skips anything written before Ragnar last restarted, by design, so a finding from before a restart won't appear there. It's still in the log file and in the Heimdallr Nodes tab.

Stop the installed service first (`sudo systemctl stop heimdallr-bridge`), since only one program can hold the sensor's port.

### Alert profiles

Set `alerts.profile` in the config, or `--profile` on the command line.

| Profile | What goes to Watchtower |
|---|---|
| `alert` (default) | Broadcast deauths: `medium` for a few, `high` from `broadcast_high_frames` in the window. Floods: `high` when one sender reaches `flood_frames`, or a channel reaches `channel_flood_frames` from several senders. Normal disconnects and roaming stay out. |
| `troubleshoot` | Everything in `alert`, plus every disconnect as an `info` finding: who left or was removed, which AP, and the reason code in plain English. For chasing drop-outs and roaming problems. |
| `off` | Nothing. The frame log still records everything. |

In any profile but `off`:
- `watch`: MACs or prefixes always reported (as `low`), for following one device.
- `ignore`: MACs or prefixes never reported.

**AP handshake floods are `medium`, not `high`.** An AP that keeps removing devices for handshake or authentication reasons is usually dealing with a wrong password or a security-settings mismatch, not an attack. So a flood counts as `medium` when both of these hold:
- the frames come from the AP itself (the sender is the BSSID), and
- every reason in the window is in `ap_handshake_reasons` (default 2, 15, 16, 17, 23).

It's reported with `detector: "deauth_ap_handshake"`, so it shows in Watchtower without paging and without joining Ragnar's Wi-Fi denial-of-service incidents. If any other reason shows up in the window, or the reason is hidden (protected frame), it goes back to a `high` `deauth_flood`. An attacker can fake reason codes, so set `ap_handshake_reasons` to `[]` to turn this off, or change `ap_handshake_severity`.

**Your own AP turning away devices with stale sessions is `medium` too.** Every morning, after breaks and after lunch, devices that wake up, come back in range or roam past an AP send data to it after it has dropped them, and the AP answers with deauths (reason 2, 6 or 7). A flood counts as `medium` `deauth_ap_stale` only when every frame in the window fits:
- it comes from one of your trusted radios, sent as the AP itself (the sender is the BSSID)
- its reason is in `ap_stale_reasons` (default 2, 6, 7) or `ap_handshake_reasons` (such as 15, a handshake timeout)
- its signal is no more than `ap_stale_max_db` (default 10) dB from that AP's beacons

and the burst as a whole is at the AP's signal: at least half its frames within the close margin, max(4, 2 x spread + 3) dB of its usual signal, or 6 dB of its last beacon before it has a baseline. A crowd walking between the AP and the sensor shifts some frames by a few dB; a transmitter elsewhere shifts all of them. Protected (PMF) frames from your AP, or from a device logging off it, fit too: devices drop a forged one, so they can't knock anyone off.

The summary ends "if the AP's own log doesn't show it, treat it as spoofed". One frame that doesn't fit (another sender, another reason, a broadcast, a signal further off) puts it back to a `high` `deauth_flood`. A channel-wide flood made only of your APs' stale-session deauths is `medium` the same way. Set `ap_stale_reasons` to `[]` to turn it off, or change `ap_stale_severity`.

**A neighbour's AP doing the same doesn't make it `high`.** Frames sent as an AP that isn't yours, but that the sensor hears beaconing, are judged by the same test against that AP's own beacons. A deauth under a neighbour's address can only disconnect the neighbour's own devices: yours ignore deauths from an AP they aren't joined to. So a burst of your APs' frames with a fitting neighbour stays `medium` (the summary counts the neighbours' frames), and a neighbour's burst on its own is `low` `deauth_neighbour_stale` (`neighbour_stale_severity`). A radio broadcasting one of your networks without being trusted, or one you marked as not yours, is never judged as a neighbour. A neighbour's frame that doesn't fit is still `high`.

**Bleed from a nearby channel doesn't count either.** On 2.4 GHz a strong AP is also heard, much weaker, while the sensor is tuned up to 5 channels away (6 and 11 overlap at their edges). A frame from a known AP that is further off its beacons than `ap_stale_max_db`, weaker than them, and heard on a 2.4 GHz channel other than the one the AP beacons on, is judged on its own channel and left out here. A forged copy on the wrong channel couldn't reach the AP's clients anyway. A burst of nothing but bleed isn't rated lower.

A standing alert repeats at most every `realert_s`; a jump in severity goes out at once. Since 0.19.0 a flood is followed after its first finding (which only says how many frames had come when it crossed the threshold): when no frames have come for `flood_end_s` (30 s; checked on each frame and each heartbeat), one more finding of the same kind and severity, with `"ended": true`, gives its full size: `frames` (all of them), `duration_s`, `peak` (the busiest window), `reported_frames`, `started`, `reasons` and how many `targets` and `senders`. It's skipped when the flood grew by less than one threshold's worth after its alert. Thresholds count frames in a sliding `window_s`, timed by the sensor's own clock, so frames that sat in a buffer still land in the right window.

Example findings (made-up addresses):

```json
{"ts":1795876659.0,"severity":"high","detector":"deauth_flood","summary":"Broadcast deauth from Lobby AP [02:aa:00:00:00:01] on ch 36: 12 frames in 10 s (reason 7: frame from a station that isn't associated)","src":"02:aa:00:00:00:01","target":"ff:ff:ff:ff:ff:ff","bssid":"02:aa:00:00:00:01","module":"heimdallr:c5-lobby","frames":12,"reasons":{"7":12}, ...}
{"ts":1795876702.1,"severity":"info","detector":"heimdallr_disconnect","summary":"CN-LT-01 [02:bb:00:00:00:02] left AP Lobby AP [02:aa:00:00:00:01] (disassoc, reason 8: station left the network) on ch 36, -61 dBm", ...}
```

`detector: "deauth_flood"` is the code Ragnar's incident engine already groups as Wi-Fi denial of service, and `bssid` is included so incidents can link the AP.

### Config

`/etc/ragnar/heimdallr.json`; every key is optional. See `heimdallr.example.json` for all of them.

| Key | Default | Meaning |
|---|---|---|
| `ragnar_dir` | `/home/ragnar/Ragnar` | Ragnar's folder, for device names |
| `port` | `null` (find automatically) | Pin a serial port, for example `/dev/ttyACM0` |
| `known` | `{}` | MAC or prefix → name: AP radios, and devices named with **Name** in Ragnar's Heimdallr Nodes tab |
| `alerts` | profile `alert` | Profile, thresholds, `watch` and `ignore` |
| `watchtower_log` | `/var/log/ragnar/heimdallr.jsonl` | Findings |
| `frames_log`, `frames_log_max_mb` | `/var/lib/heimdallr/frames.jsonl`, 20 | Every frame |
| `status_file` | `/var/lib/heimdallr/status.json` | State snapshot |
| `own_ssids` | `[]` | Your networks, for evil-twin alerts and "Your networks only" |
| `fresh_request` | `null` | Written by **Start fresh**: `{"at"}`. Carried out once (the bridge remembers `at` in the trust file): forgets APs, PMF readiness, the timeline and learned trust, and reopens the 15-minute learning window. |
| `forget_request` | `null` | Written by **Forget old radios**: `{"older_than_s", "at"}`. Radios not heard for `older_than_s` before `at` are forgotten (at least 10 minutes). |
| `findings_cleared_at` | `null` | Written by **Clear** on Findings: the time (Unix seconds). Display only: Ragnar hides findings up to it; the bridge keeps it and doesn't use it. |
| `trusted_bssids`, `distrusted_bssids` | `[]` | Radios you marked as yours or not yours |
| `focus_own_channels` | `false` | Listen only on your networks' channels |
| `focus_sweep` | `true` | While focused, still visit one other channel every 10 s (firmware 0.5.0 or later) |
| `trust_file` | `/var/lib/heimdallr/trusted.json` | Your radios, as learned by the bridge |
| `timeline_file` | `/var/lib/heimdallr/timeline.json` | Per-device join / roam / disconnect history |
| `aps_file` | `/var/lib/heimdallr/aps.json` | AP radios learned from beacons |
| `clients_file` | `/var/lib/heimdallr/clients.json` | Devices seen joining, with PMF support |
| `managed_bssids` | `[]` | Exact customer radios authorized for [local inventory only](CLIENT-IDENTITY.md#inventory-permissions). Leaves trust unchanged. |
| `client_inventory` | `{}` | Trusted or Managed radio to [local inventory file stem](CLIENT-IDENTITY.md#optional-offline-imports) mapping |
| `inventory_settings` | `{}` | [Global inventory settings](CLIENT-IDENTITY.md#global-inventory-settings) for sources, snapshot age and refresh interval |
| `inventory_request` | `null` | [Refresh or clear cached names](CLIENT-IDENTITY.md#inventory-maintenance) on config reload |
| `capture_dir` | `/run/heimdallr` | Wi-Fi Defense capture requests and files (in memory) |
| `rescan_s`, `silence_s` | 5, 90 | How often to look for the sensor; reconnect after this long without hearing from it |
| `sensors_file` | `/var/lib/heimdallr/sensors.json` | USB serial numbers of sensors that have answered. Only these are ever reset when they're plugged in but silent (at most once every 2 minutes) |
| `stuck_alert_s` | 300 | A known sensor silent this long, even after a reset: one medium `sensor_not_answering` finding asking for a replug |
| `check_updates` | `true` | Look for a newer release every 6 hours (check only; contacts GitHub) |
| `update_check_request` | `null` | Written by **Check for Updates**: `{"at"}`. Answered with one check, even with `check_updates` off |
| `updates_file` | `/var/lib/heimdallr/updates.json` | The last update check |

Most changes apply within a few seconds without a restart (see point 9 above); the port, `ragnar_dir` and file paths need `sudo systemctl restart heimdallr-bridge`.

### Sharing USB with the CYD and other devices

- **Ports in use are skipped.** Before opening a port, the bridge checks whether another program already has it open (Ragnar's CYD link, its wardriving monitor, a terminal). If so, it leaves it alone.
- **Ports it holds are locked.** It locks the port it uses, so programs that respect serial locks stay away.
- **Other Espressif boards are left alone.** They're asked for `hello` once and closed again if they don't answer as Heimdallr. They're never reset.
- **A deaf sensor is reset (bridge 0.13.3).** After the Pi reboots, a XIAO can keep running (light blinking) while its USB output stays stuck. If a sensor the bridge has talked to before (known by its USB serial number) is plugged in but sends nothing at all, the bridge restarts it through the USB port's control lines, the way flashing tools do, at most once every 2 minutes. If it's still silent 5 minutes later, a medium `sensor_not_answering` finding asks you to replug it.
- **The CYD is a different kind of device.** It uses a CP210x/CH34x USB chip, which the bridge doesn't look at, and Ragnar's CYD link doesn't look at the XIAO's built-in USB.
- **Not yet verified:** Ragnar's wardriving monitor also claims Espressif boards. Check on the Pi with wardriving on.

## Device names from Ragnar

`heimdallr_bridge/ragnar_devices.py` looks up each MAC address in a frame (sender, receiver, AP) and labels it. It only reads Ragnar's data and never writes to it.

| Source on the Pi | What it gives |
|---|---|
| `<ragnar>/data/networks/<network>/db/<network>.db`, table `hosts` | The devices behind Ragnar's network view: MAC, IP, hostname, vendor, network. One database per network Ragnar has scanned. |
| `<ragnar>/data/networks/.last_ssid` | The network Ragnar is scanning now (the active network) |
| `<ragnar>/data/asset_meta.json` | Names you assign in Ragnar's **Asset Inventory**. These take priority over hostnames, so naming a device in Ragnar names it in Heimdallr too. |
| `known` in Heimdallr's config | Your own MAC or MAC-prefix names. These win over everything else except Ragnar's exact matches. |
| `/var/lib/heimdallr/aps.json` | AP radios the sensor learned from beacons (network name, channel, security), saved by the bridge. Names APs with no setup. |

Each address gets one of these match types:

| `match` | Meaning |
|---|---|
| `exact` | Ragnar knows this MAC. The name comes from your Asset Inventory label, else hostname, else vendor and IP. |
| `config` | Matched a `known` entry; the longest prefix wins |
| `ap` | An AP radio the sensor heard beaconing, named by its network: `Office WiFi AP (5 GHz, ch 36)`. If Ragnar knows a device with the same first five bytes, `, radio of <that device>` is added. Adds `ssid`, `band`, `ch`, `sec` and `pmf`. |
| `near` | Same first five bytes as a device Ragnar knows (ignoring the locally-administered bit). Usually one of that AP's radios (BSSIDs). This is a heuristic. |
| `broadcast` | `ff:ff:ff:ff:ff:ff`, sent to everyone |
| `private` | A randomized (private) address not in Ragnar, typically a phone using privacy addressing |
| `unknown` | Not found |

**Active network.** Records from the network Ragnar is scanning now win over records from earlier scans. A device known only from an earlier scan is still named, because the sensor hears every network in range, but it's flagged:
- `"active_network": false` and `"last_seen"` are added to its entry.
- The label says where it came from, for example `192.168.50.23 (from the Guest WiFi scan, last seen 2026-11-20)`.

If `.last_ssid` is missing, there are no flags, and the live, most recent record wins.

**Names.** Asset Inventory label, else hostname, else "Vendor device (IP)", else IP, else the bare MAC.
- Ragnar's "unknown" values count as missing: `(Unknown)`, `(Unknown: locally administered)`, `Unknown (discovered by ping)` and the like.
- Hostnames lose local-domain suffixes (`.localdomain`, `.local`, `.lan`, `.home`, `.home.arpa`), and a name Ragnar stored several times (`a / a / a`) is shown once. Different names in one record are kept.
- Each MAC is its own device. Two devices with the same name (for example two MacBooks both called `Team-MBP`) both stay listed and are told apart by their MAC.

How it reads Ragnar:
- **Read-only, never blocking.** Databases are opened read-only (`mode=ro`). Ragnar runs them in WAL mode, so reads never block its scanner, and a write Ragnar hasn't finished is simply not seen yet.
- **Cached.** Data reloads at most once a minute.
- **Cleaned up.** Ragnar's placeholder addresses (`00:00:…`) are ignored.

**Limits:**
- Ragnar only knows devices on networks the Pi has scanned. **Clients of other networks or VLANs won't be found**; they show as `private` or `unknown`.
- Records from earlier scans can be out of date (IP addresses change, phones rotate private addresses). That's why they're flagged.
- If Ragnar's login and database encryption are turned on, the files may not be readable. Reading Ragnar's web API (`/api/network`, `/api/inventory`) would be the fallback, and it needs a login session.

### Look up names by hand

From inside the `bridge` folder:

```bash
python3 -m heimdallr_bridge.ragnar_devices list                       # active network only
python3 -m heimdallr_bridge.ragnar_devices list --all-networks        # every network scanned
python3 -m heimdallr_bridge.ragnar_devices list --network "Home WiFi" # one network
python3 -m heimdallr_bridge.ragnar_devices lookup aa:bb:cc:dd:ee:ff
python3 -m heimdallr_bridge.ragnar_devices annotate capture.log
```

- `list` prints the active network's name first.
- If Ragnar isn't installed at `/home/ragnar/Ragnar`, add `--ragnar-dir /path/to/Ragnar` **before** the command name (`... ragnar_devices --ragnar-dir /opt/Ragnar list`).
- To add AP names, add `--config heimdallr.json`. Copy `heimdallr.example.json` to `heimdallr.json` (it's in `.gitignore`) and put your APs' address prefixes under `known`.
- The commands may need `sudo`, or a user with read access to Ragnar's `data` folder.

`annotate` reads a Heimdallr capture (serial log lines; non-JSON lines are skipped) and prints each `df` line with `src_who`, `dst_who` and `bssid_who` added:

```json
{"t":"df","sub":"disassoc","src":"3c:22:fb:11:22:33","dst":"f0:9f:c2:10:20:3b", ...,
 "src_who":{"mac":"3c:22:fb:11:22:33","match":"exact","label":"Test laptop","name":"Test laptop","ip":"192.168.1.40","hostname":"ws-laptop","vendor":"Intel","network":"Home WiFi"},
 "dst_who":{"mac":"f0:9f:c2:10:20:3b","match":"near","label":"U6-Office (likely a radio of this device)", ...}}
```

## Tests

From this folder, using the standard library only:

```bash
python -m unittest discover -s tests -v
```

They use made-up MAC addresses, fake serial ports and a fake Ragnar data folder with the same layout. Two tests need Linux and are skipped elsewhere.

The bridge service tests cover:
- your networks: learning, same-AP radios, evil twins and repeats, PMF mismatches, clones and downgrades, Trust and Untrust, removal, persistence, live config reload, channel focus and restore, the slow sweep
- PMF readiness: the four states, joins and roams, naming, saving and forgetting, and the report
- device timeline: joins, roams, kicks and leaves, merging repeats, skipping broadcasts, naming, limits, persistence and expiry
- the setup report: versions, settings and counts, no identifying data, USB devices without serial numbers, and log masking
- learned APs: new and changed radios, hidden networks, saving, forgetting, naming, and `known` taking priority
- the alert profiles, thresholds, windows, repeats and escalation, `watch` and `ignore`
- the Watchtower finding format
- finding the sensor: skipping busy ports and other boards, keeping frames that arrive before `hello`, losing the device
- frame times from the sensor's clock, including after a sensor restart
- config defaults and merging, the status file, frame-log rotation, replay and the self-test

The device-name tests cover:
- the match types
- name priority and cleanup, including Ragnar's "unknown" values and repeated hostnames
- duplicate records across networks
- the active network: ranking, flags on earlier scans, and the `list` scopes
- reading while Ragnar holds an unfinished write
- that the database file is never modified
- reload caching
- the `annotate` command
