# Changelog

Heimdallr has three parts with their own versions: the **firmware** (on the
XIAO ESP32-C5), the **bridge** (the Pi service) and the **Ragnar patch** (the
Heimdallr Nodes tab and AI features). `python3 -m heimdallr_bridge --report`
shows all three.

Bridge versions before 0.5.0 are reconstructed from the history: the bridge
itself reported `0.1.0` until 0.5.0, so a report saying `0.1.0` means "older
than 0.5.0". Ragnar patches before 0.5.0 show as "applied (before 0.5.0)".

## Ragnar patch 0.24.0

- Live Pi test confirmed the Heimdallr software update applied the patch with
  Bridge 0.25.0 and firmware 0.7.1. A subsequent update from the Ragnar card
  moved Ragnar from `df8fce0` to `57c4613`, preserved 25 locally changed files,
  reapplied patch 0.24.0 and restarted Ragnar successfully. The card reported
  all three components up to date.
- A further live Ragnar-card update moved `57c4613` to `42cf0ef`, preserved
  25 locally changed files, reapplied patch 0.24.0 and restarted Ragnar.
  Upstream `main` matched `42cf0ef` when checked.
- The next live update moved `42cf0ef` to `ad076fa`, preserved 23 locally
  changed files, reapplied patch 0.24.0 and restarted Ragnar. Bridge 0.25.0
  was already current. Upstream `main` matched `ad076fa` when checked.
- A further live update moved `ad076fa` to `8b4f4a4`, preserved 23 locally
  changed files, reapplied patch 0.24.0 and restarted Ragnar. Bridge 0.25.0
  and firmware 0.7.1 remained current. Upstream `main` matched `8b4f4a4`.
- The latest live update moved `8b4f4a4` to `ccff587`, preserved 23 locally
  changed files, reapplied patch 0.24.0 and restarted Ragnar. Upstream `main`
  matched `ccff587` when checked.
- A subsequent live update moved `ccff587` to `086ccc7`, preserved 23 locally
  changed files, reapplied patch 0.24.0 and restarted Ragnar. Bridge 0.25.0
  and firmware 0.7.1 remained current. Upstream `main` matched `086ccc7`.
- Restore compatibility with Ragnar `456dd8d` while retaining support for
  `df8fce0`. Install the patch on the older checkout before updating Ragnar
  from the Heimdallr tab. The release minimum is `456dd8d` again.

## Ragnar patch 0.23.0

- Rebase the Heimdallr Nodes patch onto Ragnar `df8fce0`. Preserve the new
  `forseti_tab` import alongside the Heimdallr import.
- The patch and Ragnar chat tests pass against `df8fce0`. Bridge and firmware
  versions remain unchanged.

## Bridge 0.25.0 and Ragnar patch 0.22.0 (2026-12-18)

- The [first-install command](README.md#install-heimdallr) checks the Ragnar
  checkout, installs the Bridge and applies the patch. It preserves the
  saved copy and attempts to undo the patch if startup fails.
- Recover sensor checks USB, restarts the Bridge and verifies new reports.
  It shares the firmware update lock. Known silent sensors retain the
  two-minute USB reset cooldown across Bridge restarts.
- The [previous README](docs/Archive/README.md) preserves the hardware
  history and earlier instructions.

## Ragnar patch 0.21.0 (2026-12-17)

- Monitoring shows inventory coverage, radio counts, refresh time and
  expandable import warnings with Bridge 0.24.0 or newer.
- Settings adds source switches, timing, refresh, clear and restore
  controls above Updates. PMF Readiness respects disabled sources.

## Bridge 0.24.0 (2026-12-17)

- Configure local inventory sources, snapshot age and refresh interval in
  [inventory settings](bridge/CLIENT-IDENTITY.md#global-inventory-settings).
  Existing defaults and radio permissions stay in place.
- Bridge status includes aggregate device coverage and import warnings.
  Refresh and clear requests work through the config. Clearing keeps
  manual aliases and asset labels.

## Ragnar patch 0.20.1 (2026-12-17)

- Timeline adds Refresh, Clear list and Show all. Clearing hides devices
  in this browser until new activity. The Bridge keeps the event history.

## Ragnar patch 0.20.0 (2026-12-17)

- Monitoring groups your networks, the watch and ignore lists and the
  untrusted radio count. Save and undo changes separately on each tab.
  Settings shows the device inventory summary above Updates.
- Access Points and PMF Readiness use stacked rows on phones.

- With Bridge 0.23.0 or newer, Access Points shows the inventory class
  separately from Trust. Manage a customer radio or map a trusted radio
  to an existing local inventory file without changing detector settings.
- PMF Readiness shows the name source, available timestamps and MAC.
  Customer devices fall back to their MAC when scoped names are unavailable.

## Bridge 0.23.0 (2026-12-17)

- **Managed radios** allow customer inventory without granting network
  trust. The Bridge records the effective classification for each client.
  Explicit distrust blocks enrichment.
- Trusted and Managed radios can use local dnsmasq IPv4 leases and
  timestamped router or discovery snapshots. Imports require an explicit
  radio mapping. See the
  [offline import guide](bridge/CLIENT-IDENTITY.md#optional-offline-imports).

## Bridge 0.22.0 (2026-12-17)

- The local PMF readiness report prefers a full-MAC alias, then an asset
  label, then a hostname for clients on trusted radios. The Bridge preserves
  the source, vendor hint and inventory timestamp in an optional client
  record. See [the field and usage guide](bridge/CLIENT-IDENTITY.md).

## Bridge 0.21.0 (2026-12-09)

- **A focus confirms a reconnect on the AP it's watching.** Handshake-harvest
  detection (a device completing a reconnect right after a deauth) only ran for
  your own networks, because judging strangers' networks isn't the sensor's
  job. Now, while a focus with a `bssid` is active, that detection also runs for
  that one AP, for the life of the focus. It's detection enablement, not a trust
  assertion: the own-network PMKID advisories stay off for it, nothing is
  reclassified, and it ends when the focus releases. The resulting
  `handshake_harvest` carries the engagement's id like other focus-window
  findings. A Blue-only user who pins a suspect AP to watch for a
  deauth-and-reconnect against someone gets the same.
- No patch change. Install with the software card's **Update** button.

## Bridge 0.20.0 (2026-12-09)

- **Overwatch can pin the sensor and tag an engagement.** An engagement tool (Overwatch)
  writes `/var/lib/heimdallr/focus-request.json` with `engagement_id`,
  `channel`, `secs` and optionally `bssid`. The bridge pins the sensor to that
  channel for that long, whatever the traffic: a slow, targeted attack that
  never trips auto focus is still heard in full. Rewrite the file to renew;
  `{"off": true}` or deleting it releases the sensor.
- Every finding and frame-log line from the engagement carries its
  `engagement_id` (plus `"overwatch": true`), so Overwatch matches results by
  id instead of channel and time. End-of-flood summaries are matched by when
  the flood started, so they're tagged even when they land after the release.
- The pin comes back by itself after a sensor restart or reconnect, and after
  a Wi-Fi Defense deep scan borrows the radio.
- No patch change. Install with the software card's **Update** button.

## Bridge 0.19.0 (2026-12-09)

- **A flood's full size.** A flood's finding is written the moment it crosses
  the threshold, so it said "30 frames in 10 s" even for an attack that went
  on to send thousands. Now the bridge follows each flood it reported, and
  when no frames have come for 30 s (`flood_end_s`) it writes one more finding
  of the same kind and severity: "...: over, 3775 frames in 21 s (up to 929 in
  10 s); the first alert counted 30", with every device it hit. A flood that
  hardly grew after its alert gets none. Floods still going are wrapped up when
  the sensor restarts or reconnects, and keep going through a settings save.
  Found on the test bench: a directed deauth on 5 GHz was heard in full (about
  100 frames a second each way) and reported in a second, but the finding
  understated it about 30 times.
- `--why` says its times are the Pi's clock and names its time zone (often
  UTC), since the web page shows your browser's.
- No patch change: the tab shows the new finding like the others. Install with
  the software card's **Update** button.

## Bridge 0.18.2 (2026-12-07)

- **Fix:** the Ragnar card still blocked Update Ragnar on a standard install
  because of files Ragnar changes itself while it runs (its config, network
  databases and a script). Changes in Ragnar's folder now block the update only
  when the new Ragnar commit changes the same files; then nothing is changed
  and the message names them. Everything else stays exactly as it is through
  the update, and the Check step says how many such files there were.
- Install with the software card's **Update** button; patch 0.19.0 stays.

## Bridge 0.18.1 (2026-12-07)

- **Fix:** the Ragnar card said Ragnar's folder had changes in about a
  thousand files on a standard install, so Update Ragnar couldn't run.
  Ragnar's installer runs `chmod -R 755` on its folder, and git counted every
  file whose permissions changed. Heimdallr's git commands in Ragnar's folder
  now ignore permission-only changes (`core.fileMode=false`), as do the steps
  that update Ragnar. Real edits to Ragnar's files still block the update.
- Install with the software card's **Update** button; patch 0.19.0 stays.

## Bridge 0.18.0, Ragnar patch 0.19.0 (2026-12-07)

- **Update Ragnar from the tab, keeping Heimdallr.** Settings → Updates gets
  a third card, *Ragnar*, next to the other two (three in a row on a wide
  screen). It shows the Ragnar commit running against the newest on its
  branch, and its **Update** button runs the README's "When updating the
  Ragnar service" steps:
  1. **Check:** `git fetch` in Ragnar's folder; the patch is applied, comes
     off cleanly with `~/heimdallr-nodes.patch`, and is the only change in
     the folder.
  2. **Download:** the patch to put back (the applied one, or a newer
     Heimdallr release's) must fit the new Ragnar, checked in a scratch
     index. If it doesn't, nothing changes and the card says to wait for a
     Heimdallr patch that fits. Today that case removes the Heimdallr tab.
  3. **Bridge:** installed in the same run when Heimdallr has an update.
  4. **Ragnar:** patch off, fast-forward, patch on (its Python must
     compile), Ragnar's own `scripts/post_update.sh --no-restart` (with
     `--deps` when requirements.txt changed), restart, and Ragnar must stay
     up; if not, the old commit and patch go back. Python packages that
     post_update.sh upgraded stay upgraded.
- **Why:** Ragnar's own Update button sets local changes aside and puts them
  back. When Ragnar changed the lines the patch edits, the patch stays set
  aside and the Heimdallr tab disappears, with every Update button on it.
  Ragnar's own Updates card now says to use the Ragnar card instead (a note
  only; its button works as before).
- Each update check also asks Ragnar's GitHub repository for the newest
  commit on its branch (`git ls-remote`, read-only), and saves whether Update
  Ragnar could run (`ragnar_ready`) for the card. `--check-updates` prints
  both. By hand: `sudo python3 -m heimdallr_bridge --update-ragnar`.
- The update service's time limit is now 40 minutes, for Ragnar's
  dependency installs on a Pi.
- The first real run needs a new Ragnar commit upstream.

## Firmware 0.7.1 (2026-12-06)

- **Fewer handshake messages lost on busy mornings.** The sensor dropped
  about 3% of login (EAPOL) messages when many devices joined at once (57 of
  1,922 over one day). It now queues 96 instead of 32 and sends up to 60 a
  second instead of 20, still capped so a flood can't swamp the USB link.
  The heartbeat's `eap_dropped` count, shown by `--report`, tells whether
  it's enough.
- The first firmware that can be installed with the firmware card's
  **Update** button (bridge 0.17.0 and patch 0.18.0).

## Bridge 0.17.0, Ragnar patch 0.18.0 (2026-12-06)

- **Firmware updates from the tab.** When the Sensor firmware card has an
  update, an **Update** button flashes the sensor from the Pi, with no need
  to plug it into a computer:
  1. **Check:** release.json names a newer firmware and its checksum, the
     sensor is connected and is a XIAO ESP32-C5, and esptool is installed.
  2. **Download:** the release's app image (the file the web flasher
     writes). Its SHA-256 must match release.json, and it must be Heimdallr
     firmware for the ESP32-C5 with the version release.json names.
  3. **Backup:** the bridge stops, and the sensor's current firmware is
     read back and checked, to put back if needed.
  4. **Flash:** only the app (0x10000) is written, so the bootloader, the
     partition table and the sensor's settings stay. esptool checks what it
     wrote.
  5. **Verify:** the bridge starts and must see the sensor running the new
     version within 2 minutes; if not, the old firmware is written back.
  Nothing is watched while this runs (a few minutes). The pause is logged as
  a low finding with its start and end times. If even the rollback fails, the
  card says to use the web flasher, which always works because the
  bootloader isn't touched.
- **The firmware card says whether it could flash the sensor** after every
  check (**Ready for firmware updates from here**, or what's in the way), and
  `--check-updates` prints the same. By hand: `sudo python3 -m
  heimdallr_bridge --update-firmware`.
- **install.sh installs esptool 5.7.0** (Espressif's flashing tool) in its
  own virtual environment in `/opt/heimdallr/esptool`, without touching the
  system's Python. It needs internet once, and Python 3.10 or newer. If it
  can't be installed, everything else works and the card says to use the web
  flasher.
- release.json now carries `firmware_sha256`, the SHA-256 of the latest
  firmware's app image, from the release's SHA256SUMS.
- The first real test of this needs a firmware release newer than 0.7.0.

## Bridge 0.16.1, Ragnar patch 0.17.1 (2026-12-06)

- **The software card says whether one-click updates would work**, after
  every update check, even when everything is up to date: **Ready for
  one-click updates**, or what's in the way, with how to fix it. The checks
  are the updater's own, read-only: the checkout is on `main` with no local
  changes, `~/heimdallr-nodes.patch` exists and takes the applied patch off
  cleanly, and the patch is applied. The Update button stays hidden while
  something's in the way, so a problem is found before an update comes out,
  not when you press the button.
- `--check-updates` prints the same ("One-click updates: ready"), and
  `--update` with nothing to install says whether the next one could run.
- The updater now uses these shared checks, so the card and the updater
  always agree.
- First release that can be installed with the Update button (from bridge
  0.16.0 and patch 0.17.0).

## Bridge 0.16.0, Ragnar patch 0.17.0 (2026-12-06)

- **One-click updates for the bridge and the patch.** When the Heimdallr
  software card has an update, an **Update** button installs it. It runs the
  README's steps from your Heimdallr checkout, with every check made before
  anything changes:
  1. **Check:** the latest versions, a checkout of main with no local
     changes, and the applied patch coming off cleanly with
     `~/heimdallr-nodes.patch`.
  2. **Download:** `git pull --ff-only`. The new code must be the versions
     release.json names, and the new patch must fit this Ragnar.
  3. **Bridge:** install.sh, keeping a copy of the old bridge.
  4. **Patch:** swap it, check the Python compiles, restart Ragnar and make
     sure it stays up.
  A "no" at the check or download changes nothing. A failure later puts the
  old version back: the old bridge if install.sh fails, the old patch (with
  Ragnar restarted) if the new one doesn't go on, doesn't compile or Ragnar
  doesn't stay up. The card shows each step as it runs, and the page reloads
  when the patch changed. Firmware is still flashed from a computer.
- The button only asks: Ragnar writes a request file, and a new
  `heimdallr-update.path` unit starts `heimdallr-update.service`, which runs
  the update as root outside the bridge's sandbox. git runs as the owner of
  the checkout and of Ragnar's folder, so their files stay theirs. What to
  install always comes from release.json, never from the page.
- `sudo python3 -m heimdallr_bridge --update` does the same from the command
  line. install.sh now remembers the checkout it was run from
  (`/opt/heimdallr/source`) and installs the two units.
- **The first time, update by hand** to bridge 0.16.0 and patch 0.17.0
  (`git pull`, `install.sh`, swap the patch). Updates after that can use the
  button. If the bridge wasn't installed from a git checkout, the card says
  so and keeps showing the commands.

## Bridge 0.15.0, Ragnar patch 0.16.0 (2026-12-06)

- **Update check (check only).** Settings has an **Updates** section with two
  cards, **Heimdallr software** (bridge and patch) and **Sensor firmware**,
  each with a badge (Up to Date, 1 update, Needs attention) and a **Check for
  Updates** button. When something is newer, **How to update** gives the
  commands to run on the Pi, with your Ragnar folder filled in, or the web
  flasher steps for the firmware. Nothing is downloaded or installed.
- The bridge fetches one small file, `release.json` from this repository,
  once a minute after it starts and then every 6 hours. It lists the latest
  bridge, patch and firmware versions and the oldest Ragnar commit the latest
  patch fits. The address is fixed in the bridge; nothing the tab sends can
  change it. **Check for updates automatically** (on by default, the
  `check_updates` config key) turns the timed checks off; the buttons still
  work. Each check is saved to `/var/lib/heimdallr/updates.json`.
- **"Needs attention"** when the latest patch needs a newer Ragnar than the
  one installed: the card says to update Ragnar first.
- **`python3 -m heimdallr_bridge --check-updates`** runs the same check from
  the command line and prints what to run. It works when the tab is gone,
  for example after a Ragnar update the patch doesn't fit yet, and says so
  when the patch isn't applied.
- `--report` has an **Update check** line, and the versions line under the
  sensor says **update available** when something is behind.

## Ragnar patch 0.15.3 (2026-12-04)

- **Rebased onto Ragnar `456dd8d`** (PierreGode/Ragnar#1137), which patch
  0.15.2 no longer fit: PierreGode/Ragnar#1136 added attack-tool
  fingerprints to Wi-Fi Defense next to where the patch adds its
  neighbour-twin rating. Patch 0.15.3 needs `456dd8d` or newer; 0.15.2 fits
  `964cb09` to `d3c3b1f`.
- **Wi-Fi Defense with the sensor says what it can't check.** The new
  fingerprints read sequence numbers, frame durations, beacon clocks, raw
  beacon contents and drone Remote ID, which the sensor doesn't send. They
  don't break on sensor scans (tested), and the mdk4 fingerprint works from
  frame kinds and reasons alone. For the rest, the scan's note says "not
  checked with the sensor: attack tools named from sequence numbers or frame
  durations, forged beacons, BSSID clones and drone Remote ID", and the AI
  analysis is told never to call those checked or clean.

## Bridge 0.14.3 (2026-12-03)

- **`--why` ends with what happened in your window**, not a fixed legend.
  The old closing lines were the same for everyone and could contradict the
  bursts above them ("Every frame fits: floods are rated lower" under a
  burst rated HIGH). Now one line counts the bursts rated HIGH and why, and
  the frames that don't fit; advice follows only when it applies: frames
  that don't fit (trust the sender if it's yours, else treat it as an
  attack), or a burst mostly off its AP's signal (a busy moment at the AP,
  or someone sending as it from elsewhere: if you can't account for it,
  treat it as an attack).

## Bridge 0.14.2, Ragnar patch 0.15.2 (2026-12-03)

- **`--why` lists each burst.** Every 10 s stretch with a flood's worth of
  frames from one sender, with how many were at the AP's own signal and how
  it was rated. This morning's 07:02 HIGH had every frame fitting; it was
  HIGH because fewer than half of one burst were at the AP's own signal,
  which `--why` couldn't show until now.
- **Explain knows frames sent to an address that never beaconed.** A
  device that sends disassociations to an address the sensor has never
  heard as an access point (here a device reconnecting after a power blip,
  to `22:22:22:22:22:22`) is dropping a leftover or placeholder connection:
  it can only disconnect itself. The rating stays as it was.
- **PMF Readiness says since when.** "Devices seen joining since <date>":
  devices that have stayed connected appear only when they next rejoin, so
  a short list isn't a full inventory.
- **The Timeline's device and event lists scroll on their own** once they
  pass about 12 devices, instead of stretching the whole page. Their height
  limit (and three column widths) used Tailwind sizes that Ragnar's prebuilt
  stylesheet doesn't include, so the browser ignored them; they're inline
  styles now, and a test keeps such sizes out of the patch.

## Bridge 0.14.1, Ragnar patch 0.15.1 (2026-12-03)

- **Transition mode grades Good.** A WPA2/WPA3 transition network was graded
  Fair, below plain WPA2 (Good), though it's never weaker than WPA2 alone:
  devices that can use WPA3 do. It now grades Good and keeps its badge,
  whose note says an attacker can still push devices down to WPA2 and that
  WPA3 only is Strong once PMF Readiness shows every device can.
- **Security changes are noted, upgrades too.** On the remote site a
  network went from Good to Fair overnight with nobody touching the AP: all
  its radios read WPA2/WPA3, but nothing recorded when that changed, because
  only weaker settings raise a finding. The bridge now keeps each radio's
  last five security or PMF changes (`sec_changes` in `aps.json`), Access
  Points shows "changed 3 h ago: wpa2 → wpa2/wpa3" under a radio of yours
  for a week (amber after three changes, which suggests the sensor is
  misreading it), and `--report` counts them.
- Patch 0.15.1 needs Ragnar `964cb09` or newer, like 0.15.0.

## Firmware 0.7.0, bridge 0.14.0, Ragnar patch 0.15.0 (2026-12-03)

Tested for a day on the office Pi 5: two busy mornings, wrong-password
tests, deep scans with and without the leak check. Patch 0.15.0 needs Ragnar
`964cb09` or newer (Ragnar added a Forseti source next to Heimdallr's in
`watchtower.py`); on an older Ragnar, keep patch 0.14.0 until you update it.
Bridge 0.14.0 includes 0.13.3's sensor reset.


- **Handshakes, PMKIDs and saved-network leaks** (design section 13). The
  sensor now also looks at data frames and sends a summary of each 4-way
  handshake message: which message, and whether message 1 carries a PMKID.
  Never anything crackable: no nonces, MIC, key data or PMKID values leave
  the sensor. New findings for your networks:
  - `pmkid_exposed` (low): your AP hands out a PMKID; a **PMKID** badge on
    the report card for password networks
  - `pmkid_harvest` (medium, high for 3+ in a minute): its PMKID went to a
    device that never answered, as PMKID-grabbing tools do
  - `handshake_harvest` (high; medium when the deauth was your AP's own, at
    its signal): a device logged in again right after a deauth that wasn't
    your AP's stale-session deauth
  - `pnl_leak` (low): one of your devices asks for 4+ networks that aren't
    yours by name. **Off by default**: tick "Check for leaked saved-network
    names" in Settings. Only your devices with fixed addresses are read; the
    names never reach the AI.
- **Wi-Fi Defense deep scan with the sensor.** Tick Deep scan with the sensor
  chosen: its handshake summaries (and, with the leak check on, probe
  requests) are turned into frames for Ragnar's own wifiwatch, so its PMKID
  harvest, handshake harvest and PNL leak cards work as with a USB adapter.
  Ragnar's ratings stay; a "Heimdallr:" note is added where Heimdallr reads a
  card differently (a PMKID is an AP setting; a handshake after your own AP's
  stale-session deauth is a normal reconnect), for adapters too.
- **Timeline:** "logged in (full handshake)" and "handshake started but not
  finished", usually a wrong password. The note appears when the device
  tries again, when the AP disconnects it right after messages 1-2, or 30 s
  after message 2 with nothing more: in the office test the AP rejected
  wrong passwords silently and the phone moved to another network, so the
  last attempt was never noted. Notes are dated when the attempt started and
  listed in time order. A disconnect by the AP within 5 s of
  joining, before any handshake was seen, says "right after joining: often
  a wrong password" (reasons 14, 15, 23) or "possibly" (reason 2, which is
  also an ordinary expired session). In the office test a phone given a
  wrong password was disconnected 4 times with reason 2 one second after
  joining, and the timeline said nothing about the password.
- `python3 -m heimdallr_bridge.timeline | head` no longer ends in a
  `BrokenPipeError`, and an event kind the reader doesn't know prints by name
  instead of as "left: None".
- **Settings:** "Watch handshakes" (on) and "Check for leaked saved-network
  names" (off, asks before turning on). `--report` shows both, and the
  sensor's data-frame and handshake counters.
- Explain gets facts and a fixed Check line for each new finding, and for
  bridge 0.13.1's `deauth_neighbour_stale`.
- Needs all three: reflash (firmware 0.7.0), update the bridge and the patch.

## Bridge 0.13.3 (2026-12-02)

- **A sensor that goes deaf after a reboot is reset automatically.** After
  the remote Pi 4 rebooted (a Ragnar update), the XIAO kept blinking but
  sent nothing over USB, and the tab said "Bridge searching" until someone
  replugged it. A reset through the USB port's control lines (DTR low, RTS
  pulsed, as the flashing tools do) brought it back without a replug. The
  bridge now remembers each sensor that has answered by its USB serial
  number (`/var/lib/heimdallr/sensors.json`) and, if one is plugged in but
  sends nothing at all, resets it, at most once every 2 minutes. Other
  Espressif boards on the Pi (an ESP-SDR, a Huginn) are never reset.
- **"Sensor not answering" finding.** If a known sensor is still silent
  after a reset for 5 minutes (`stuck_alert_s`), one medium
  `sensor_not_answering` finding says so and asks for a replug, so a deaf
  sensor is never silent. `--report` shows it too.

## Bridge 0.13.2 (2026-12-02)

- **`--why` shows what the bridge decided at the time.** It used to check
  old frames against each radio's beacon signal as it is now. After the
  office XIAO was replugged that signal moved by up to 9 dB, and `--why`
  called frames that had fit at 08:33 "too far off". Each deauth in the
  frame log now carries the live verdict (`fit`, `why`, `base`), and
  `--why` replays it. Frames logged before 0.13.2 are still checked against
  today's signal, and `--why` says how many.

## Bridge 0.13.1 (2026-12-02)

- **A neighbour's AP clearing its own stale sessions no longer makes your
  APs' burst HIGH.** In the office's morning arrival, 46 frames from a
  neighbour's printer (Wi-Fi Direct, barely in range) turned 613 fitting
  frames from the owner's six radios into a HIGH flood. Frames sent as an AP
  the sensor hears beaconing but that isn't yours are now checked by the same
  test against that AP's own beacons. A deauth under a neighbour's address
  can only disconnect the neighbour's devices, so with your APs' burst it
  stays `medium`, and on its own it's `low` (`deauth_neighbour_stale`).
  Radios broadcasting one of your networks without being trusted are never
  treated as neighbours. A neighbour's frame that doesn't fit is still HIGH.
- **Channel bleed is judged on the AP's own channel.** In the morning break,
  one frame from the owner's channel-6 AP, heard on channel 11 30 dB below
  its beacons, made a HIGH flood out of 508 fitting frames. A 2.4 GHz frame
  from a known AP heard on another channel and weaker than its beacons is
  now left out of that channel's rating; `--why` says "heard from its own
  channel (ch 6), judged there".
- New setting `neighbour_stale_severity` (default `low`).

## Bridge 0.13.0 and Ragnar patch 0.14.0 (2026-12-01)

- **`--why`: why deauths counted as HIGH.** `sudo python3 -m heimdallr_bridge
  --why --ch 11 --since 10:00 --until 10:45` (in `/opt/heimdallr/bridge`)
  reads the frame log and checks every deauth against the rule that rates
  your own APs' stale-session bursts `medium`, sender by sender: your radio
  or not, reasons, signal next to its beacons', and why each frame did or
  didn't fit. It found the untrusted printer and the crowd-shifted signals
  behind the office's after-break HIGH flood in one run. Read-only and safe
  to share: short MACs, no network names. The bug-report form asks for it
  for unexpected deauth alerts.
- **A fixed Check line under more Explain answers.** Like the stale-session
  one, Heimdallr (not the AI) adds the check only the owner can do, for
  deauth floods, broadcast deauths, handshake disconnects, evil twins,
  downgrades, clones, fake channel switches, Karma APs and beacon and join
  floods. Each says what to do if it can't be accounted for. On a deauth
  flood it also gives the `--why` command for that finding's channel and
  time. The model is told not to write a Check section of its own.
- Update the bridge and the patch; no firmware update needed.

## Ragnar patch 0.13.3 (2026-12-01)

- **The AP-log check is now fixed text, not the AI's.** With 0.13.2's "if
  the log shows none, it's spoofed", the local model claimed the AP's log
  *was* missing the disconnects (it has never seen the log) and called the
  frames both spoofed and normal. Small models turn conditionals about data
  they don't have into facts. Now:
  - the model is told it doesn't have the AP's log and must never say what
    it shows, and the "if the AP's own log doesn't show it" clause is
    removed from the summary it sees
  - Ragnar adds a fixed **Check (added by Heimdallr, not the AI)** line under
    every Explain answer for a `deauth_ap_stale` finding: look in the AP's
    log; there means normal, missing means spoofed, an attack
- Update the patch only.

## Ragnar patch 0.13.2 (2026-12-01)

- **Explain reads the AP-log check the right way round.** Testing 0.13.1 on a
  local model, Explain got the verdict right but wrote that an AP log
  *without* the disconnects "would further support the normal behavior":
  backwards, since no log entry means the AP didn't send them and they were
  spoofed. The fact and the prompt now spell out both outcomes: disconnects
  in the AP's log confirm it; none means spoofed, an attack.
- Update the patch only.

## Bridge 0.12.1 and Ragnar patch 0.13.1 (2026-12-01)

- **Explain no longer calls your AP "misbehaving" for stale sessions.** On a
  `deauth_ap_stale` finding it once read reason 6 ("not authenticated") as a
  sign of unauthorized devices, called the AP misbehaving and suggested
  disabling deauthentication. Explain now gets a verified fact: every frame
  came from your own AP at its own signal, the AP is working correctly, and
  the reason describes the session, not the device. The prompt adds "normal
  AP behaviour" as a verdict and never recommends disabling deauthentication.
  It's still spoofing if the AP's own log shows no such disconnects.
- The stale-session summaries say "at **about** the signal of its own
  beacons", since 0.12.0 lets some frames be a few dB off.
- Update the bridge and the patch; no firmware update needed.

## Bridge 0.12.0 (2026-12-01)

- **Stale-session floods after a break stay `medium`.** At the end of the
  office's morning break, a channel flood of 137 frames from 4 senders was
  `high`, though nearly every frame was one of the owner's APs turning away
  devices (reason 6 or 7). What didn't fit 0.11.0's rule:
  - some frames 6 to 8 dB off the AP's beacons, from people walking between
    the AP and the sensor (the margin was 5 dB for these very steady APs)
  - reason 2 and reason 15 frames from the same AP
  - PMF-protected frames from the AP, and one from a device logging off
  - a printer's Wi-Fi Direct radio that isn't a trusted AP
- Now every frame may be up to `ap_stale_max_db` (10) dB from the AP's
  beacons, as long as at least half the burst is within the close margin.
  Reason 2 joins 6 and 7, and the `ap_handshake_reasons` (such as 15) fit when
  they come from your AP. Protected frames from your AP, or from a device
  logging off it, fit too: devices drop forged ones. An untrusted sender, a
  broadcast, another reason or a frame further off still makes it `high`.
- Wi-Fi Direct on printers: trust the radio in Access Points if people print
  over it, or better, turn it off if nobody does.
- Only the bridge changes: no firmware or patch update needed.

## Bridge 0.11.0 (2026-12-01)

- **Your own AP turning away devices with stale sessions is `medium`, not
  `high`.** Seen every workday in a busy office: at arrival and after lunch,
  laptops waking from sleep and phones coming back in range send data to an
  AP that has already dropped them as idle, and the AP answers each frame
  with a deauth (reason 6 or 7). Up to 60 frames to 6 devices in 10 s read as
  a HIGH deauth flood. Now it's a `deauth_ap_stale` finding at `medium`, but
  only when every frame in the window:
  - comes from one of your trusted radios, sent as the AP itself
  - has reason 6 or 7, readable (not hidden by PMF)
  - arrived at about the signal of that AP's own beacons (the same margins
    as Explain's signal check)
  The summary says so and ends with "if the AP's own log doesn't show it,
  treat it as spoofed". One frame that doesn't fit (another sender or
  reason, a signal off the AP's, a broadcast) puts the window back to a
  `high` `deauth_flood` at once. The same applies to a channel-wide flood
  made only of your APs' stale-session deauths. Set `ap_stale_reasons` to
  `[]` to turn it off, or change `ap_stale_severity`.
- Only the bridge changes: no firmware or patch update needed.

## Firmware built by GitHub Actions (2026-11-30)

- The firmware images are now built from source by GitHub Actions, in
  Espressif's ESP-IDF Docker image (`espressif/idf:v5.5.6`), and published
  as a [GitHub Release](https://github.com/babular-24365/heimdallr/releases)
  for each `fw-<version>` tag, with their SHA-256. The web flasher installs
  the latest release. Binaries are no longer committed.
- The build is reproducible (`CONFIG_APP_REPRODUCIBLE_BUILD`), so anyone can
  rebuild a release and compare: see
  [Verify a release](flasher/README.md#verify-a-release). This changes the
  image's bytes, not what the firmware does, so the release stays 0.6.0.

## Firmware 0.6.0, bridge 0.10.0, Ragnar patch 0.13.0 (2026-11-30)

- **Wi-Fi Defense without a USB adapter.** Ragnar's Wi-Fi Defense tab can
  use the Heimdallr sensor instead of a USB adapter in monitor mode: choose
  **Heimdallr sensor (XIAO)** under Monitor adapter and press Scan. Every
  Wi-Fi Defense detector works the same as with an adapter: deauth and
  beacon floods, evil twins, Karma, auth floods, attack-tool SSIDs, ESP32
  soft-APs and spoofed BSSIDs. So do the HaleHound verdict, the Report,
  Analyze with AI, Continuous, Trust current APs and the 24/7 watch. The
  status line names the sensor, lists the channels it heard, and says if it
  dropped any frames. Airtime & link quality, Client isolation and the deep
  scan still need a USB adapter, and the sensor can't hear 6 GHz.
- Firmware: `{"cmd":"capture","s":15,"ch":0,"id":"..."}` prints one short
  line per management frame for the window:
  - which frames: deauth, disassoc, auth, (re)association request, probe
    response, and beacons (one per radio per second, with a count)
  - at most 400 lines a second, with a count of any dropped
  - given a channel, it stays on it for the window, then goes back to its
    channel plan
  - its own detection keeps running the whole time
  - the cfg line says `capture: true`
- Bridge:
  - takes Wi-Fi Defense capture requests from Ragnar in `/run/heimdallr`
    (in memory: a new `RuntimeDirectory` in the systemd unit) and writes the
    frame lines there
  - Ragnar deletes each capture after reading it
  - frame lines never reach the frames log, the findings or `aps.json`
  - `status.json` gets `last_capture`
- Patch:
  - new `heimdallr_capture.py`
  - small hooks in `wifi_defense.py` (the adapter list, scans, and clear
    messages for monitor mode, airtime and isolation)
  - small hooks in `ragnar_modern.js` (the adapter's name and the status
    line)
  - **beacon-flood rule** (found in the first office test, applies to USB
    adapters too): randomized BSSIDs that belong to a radio heard in the same
    scan (enterprise guest/IoT networks) no longer count as fake APs, and the
    randomized share is also checked per band, so a one-band flood can't
    hide behind a busy other band. The card names the band and its busiest
    channel, and Access Points seen gets a Band column
  - **evil twins on networks that aren't yours** (same test): Trust current
    APs trusts every network it hears, so a neighbour's new radio read as a
    critical evil twin. With your networks set in the Heimdallr Nodes tab,
    it's now a warning on networks that aren't yours ("press Trust current
    APs to add it; if you can't identify it, treat it as an evil twin").
    Your own networks stay critical, and nothing changes without the list
- **Tested on hardware** (2026-11-30, a busy office, Raspberry Pi 5, Ragnar
  `3e1688f`): the TESTING checks 5b, 7 and 7b all pass. No frames dropped
  over 165,000 in 1.3 hours; a 60 s scan pinned to one channel sent about
  75 lines a second, well under the 400 limit. Not yet tried: pinning a
  5 GHz DFS channel, and a 24-hour run with this firmware.

## Firmware 0.5.0, bridge 0.9.0, Ragnar patch 0.12.0 (2026-11-29)

- **Network report card** at the top of Access Points: one line per network
  of yours with a grade (weak / fair / good / strong) set by its weakest
  radio, what caused it, and when its radios differ ("1 of 4 radios differ:
  WPS on"). **Show radios** narrows the list to that network, the radios
  behind the grade first. Each radio gets badges in the Security column
  (WPS on, WPS active, TKIP, Transition, Open, WEP/WPA1, 802.11r, WPS
  locked), each with why it matters and the fix on hover. The card says what
  a grade can't see: the password's strength and the Enterprise login
  method. **Explain with AI** gives a short assessment with fixes in order;
  the Dashboard's Wi-Fi sensor section and the chat assistant get the grades.
- The sensor now reads **WPS** (on, and whether someone just pressed the
  button), **WPS locked**, **TKIP** and **802.11r** from beacons. WPS or TKIP
  turned on on one of your radios raises `own_ap_downgrade`, like weaker
  security or PMF. `--report` counts them.
- **Four new detectors**, each a finding like the deauth ones (Watchtower,
  Dashboard, Explain, Clear; nothing in the Off profile), each naming its
  innocent cause:
  - `karma_ap` (high): one radio using 3 or more network names within a
    minute, the signature of Karma / MANA rogue APs. The names themselves are
    never recorded: they're networks other people's devices remember.
  - `beacon_flood` (medium, high if a fake uses your network name): 30 or
    more new radios in a minute, 3 times the usual rate, half or more with
    random addresses. Quiet for 10 minutes after the sensor starts and when
    the slow sweep starts. Fakes beyond the first 30 a minute aren't added to
    Access Points.
  - `own_ap_channel_switch` (low) when one of your APs announces a channel
    switch (radar on a DFS channel, auto-channel), and `csa_spoof` (high)
    when it's fake: the AP was still beaconing on the old channel 10 s after
    the switch was due, or the announcement's signal is far from the AP's
    usual one.
  - `join_flood` (high for your APs, medium for others): 50 or more join
    requests from 20 or more devices in 10 s. While an AP is flooded, its
    made-up devices aren't added to PMF Readiness.
- **Tested on hardware** (2026-11-30, released together with 0.6.0): the
  report card, badges and the sweep work as described. Karma, beacon floods,
  join floods and fake channel switches have unit tests and gave no false
  alarms in the first hours in a busy office, but haven't been tried against
  a real attack tool or run for a full day yet.

- **Slow sweep with channel focus:** channel focus listens only on your
  networks' channels, so an impersonator of your network on another channel
  went unheard. Now, while focused, the sensor visits one other channel every
  10 seconds for one dwell, working through every 2.4 and 5 GHz channel
  (DFS included) in turn, so it hears radios elsewhere within a few minutes.
  It costs your channels about 2.5% of listening time. An AP of yours that
  moves to a channel outside the focus is found the same way, and the focus
  follows it.
- **On unless you turn it off:** Settings has **Still sweep the other
  channels, slowly** under channel focus (`focus_sweep` in the bridge config,
  default on). Turn it off only while chasing a problem on your channels.
  Settings, `--report` and the Dashboard's AI section say when focus is on
  without the sweep, since other channels then go unheard.
- Firmware: new `sweep_s` setting (`{"cmd":"set","sweep_s":10}`, 0 = off,
  saved on the board) and `sweep_s` / `sweeps` in the heartbeat. A sweep
  pauses during an auto or manual focus, and a deauth heard on a sweep visit
  is reported but never starts an auto focus. The bridge only sends it to firmware
  that reports `sweep_s`, so firmware 0.4.0 keeps working, without the sweep.

## Bridge 0.8.2, Ragnar patch 0.11.0 (2026-11-29)

- **Clear** on Findings: hides the findings listed now from the list, the
  Findings tile and the Dashboard's Wi-Fi sensor section, like Watchtower's
  Clear. "show cleared" brings them back, greyed out, and the Dashboard block
  says how many were cleared, so a cleared list never looks like a quiet day.
  Nothing is deleted: the findings file, Watchtower, Explain and the timeline
  keep everything, and new findings appear as usual.
- The bridge accepts the new `findings_cleared_at` setting without logging an
  "unknown config key" warning. An older bridge works too, with that warning.

## Bridge 0.8.1 (2026-11-29)

- The evil-twin finding said to trust a new AP "in Heimdallr settings"; Trust
  is in **Access Points**, so it now says where. It also says to treat a radio
  you can't account for as an impersonator.
- Docs: the README has a **Compatibility** section (tested versions and a daily
  CI badge), and the patch steps explain the harmless "has type 100755"
  warnings on a freshly installed Ragnar. New **Updating Heimdallr** steps
  (`git pull`, then only the parts a release changes); the bridge and patch
  READMEs now install from the cloned repository. Tested on Ragnar `3e1688f`.

## Firmware 0.4.0, bridge 0.8.0, Ragnar patch 0.10.0 (2026-11-27)

- **AP restarts:** the sensor reports when a radio stops beaconing (`gone`)
  and when it's back (`back`, with how long it was silent). Only once it has
  listened on that radio's channel for 3 s, and not for radios weaker than
  -80 dBm or Wi-Fi Direct groups, so nothing is "gone" just because the
  sensor was elsewhere or at the edge of range. Tested on an AP power cycle.
- **Restart notes on findings:** a finding about an AP that restarted within
  the last 3 minutes says so ("This AP restarted: it was silent for 50 s …");
  its severity stays. Access Points shows "stopped beaconing" and
  "restarted … (down N s)". Explain gets a Restart check.
- **Signal baseline:** each AP's usual beacon signal and how much it varies,
  from many beacons. Explain's signal check uses it instead of one sample.
- **Exact last-heard times** (`age_ms`), and **Start fresh** now refills the
  AP list at once from the sensor's table, leaving out radios that have gone.
- The web flasher serves 0.4.0; tested on a second XIAO.

## Ragnar patch 0.9.1 (2026-11-27)

- The "looks like your AP" rule also recognises the other way APs make extra
  networks' addresses: the **first byte** changed, the last five bytes equal
  (e.g. `0a:11:22:33:44:55` and `86:11:22:33:44:55`). UniFi APs use both ways; only the
  fourth-byte one was recognised, so most of a UniFi AP's hidden networks
  showed no hint, and an extra network of one's own AP kept raising hourly
  evil-twin alerts. The AI's "very likely the same AP" fact uses the same rule.
- Networks that aren't yours but come from your AP's hardware are labelled
  "a network of your AP" in Access Points.
- Still only hints and facts, never trust.

## Bridge 0.7.0, Ragnar patch 0.9.0 (2026-11-27)

- **Start fresh** (Settings): forgets the learned APs, PMF readiness, the
  timeline and which radios were learned as yours, and reopens the 15-minute
  learning window for your networks, so your radios are learned again as the
  sensor re-reports them (within 10 minutes) instead of raising evil-twin
  alerts. Settings, Trust / Untrust choices and device names stay; Watchtower
  isn't touched. Carried out once per click, even across restarts.
- **Last heard** column in Access Points, so a radio that's still on air
  (heard within the sensor's 10-minute report cycle) is easy to tell from one
  that has gone quiet.
- Bridge 0.6.0 and patch 0.8.0 (below) were only tried on the Pi; this
  release includes them.

## Bridge 0.6.0, Ragnar patch 0.8.0 (2026-11-27)

- **Forget old radios** in Access Points: forget radios the sensor hasn't
  heard for 15 minutes, an hour or a day, for example networks you've just
  switched off. The tab writes a one-time request into the config and the
  bridge carries it out within seconds; the count next to the heading shows
  how many went. Radios still on air come back within 10 minutes. Learned
  trust, settings and device names are kept.
- Needs both the bridge and the patch updated.
- After a bridge restart, the note no longer says "forgot 0 radios" (the
  bridge re-checks the request at startup; only a click's result is shown).

## Ragnar patch 0.7.2 (2026-11-27)

- **Access Points:** a radio that isn't trusted but whose address follows the
  pattern of one of your trusted radios (same first five bytes, or the
  extra-network pattern: locally administered bit set, fourth byte changed)
  gets a hint: "looks like another network of your AP: check, then Trust", or
  for a hidden network, "your AP's hidden network". Many APs, UniFi among
  them, make extra networks' addresses that way without listing them, so an
  extra network of your own AP looked like an evil twin. Only a hint:
  impersonators can pick any address, so trust stays your decision.

## Web flasher (2026-11-27)

- Rebuilt on Espressif's esptool-js 0.7.1 instead of Tasmota's ESP Web Tools:
  the port is picked once, there's no device dashboard or file-system button,
  and it ends on **Install complete** with **Done** instead of asking for a
  port again. Tested on a new XIAO ESP32-C5.
- **Erase everything first** is optional; without it an update writes the
  bootloader, partition table and app separately and keeps the sensor's
  saved settings.
- Steps come before the install button.

## Ragnar patch 0.7.1 (2026-11-27)

- **Explain:** a broadcast deauth of only a few frames (up to 3) is described
  as routine for an access point restarting, changing channel or dropping its
  clients; only floods are called the classic attack pattern. Heimdallr's own
  key fact had called a single frame an attack pattern, next to a benign
  verdict.
- The broadcast address reaches the AI as "broadcast (all devices)", not
  `xx:xx:xx:ff:ff:ff`, which read like a device.
- `Code` in AI answers shows as code, not with its backticks.

## Ragnar patch 0.7.0 (2026-11-27)

- The tab's page script moved out of Ragnar's `ragnar_modern.js` into its own
  `web/scripts/heimdallr.js` (like Ragnar's `skyview.js`), loaded with its own
  version. The patch no longer touches Ragnar's script cache version, which
  Ragnar changes with almost every update: that one line broke the patch
  twice in two days. Three small hooks stay in `ragnar_modern.js`, and the
  Mesh view hook does nothing until `heimdallr.js` has loaded.
- Made against Ragnar `313ee7e`; also applies unchanged to `6d60234`.

## Ragnar patch 0.6.6 (2026-11-26)

- **Plan with AI:** Heimdallr writes the Blockers section every time, one
  line per device with its options (and, for an unidentified device, the
  advice to identify it or treat it as possibly unauthorized). The model now
  writes only Rollout steps and Watch-outs: a small model had merged two
  devices into one bullet and invented "other unknown devices".

## Ragnar patch 0.6.5 (2026-11-26)

- **Plan with AI** on a network with nothing at risk: Heimdallr writes the
  Blockers section itself ("None"), and the plan data no longer carries
  example ready devices; a model had listed two ready devices as blockers.
- A device Ragnar knows only by its IP reaches the AI as "known to Ragnar by
  IP only", not "unnamed", so it isn't called possibly unauthorized. Applies
  to Explain and the chat tools too.
- The Blockers section lists devices only, no watch-outs.

## Ragnar patch 0.6.4 (2026-11-26)

- **Plan with AI** layout: with the Readiness section no longer in the prompt,
  the model switched to `###` headings and nested lists, which Ragnar doesn't
  render, and listed the AP radios as steps. The prompt now fixes the format
  (bold section name and dash, flat lists, one line per device and per step,
  no radios), and the panel turns any `#` heading into a section title.

## Ragnar patch 0.6.3 (2026-11-26)

- **Plan with AI:** the Readiness line is written by Heimdallr from its own
  verdict (with the blocking devices' names) and shown above the model's
  answer. A small model had turned "not ready yet" into "ready, but".

## Ragnar patch 0.6.2 (2026-11-26)

- A version line under the node status: the Ragnar patch (this tab), bridge
  and firmware versions, for screenshots and bug reports.
- **Plan with AI:** watch-outs are worked out in code too, the list of
  devices with unknown PMF support is left out when empty (a model wrote a
  bullet for it anyway), and the text the model repeats no longer contains
  data field names such as `would_lose_wifi`.
- Bold text inside bullet points of an AI answer shows as bold, not as
  asterisks (Ragnar's own formatter skips it there).

## Ragnar patch 0.6.1 (2026-11-26)

- **Plan with AI** gets its readiness verdict and the order of its steps
  worked out in code (deal with the blockers, PMF optional where it's off,
  then required, watch, undo if needed): a small model had called a network
  with devices at risk "ready" and required PMF before dealing with them.
- The network's AP radios are labelled as access points, never devices: the
  model had listed one as a third blocker.

## Ragnar patch 0.6.0 (2026-11-26)

- **Naming unidentified devices:** unnamed devices in PMF Readiness and
  Timeline get an ⓘ hint on how to identify them, and a **Name** button for
  devices Ragnar hasn't found. Names are saved in the bridge config's `known`
  and show at once. A device you can't account for is called out as possibly
  unauthorized, never waved through.
- **Plan with AI** no longer guesses what an unnamed device is, lists every
  option per blocker (including a wired connection), starts its steps at the
  first change, and takes its watch-outs from the key facts.
- Explain passes on the same advice for unnamed devices.
- Chat tools: device names lose any IP address.
- Made against Ragnar `6d60234`. Heimdallr's AI calls now use Ragnar's own
  timeout (raised upstream to 3 minutes, one retry) instead of their own 90 s.

## Bridge 0.5.0, Ragnar patch 0.5.0 (2026-11-25)

- `--report`: a privacy-safe setup report for testers (versions, settings,
  counts; no MAC addresses, network names, IPs or device names), with
  `--with-log` adding the bridge log with those masked.
- GitHub issue forms for test reports and bugs, a test plan
  ([docs/TESTING.md](docs/TESTING.md)) and a web flasher ([flasher/](flasher/)).
- The Ragnar patch carries a version (`heimdallr_view.VERSION`) and is checked
  against Ragnar `b983b12`.
- MIT licence for Heimdallr's own code; the Ragnar patch stays under Ragnar's.

## Ragnar patch: AI features (2026-11-25)

Works with OpenAI or a self-hosted model, the way Ragnar's own AI features do.

- **Explain** on findings and **Explain with AI** on a device's timeline, built
  on key facts worked out in code: who sent the frames and whether that radio
  is yours, reason codes with their meanings, PMF, devices that rejoined, and a
  signal check of the deauths against the AP's own beacons.
- **Plan with AI** in PMF Readiness: a rollout plan for requiring PMF on one
  network.
- Chat assistant tools `get_heimdallr` and `get_heimdallr_device`.
- A **Wi-Fi sensor** section in the Dashboard's *Passive Monitoring & Wi-Fi
  Defense* card, and a **Heimdallr sensor** section in Wi-Fi Defense's
  Analyze with AI.
- MAC addresses reach the model shortened, and device names without IPs.

## Bridge 0.4.0 (2026-11-25)

- **Your networks:** radios broadcasting them are learned as trusted; anything
  else using their names raises a high **evil twin** finding; Trust/Untrust.
- **Clones and downgrades** of your own AP radios (settings flipping back and
  forth, weaker security or PMF).
- **Device timeline:** joins, roams and disconnects per device, with reasons.
- Optional **channel focus** on your networks' channels; live config reload.

## Bridge 0.3.0, firmware 0.3.0 (2026-11-25)

- **PMF readiness:** the firmware reports each device's join with its PMF
  support; the bridge works out which devices would lose Wi-Fi if PMF were
  required.
- Ragnar patch: Findings, Access Points, PMF Readiness and Settings sections.

## Bridge 0.2.0, firmware 0.2.0 (2026-11-25)

- The firmware reports AP radios from beacons (network name, channel,
  security, PMF); the bridge names deauth senders by their network.
- Ragnar patch: the **Heimdallr Nodes** tab under Ragnar Mesh, and findings in
  Watchtower and on the Dashboard.

## Bridge 0.1.0, firmware 0.1.0 (2026-11-24 to 2026-11-25)

- Firmware: passive capture of deauth/disassoc frames on 2.4 and 5 GHz with
  sender, target, reason, PMF and signal; status LED; focus mode.
- Bridge: finds the sensor on USB, names devices from Ragnar's data, writes
  Watchtower findings by alert profile; installer and systemd service that
  starts with Ragnar.
