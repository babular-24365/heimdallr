# Changelog

Heimdallr has three parts with their own versions: the **firmware** (on the
XIAO ESP32-C5), the **bridge** (the Pi service) and the **Ragnar patch** (the
Heimdallr Nodes tab and AI features). `python3 -m heimdallr_bridge --report`
shows all three.

Bridge versions before 0.5.0 are reconstructed from the history: the bridge
itself reported `0.1.0` until 0.5.0, so a report saying `0.1.0` means "older
than 0.5.0". Ragnar patches before 0.5.0 show as "applied (before 0.5.0)".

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
