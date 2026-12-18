# Ragnar patch: Heimdallr Nodes tab

## Device inventory (patch 0.21.0)

With Bridge 0.24.0 or newer, **Monitoring** shows radio counts, eligible
devices, name coverage and import warnings. Coverage uses retained devices
last seen on Trusted or Managed radios. Refresh from either tab.

In **Settings → Device inventory**, select sources and timing, then use
**Save inventory settings**. These changes apply to local PMF names.
**Clear cached names** keeps aliases and asset labels. Imported names can
return on refresh. **Restore defaults** resets only inventory preferences
and refreshes the inventory. See the [Bridge guide](../bridge/CLIENT-IDENTITY.md#global-inventory-settings).

## Local client inventory (patch 0.20.0)

With Bridge 0.23.0 or newer, open **Access Points** and find the radio
by BSSID. Choose **Manage** for an authorized customer radio or **Map
inventory** for a trusted radio. Enter the stem of an existing
[local inventory export](../bridge/CLIENT-IDENTITY.md#optional-offline-imports).
The Bridge reads the files on the Pi. The browser never uploads them.

Trust and inventory have separate controls. Explicit distrust blocks
imports. A trusted radio stays trusted when its mapping is removed.
Use **Remove management** to revoke customer inventory access. Before
switching customers, allow the Bridge to clear the old names. Removing
management leaves the files on disk.

**PMF Readiness** keeps the MAC visible alongside the selected label,
source and available observation or expiry times. Managed rows without
eligible names show **MAC only**. Earlier bridges retain their legacy view.

`heimdallr-nodes.patch` adds a **Heimdallr Nodes** tab under **Ragnar Mesh**, next to CYD Nodes. It's a prototype of what we'd propose upstream to PierreGode/Ragnar.

It modifies Ragnar's own source, so it is under **Ragnar's licence**, not this repository's MIT licence, and it is an unofficial proposal, not official Ragnar. See [NOTICE.md](NOTICE.md).

**Made against:** Ragnar `313ee7e` (main, 2026-11-27, "Merge pull request #1114 … zram-swap-everywhere"), and it also applies unchanged to `6d60234`. It needs Ragnar's 3-minute AI timeout (from `9675d5c`), so it doesn't target older Ragnar; patch 0.6.0 for `b983b12` is in this repository's history (commit `26d8cb8`). Tested on hardware with Ragnar `3e1688f` (2026-11-29) and `e8ff478`; CI checks it against Ragnar's newest `main` daily (see Compatibility in the [main README](../README.md#compatibility)). On a newer Ragnar, `git apply --check` tells you whether it still fits.

## What it changes

| File | Change |
|---|---|
| `heimdallr_view.py` (new) | Reads the files the Heimdallr bridge already writes: `/var/lib/heimdallr/status.json`, `aps.json`, `clients.json`, `trusted.json`, `timeline.json`, and the last findings in `/var/log/ragnar/heimdallr.jsonl`. Works out PMF readiness per device and network. Its only write is the bridge config, from the Heimdallr controls. Costs nothing when Heimdallr isn't installed. |
| `watchtower.py` | Adds Heimdallr to Watchtower's known sources, so its findings are labelled "Heimdallr (2.4/5 GHz deauth sensor)" like the CYD's. |
| `webapp_modern.py` | Routes behind Ragnar's normal login: `GET /api/heimdallr/nodes` and `GET /api/heimdallr/timeline?mac=` (read-only); `POST /api/heimdallr/settings`, which validates and saves Monitoring and Settings, device names (`known`) one-time Forget old radios and Start fresh requests (`forget_request`, `fresh_request`) and the Findings Clear time (`findings_cleared_at`) into `/etc/ragnar/heimdallr.json`, keeping any other keys (the bridge applies it within a few seconds); `POST /api/ai/heimdallr-explain`, which sends one finding's or one device's evidence to Ragnar's AI; and `POST /api/ai/heimdallr-pmf-plan`, which asks it for a plan to require PMF on one network. `_build_ai_posture()` and `/api/ai/wifidef-analyze` add a compact Heimdallr block (`heimdallr_view.posture_summary()`) to the Dashboard's AI posture data. Also two read-only chat tools in the route table (`get_heimdallr`, `get_heimdallr_device`). |
| `ai_service.py` | `analyze_heimdallr()` explains a finding or a device's history and `analyze_pmf_plan()` writes a PMF rollout plan for one network, under Readiness and Blockers sections Heimdallr writes itself; `analyze_security_posture()` (the Dashboard's *Passive Monitoring & Wi-Fi Defense* card) gains a **Wi-Fi sensor** section when a Heimdallr block is present, and is unchanged otherwise; `analyze_wifi_defense()` (Analyze with AI on the Wi-Fi Defense page) gains a **Heimdallr sensor** section the same way; written like Ragnar's other analyses (cached, same language setting, works with OpenAI or a self-hosted model). Heimdallr's calls use Ragnar's own AI timeout (3 minutes, one retry), long enough for a self-hosted model busy with Ragnar's other AI requests. |
| `ai_chat.py` | The two chat tools and their result shaping, sized for small local models. MAC addresses are shortened to their last three bytes. |
| `docs/heimdallr.md` (new) | What Heimdallr is, its sections and findings, so the chat's documentation search can answer questions about it. |
| `web/index_modern.html` | The tab button and the view, and a deferred `<script>` tag for `heimdallr.js` with its own version. Ragnar's own script tag and cache version are left alone: changing them broke the patch with almost every Ragnar update. |
| `web/scripts/heimdallr.js` (new) | Loads and renders the view; refreshes every 15 s while the tab is open. Its own file, like Ragnar's `skyview.js`. |
| `web/scripts/ragnar_modern.js` | Small hooks: the Mesh view list calls `heimdallr.js`, the Dashboard posture line adds "Heimdallr: N in 24 h", Wi-Fi Defense names the Heimdallr sensor in its AI status, its adapter lists show the sensor by name (greyed out for Airtime and Isolation), and a scan's status line says which channels the sensor heard. |
| `heimdallr_capture.py` (new) | The Heimdallr sensor as a Wi-Fi Defense capture source: asks the bridge for a capture through `/run/heimdallr`, waits for it, turns the sensor's frame lines into Wi-Fi Defense's own event records, and runs `wifi_defense.analyze()`. |
| `pineap_watch.py`, `report_common.py` | One line each: the Pineapple verdict scores the `neighbour_twin` warning as a duplicate SSID, and the Report labels it "NOT YOUR NETWORK". |
| `wifi_defense.py` | A few lines each in `list_monitor_capable()` (adds "Heimdallr sensor (XIAO)" while the bridge reports a sensor), `do_scan()` (uses the sensor when it's chosen), and `enable_monitor()`, `do_airtime()` and `do_isolation()` (a clear message: the sensor is always listening, and airtime and isolation need a USB adapter). After every scan, an evil twin on a network that isn't in Heimdallr's list of your networks becomes a warning (`neighbour_twin`). In `analyze()`, for adapters too: the beacon-flood rule leaves out randomized BSSIDs that belong to a radio heard in the same scan (guest/IoT networks), checks each band on its own as well, and access points get a band. |

The tab has two boxes:
1. **Header box, always visible:**
   - the title and Refresh
   - bubble buttons for **Findings**, **Access Points**, **PMF Readiness**, **Timeline**, **Monitoring** and **Settings**, with count badges (red for devices at risk or untrusted radios)
   - the description
   - each node's status: status dot, name, port, firmware, last heard, and tiles for management frames and deauths ("since" the sensor started), APs, findings in the last 24 hours, channel and alert profile
   - a version line: `Heimdallr: tab 0.13.0 · bridge 0.10.0 · firmware 0.6.0` ("not reported" when the bridge or sensor hasn't said)
2. **The selected section:**
   - **Findings:** recent findings with severity, each with an **Explain** button when Ragnar's AI is on. **Clear** hides the ones listed now (from the list, the Findings tile and the Dashboard block, which says how many were cleared); "show cleared" brings them back. It only records the time in `findings_cleared_at`: the findings file, Watchtower and Explain keep everything.
   - **Access Points:** a **Your networks** report card on top (a grade per network from its weakest radio, the issues behind it, **show radios**, and **Explain with AI**), then the learned AP list with a filter (network, band, channel, security with WPS / TKIP / transition badges, PMF, signal, BSSID).
   - **PMF Readiness:** devices seen joining, by network, with tiles for ready / would lose Wi-Fi / unknown / open, an "at risk only" filter, and **Plan with AI** for the picked network.
   - Unnamed devices (in PMF Readiness and Timeline) get an ⓘ hint on identifying them, and a **Name** button for devices Ragnar hasn't found; the name is saved in Heimdallr's config and shows at once. A name from Ragnar's Asset Inventory takes over once Ragnar finds the device.
   - **Timeline:** each device's joins, roams and disconnects with reasons, with **Explain with AI** for the selected device.
   - **Monitoring** lets you select your networks and edit the watch and ignore lists. The badge counts untrusted radios broadcasting your network names.
   - **Settings** holds the alert profile, channel focus, sensor checks, inventory settings, updates and **Start fresh**, which forgets what the bridge learned and learns your networks' radios again for 15 minutes.
   - In **Access Points**, a "Your networks only" toggle and a **Yours?** column with Trust and Untrust buttons; untrusted radios are listed first. A radio whose address follows the pattern of one of your trusted radios gets a hint ("looks like another network of your AP: check, then Trust", "your AP's hidden network", or "a network of your AP" for a named network that isn't yours); it is never trusted automatically. **Forget old radios** (15 min / 1 h / 1 day) asks the bridge to drop radios it hasn't heard for that long, such as networks you've switched off; the count next to the heading says how many went. A **Last heard** column shows when each radio was last reported, and with firmware 0.4.0, "stopped beaconing …" while a radio is silent and "restarted … (down N s)" for an hour after it comes back. Explain's signal check uses the radio's signal baseline when there is one, and a **Restart check** fact says when the AP restarted near the finding.

The browser remembers the last section opened.

Nothing about the CYD changes, and Heimdallr's alerts still go to Watchtower as before.

## Apply on the Pi

With this repository cloned to `~/heimdallr` on the Pi (see the [Quick start](../README.md#quick-start)), keep a copy of the patch in your home folder, so it can be undone later:

```bash
cp ~/heimdallr/ragnar/heimdallr-nodes.patch ~/
cd /home/ragnar/Ragnar
git apply --check ~/heimdallr-nodes.patch       # no error: lines
git apply ~/heimdallr-nodes.patch
sudo systemctl restart ragnar
```

On a freshly installed Ragnar, `git apply --check` may print `warning: … has type 100755, expected 100644` for `web/index_modern.html` and `web/scripts/ragnar_modern.js`. That's harmless: Ragnar's installer marks every file executable. Apply the patch anyway; only `error:` lines mean it doesn't fit.

`git status` isn't a useful check on a running Ragnar: it always lists Ragnar's own runtime files (`config/actions.json`, `web/screen.png`, the `data/` folders), which the patch never touches. `git apply --check` is what matters.

To confirm the changed files hold only this patch:

```bash
git diff --stat web/index_modern.html web/scripts/ragnar_modern.js webapp_modern.py watchtower.py ai_service.py ai_chat.py
```

Expect about 178, 13 and 146 changed lines, 298 in `ai_service.py`, 97 in `ai_chat.py` and 5 in `watchtower.py`. Much larger numbers mean the files had other local edits.

If `git apply` says "Permission denied", put `sudo` in front of it.

Restarting Ragnar also restarts the Heimdallr bridge, since it's tied to Ragnar; it reconnects to the sensor by itself.

Then, in the browser, do a hard refresh (**Ctrl+F5**) and open **Ragnar Mesh → Heimdallr Nodes**.

## Upgrade from an earlier version of the patch

Only needed when [CHANGELOG.md](../CHANGELOG.md) lists a new Ragnar patch. `~/heimdallr-nodes.patch` is the one applied now; it's needed to undo it first. Get the new one under a different name:

```bash
cd ~/heimdallr && git pull
cp ~/heimdallr/ragnar/heimdallr-nodes.patch ~/heimdallr-nodes-new.patch
cd /home/ragnar/Ragnar
git apply -R ~/heimdallr-nodes.patch            # undo the old version
git apply --check ~/heimdallr-nodes-new.patch   # no error: lines
git apply ~/heimdallr-nodes-new.patch
mv ~/heimdallr-nodes-new.patch ~/heimdallr-nodes.patch
sudo systemctl restart ragnar
```

**If `git apply -R` fails** (for example "patch does not apply" on `watchtower.py`), the old patch file was probably replaced by the new one already. A failed `git apply` changes nothing. The new patch is the old one plus the Watchtower label, so apply just that part, then confirm the whole new patch now matches:

```bash
git apply --check --include=watchtower.py ~/heimdallr-nodes.patch
git apply --include=watchtower.py ~/heimdallr-nodes.patch
git apply -R --check ~/heimdallr-nodes.patch      # prints nothing when everything matches
```

## Undo

```bash
cd /home/ragnar/Ragnar
git apply -R ~/heimdallr-nodes.patch
sudo systemctl restart ragnar
```

## Automatic checks

`tests/test_patch.py` checks the patch's own code against a Ragnar checkout with
the patch applied: the tab's data, settings, the AI evidence (key facts, no
full MACs or IPs), the AI prompts with a stand-in model, and the chat tools.

```bash
RAGNAR_DIR=/path/to/Ragnar python -m unittest discover -s ragnar/tests
```

On GitHub, the **Ragnar compatibility** workflow runs daily (and whenever the
patch changes): it applies the patch to the newest Ragnar, then runs Ragnar's
chat tests and these. A red run means the patch no longer applies or something
broke; the run's summary names the Ragnar commit and, for a failed apply, the
files that clash. GitHub emails you when it fails.

## Before updating Ragnar

Undo the patch first, update with Ragnar's own updater, then put the patch back. Ragnar's updater expects its files unmodified, and it also takes care of anything an update needs beyond the code.

```bash
cd /home/ragnar/Ragnar
git apply -R ~/heimdallr-nodes.patch            # 1. undo
```

2. In Ragnar's web UI, run the update and let the service restart.

```bash
git log --oneline -1                            # 3. the version you're now on
git apply --check ~/heimdallr-nodes.patch       # 4. no error: lines
git apply ~/heimdallr-nodes.patch
sudo systemctl restart ragnar
```

Then reload the web UI with Ctrl+F5. If `git apply --check` complains, the update changed a file the patch touches: leave the patch off (Ragnar runs fine without it; the bridge keeps working) until the patch is regenerated against the new version.

## Regenerating the patch

In a Ragnar clone at `313ee7e` with the changes on top, uncommitted:

```bash
git add -N heimdallr_view.py docs/heimdallr.md web/scripts/heimdallr.js
git diff 313ee7e > ../ragnar-heimdall/ragnar/heimdallr-nodes.patch
```
