# Ragnar patch: Heimdallr Nodes tab

`heimdallr-nodes.patch` adds a **Heimdallr Nodes** tab under **Ragnar Mesh**, next to CYD Nodes. It's a prototype of what we'd propose upstream to PierreGode/Ragnar.

**Made against:** Ragnar `08b5c7d2` (main, "Merge pull request #1113 … http-watch-v7"). Hold Ragnar updates while this is applied.

## What it changes

| File | Change |
|---|---|
| `heimdallr_view.py` (new) | Reads the files the Heimdallr bridge already writes: `/var/lib/heimdallr/status.json`, `aps.json`, `clients.json`, `trusted.json`, `timeline.json`, and the last findings in `/var/log/ragnar/heimdallr.jsonl`. Works out PMF readiness per device and network. Its only write is the bridge config, from the Settings section. Costs nothing when Heimdallr isn't installed. |
| `watchtower.py` | Adds Heimdallr to Watchtower's known sources, so its findings are labelled "Heimdallr (2.4/5 GHz deauth sensor)" like the CYD's. |
| `webapp_modern.py` | Three routes behind Ragnar's normal login: `GET /api/heimdallr/nodes` and `GET /api/heimdallr/timeline?mac=` (read-only), and `POST /api/heimdallr/settings`, which validates and saves the Settings section into `/etc/ragnar/heimdallr.json`, keeping any other keys. The bridge applies it within a few seconds. |
| `web/index_modern.html` | The tab button and the view, plus a script cache-buster bump so browsers load the new script. |
| `web/scripts/ragnar_modern.js` | Loads and renders the view; refreshes every 15 s while the tab is open. |

The tab has two boxes:
1. **Header box, always visible:**
   - the title and Refresh
   - bubble buttons for **Findings**, **Access Points** and **PMF Readiness**, each with a count badge (red for devices at risk)
   - the description
   - each node's status: status dot, name, port, firmware, last heard, and tiles for management frames, deauths, APs, findings, channel and alert profile
2. **The selected section:**
   - **Findings:** recent findings with severity.
   - **Access Points:** the learned AP list with a filter (network, band, channel, security, PMF, signal, BSSID).
   - **PMF Readiness:** devices seen joining, by network, with tiles for ready / would lose Wi-Fi / unknown / open, and an "at risk only" filter.
   - **Settings:** your networks (ticked from the networks the sensor has heard), alert profile, listening only on your channels, and watch and ignore lists. Its badge counts radios broadcasting your network names that aren't trusted.
   - In **Access Points**, a "Your networks only" toggle and a **Yours?** column with Trust and Untrust buttons; untrusted radios are listed first.

The browser remembers the last section opened.

Nothing about the CYD changes, and Heimdallr's alerts still go to Watchtower as before.

## Apply on the Pi

From this PC (PowerShell):

```powershell
pscp D:\ClaudeProjects\ragnar-heimdall\ragnar\heimdallr-nodes.patch <pi-user>@<pi-ip>:
```

On the Pi (PuTTY):

```bash
cd /home/ragnar/Ragnar
git apply --check ~/heimdallr-nodes.patch       # should print nothing
git apply ~/heimdallr-nodes.patch
sudo systemctl restart ragnar
```

`git status` isn't a useful check on a running Ragnar: it always lists Ragnar's own runtime files (`config/actions.json`, `web/screen.png`, the `data/` folders), which the patch never touches. `git apply --check` is what matters.

To confirm the changed files hold only this patch:

```bash
git diff --stat web/index_modern.html web/scripts/ragnar_modern.js webapp_modern.py watchtower.py
```

Expect about 134, 412 and 30 changed lines (and 5 in `watchtower.py`). Much larger numbers mean the files had other local edits.

If `git apply` says "Permission denied", put `sudo` in front of it.

Restarting Ragnar also restarts the Heimdallr bridge, since it's tied to Ragnar; it reconnects to the sensor by itself.

Then, in the browser, do a hard refresh (**Ctrl+F5**) and open **Ragnar Mesh → Heimdallr Nodes**.

## Upgrade from an earlier version of the patch

Keep the patch that's applied now, so it can be undone first. Copy the new one under a different name (PowerShell):

```powershell
pscp D:\ClaudeProjects\ragnar-heimdall\ragnar\heimdallr-nodes.patch <pi-user>@<pi-ip>:heimdallr-nodes-new.patch
```

Then on the Pi:

```bash
cd /home/ragnar/Ragnar
git apply -R ~/heimdallr-nodes.patch            # undo the old version
git apply --check ~/heimdallr-nodes-new.patch   # should print nothing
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

## Before updating Ragnar

Undo the patch first, then update. Afterwards, `git apply --check ~/heimdallr-nodes.patch` shows whether it still applies; if not, it needs regenerating against the new version.

## Regenerating the patch

The working copy is `D:\ClaudeProjects\Ragnar`, branch `feat/heimdallr-nodes` from `08b5c7d2`:

```bash
git add -N heimdallr_view.py
git diff 08b5c7d2 > ../ragnar-heimdall/ragnar/heimdallr-nodes.patch
```
