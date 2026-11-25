# Ragnar patch: Heimdallr Nodes tab

`heimdallr-nodes.patch` adds a **Heimdallr Nodes** tab under **Ragnar Mesh**, next to CYD Nodes. It's a prototype of what we'd propose upstream to PierreGode/Ragnar.

**Made against:** Ragnar `08b5c7d2` (main, "Merge pull request #1113 … http-watch-v7"). Hold Ragnar updates while this is applied.

## What it changes

| File | Change |
|---|---|
| `heimdallr_view.py` (new) | Reads the files the Heimdallr bridge already writes: `/var/lib/heimdallr/status.json`, `/var/lib/heimdallr/aps.json`, the last findings in `/var/log/ragnar/heimdallr.jsonl`. Read-only. Costs nothing when Heimdallr isn't installed. |
| `webapp_modern.py` | One read-only route, `GET /api/heimdallr/nodes`. It sits behind Ragnar's normal login like the other `/api` routes. |
| `web/index_modern.html` | The tab button and the view, plus a script cache-buster bump so browsers load the new script. |
| `web/scripts/ragnar_modern.js` | Loads and renders the view; refreshes every 15 s while the tab is open. |

The tab shows:
- each node: status dot, name, port, firmware, last heard
- tiles: management frames, deauths, APs learned, findings, current channel (or focus), alert profile
- recent findings, with severity
- the learned AP list, with a filter: network, band, channel, security, PMF, signal, BSSID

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

To confirm the three changed files hold only this patch:

```bash
git diff --stat web/index_modern.html web/scripts/ragnar_modern.js webapp_modern.py
```

Expect about 38, 112 and 9 changed lines. Much larger numbers mean the files had other local edits.

If `git apply` says "Permission denied", put `sudo` in front of it.

Restarting Ragnar also restarts the Heimdallr bridge, since it's tied to Ragnar; it reconnects to the sensor by itself.

Then, in the browser, do a hard refresh (**Ctrl+F5**) and open **Ragnar Mesh → Heimdallr Nodes**.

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
