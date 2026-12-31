# Heimdallr

Heimdallr adds passive 2.4 and 5 GHz Wi-Fi monitoring to [Ragnar](https://github.com/PierreGode/Ragnar). See when devices disconnect, check for radios impersonating your networks, and find out which devices could lose Wi-Fi if you require Protected Management Frames (PMF).

**[Install Heimdallr](#install-heimdallr) · [Update Heimdallr or Ragnar](#update-heimdallr-or-ragnar) · [Manual upgrades](#manual-upgrades) · [Sensor missing](#sensor-missing) · [Troubleshooting](#troubleshooting)**

**Already installed?** Open **Ragnar Mesh → Heimdallr Nodes → Settings → Updates**. Use the **Ragnar** card there to keep the Heimdallr tab when updating Ragnar.

**In testing** · Firmware 0.7.1 · Bridge 0.25.0 · Ragnar patch 0.24.0 · [Release notes](CHANGELOG.md)

## Install Heimdallr

You’ll need a **Seeed XIAO ESP32-C5**, a USB-C **data** cable and a **Raspberry Pi running Ragnar**. Use Heimdallr only on networks you own or have permission to monitor.

**Before you start** — The current patch supports Ragnar `456dd8d` and `df8fce0`. You can install the patch on the earlier checkout before updating Ragnar from the Heimdallr tab. Check the [latest compatibility run](https://github.com/babular-24365/heimdallr/actions/workflows/ragnar-compat.yml) for newer commits. The installer checks your local checkout before making changes. [Manual installation](#manual-installation) is also available.

### 1. Flash the sensor

Connect the XIAO to a computer. Open the **[web flasher](https://babular-24365.github.io/heimdallr/flasher/)** in Chrome or Edge, choose **Install Heimdallr** and select the XIAO’s serial port.

### 2. Install on the Pi with one command

Connect the XIAO to the Pi. In a Pi terminal, sign in as the user who owns the Ragnar checkout. You’ll need Git, Python 3.7 or newer, systemd and sudo access. For a **first installation**, run this line without adding `sudo` in front.

```bash
git clone https://github.com/babular-24365/heimdallr.git ~/heimdallr && bash ~/heimdallr/install.sh
```

The installer locates Ragnar, checks compatibility, installs the Bridge, saves the patch in your home folder and restarts Ragnar. The web page will disconnect briefly. Keep both `~/heimdallr` and `~/heimdallr-nodes.patch` for updates.

- Approve the sudo prompt on the Pi. If offered, optional esptool enables firmware updates from the Pi and needs Python 3.10+, venv and internet access. You can decline and use the web flasher.
- Installation can finish without the sensor attached. If a first install was interrupted after cloning, check the error and retry with `bash ~/heimdallr/install.sh`. For an existing installation, use [Updates](#update-heimdallr-or-ragnar).
- If Ragnar fails to start after patching, the installer attempts to remove the new patch and restart Ragnar. The Bridge and saved copy remain available.

### 3. Select your networks

Hard-refresh Ragnar with **Ctrl+F5**. Go to **Ragnar Mesh → Heimdallr Nodes → Monitoring**, select only your own networks and choose **Save monitoring**. Heimdallr learns their radios for 15 minutes. Review the results in **Access Points**.

**Check your installation** — Confirm the sensor shows as connected and Access Points begins listing radios. If you manage another site and only need local inventory names, use **Manage** in Access Points. [How inventory permissions work](bridge/CLIENT-IDENTITY.md#inventory-permissions)

## Update Heimdallr or Ragnar

Open **Ragnar Mesh → Heimdallr Nodes → Settings → Updates**. Choose **Check for Updates**, then use **Update** on the relevant card. If a card reports a problem, read its readiness message before proceeding.

| Update card | What changes |
|---|---|
| **Heimdallr software** | Updates the Bridge and Ragnar patch together. Keeps your settings and history. |
| **Sensor firmware** | Flashes the XIAO from the Pi and keeps sensor settings. Monitoring pauses briefly. |
| **Ragnar** | Checks that the Heimdallr patch fits, updates Ragnar, then reapplies the patch. |

**Updating Ragnar?** Use the Ragnar card in Heimdallr Nodes. Ragnar’s own **Update System** button can remove the patch and the Heimdallr tab.

After the update, reload the page and confirm the installed versions on the cards. If the tab is missing or your release predates the buttons, use the manual instructions below.

## Manual installation

For a first install without the combined installer, flash and connect the XIAO. Substitute your Ragnar folder if it differs below. If you already cloned the repository, skip the clone. If you already have a saved patch, follow [Manual upgrades](#manual-upgrades) instead. Run the remaining commands in a terminal on the Pi as the user who owns the Ragnar checkout.

```bash
git clone https://github.com/babular-24365/heimdallr.git ~/heimdallr
```

### Install the Bridge

```bash
cd ~/heimdallr/bridge && sudo bash install.sh
```

The Bridge starts automatically and looks for the sensor over USB.

### Add the Heimdallr Nodes tab

Keep the patch copy in your home folder. The updater needs it to remove the installed patch before applying a new one.

```bash
cp ~/heimdallr/ragnar/heimdallr-nodes.patch ~/ &&
cd /home/ragnar/Ragnar &&
git apply --check ~/heimdallr-nodes.patch &&
git apply ~/heimdallr-nodes.patch &&
sudo systemctl restart ragnar
```

If the check reports an error, stop and see [Patch problems](#patch-problems). The commands above stop automatically on failure.

Return to [Select your networks](#3-select-your-networks) to finish setup.

## Manual upgrades

The commands below assume Ragnar is installed in `/home/ragnar/Ragnar`. Adjust the path if your service uses another folder.

Check the [changelog](CHANGELOG.md) and update only the components that changed. To check available updates on the Pi, run `cd /opt/heimdallr/bridge && sudo python3 -m heimdallr_bridge --check-updates`.

### Bridge and patch

Keep the installed patch copy at `~/heimdallr-nodes.patch`. If it’s missing, [recover the matching copy](ragnar/README.md#upgrade-from-an-earlier-version-of-the-patch) before swapping patches.

```bash
cd ~/heimdallr &&
git pull --ff-only &&
cd bridge &&
sudo bash install.sh
```

If the patch version changed, run the following from the Pi. The checks stop the sequence on failure.

```bash
cp ~/heimdallr/ragnar/heimdallr-nodes.patch ~/heimdallr-nodes-new.patch &&
cd /home/ragnar/Ragnar &&
git apply -R --check ~/heimdallr-nodes.patch &&
git apply -R ~/heimdallr-nodes.patch &&
git apply --check ~/heimdallr-nodes-new.patch &&
git apply ~/heimdallr-nodes-new.patch &&
mv ~/heimdallr-nodes-new.patch ~/heimdallr-nodes.patch &&
sudo systemctl restart ragnar
```

If the old patch came off but the new one failed its check, keep both files and follow [Patch problems](#patch-problems). After success, hard-refresh the browser.

### Sensor firmware

Use the [web flasher](https://babular-24365.github.io/heimdallr/flasher/) on a computer. Leave **Erase everything first** unchecked to preserve settings. Reconnect the XIAO to the Pi after flashing.

### Ragnar service

If the Ragnar card is unavailable, remove the patch first. Continue only if this succeeds.

```bash
cd /home/ragnar/Ragnar && git apply -R ~/heimdallr-nodes.patch
```

Update Ragnar through its web UI and wait for the service to restart. Then check and reapply the saved patch.

```bash
cd /home/ragnar/Ragnar &&
git apply --check ~/heimdallr-nodes.patch &&
git apply ~/heimdallr-nodes.patch &&
sudo systemctl restart ragnar
```

## Troubleshooting

### Patch problems

If `git apply --check` reports errors, don’t force the patch. If the previous patch was just removed and Ragnar hasn’t changed, check whether the saved copy still fits before reapplying it. See the [patch upgrade and recovery guide](ragnar/README.md#upgrade-from-an-earlier-version-of-the-patch). The Bridge can still send findings to Watchtower while the tab is unavailable.

### Sensor missing

Open **Ragnar Mesh → Heimdallr Nodes**. If the sensor stops reporting, choose **Recover sensor** above the node list (Bridge 0.25.0 and patch 0.22.0 or newer). The button is unavailable during updates.

Recovery checks USB, restarts the Bridge if needed and waits for fresh reports. Only previously recognized, silent sensors are eligible for an automatic USB reset. No settings are erased.

If reports don’t resume, unplug the XIAO for five seconds, reconnect it with a USB data cable and choose **Retry recovery**. If the tab is unavailable, run `sudo systemctl restart heimdallr-bridge` on the Pi. See the [Bridge guide](bridge/README.md) for further checks.

## Explore Heimdallr Nodes

| Tab | What you can do |
|---|---|
| **Findings** | Review alerts and the evidence behind them. |
| **Access Points** | Review radio trust, network security grades and inventory mappings. |
| **PMF Readiness** | See which devices may lose connectivity if PMF becomes mandatory. |
| **Timeline** | Follow joins, roaming and disconnects for a device. Clear the list locally while keeping its history. |
| **Monitoring** | Select your networks, maintain watch and ignore lists, and check device identification coverage. |
| **Settings** | Adjust alerts, channel focus and inventory sources. Update all three components. |

### Heimdallr Nodes screens

The screenshots below use the reworked captures supplied for the README. Longer pages use consecutive screenshots so details remain readable.

<details>
<summary>Findings</summary>

![Findings tab](docs/images/originals/Findings_1.png)

</details>

<details>
<summary>Access Points</summary>

![Access Points, upper section](docs/images/originals/Access_Points_1.png)
![Access Points, radio list](docs/images/originals/Access_Points_2.png)

</details>

<details>
<summary>PMF Readiness</summary>

![PMF Readiness, upper section](docs/images/originals/PMF_Readiness_1.png)
![PMF Readiness, device list](docs/images/originals/PMF_Readiness_2.png)

</details>

<details>
<summary>Timeline</summary>

![Timeline, upper section](docs/images/originals/Timeline_1.png)
![Timeline, device activity](docs/images/originals/Timeline_2.png)

</details>

<details>
<summary>Monitoring</summary>

![Monitoring, upper section](docs/images/originals/Monitoring_1.png)
![Monitoring, network and device lists](docs/images/originals/Monitoring_2.png)

</details>

<details>
<summary>Settings</summary>

![Settings, upper section](docs/images/originals/Settings_1.png)
![Settings, inventory controls](docs/images/originals/Settings_2.png)
![Settings, updates and maintenance](docs/images/originals/Settings_3.png)

</details>

## Privacy and limitations

The XIAO listens passively. Channel hopping means the sensor can miss events. A sender address alone cannot prove who transmitted a frame. If you can’t account for a suspicious event, investigate it.

Device names can come from manual aliases, Ragnar records or mapped local exports. The Bridge keeps inventory on the Pi. Ragnar’s optional AI features can send selected evidence to your configured model provider. [Read the integration notes](ragnar/README.md)

## Compatibility

The Pi test confirmed that the Heimdallr software update applied Ragnar patch 0.24.0 with Bridge 0.25.0 and sensor firmware 0.7.1. Live updates from the Heimdallr Ragnar card moved Ragnar from `df8fce0` to `57c4613`, then to `42cf0ef`, `ad076fa`, `8b4f4a4`, `ccff587` and `086ccc7`, retaining the patch and restarting Ragnar successfully. The latest update reported that 23 locally changed files were preserved. Upstream `main` matched `086ccc7` when checked. Local compatibility tests passed on Ragnar `456dd8d` and `df8fce0`. The combined installer and recovery button still need live Pi testing.

[Daily patch compatibility checks](https://github.com/babular-24365/heimdallr/actions/workflows/ragnar-compat.yml) · [Previous README and hardware history](docs/Archive/README.md)

## Documentation and feedback

- [Understanding findings](docs/UNDERSTANDING.md) · [Testing guide](docs/TESTING.md) · [Submit a test report](https://github.com/babular-24365/heimdallr/issues/new?template=test-report.yml)
- [Firmware](firmware/README.md) · [Web flasher and release verification](flasher/README.md#verify-a-release) · [Firmware builds](https://github.com/babular-24365/heimdallr/actions/workflows/firmware.yml)
- [Bridge configuration](bridge/README.md) · [Device inventory](bridge/CLIENT-IDENTITY.md) · [Ragnar patch](ragnar/README.md) · [Design notes](docs/DESIGN.md)

## Licence

Heimdallr’s firmware, Bridge and documentation use the [MIT licence](LICENSE). The Ragnar patch remains under [Ragnar’s licence](https://github.com/PierreGode/Ragnar/blob/main/LICENSE). See [the patch notice](ragnar/NOTICE.md) for attribution and terms. Ragnar is by Pierre Gode.
