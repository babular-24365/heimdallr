# Heimdallr test plan for outside testers

Thank you for testing Heimdallr. This plan takes about **an hour of hands-on
time plus a day of running in the background**. Every step says what you
should see, so you can tell a pass from a fail without knowing the code.

**What we want to learn:** whether Heimdallr installs and runs on setups other
than ours (different Pis, USB devices, networks and AI models), whether its
alerts are right, and where the instructions are unclear.

Before you start, skim [Understanding what Heimdallr shows](UNDERSTANDING.md): it
explains the hidden networks your own access points broadcast and the alarms a
restart causes, so you can tell them apart from real problems.

## Ground rules

- **Only use networks you own or are authorized to monitor.** Heimdallr only
  listens, but the tests involve your own Wi-Fi.
- **Never run deauth or jamming tools** to "test" detection, not even on your
  own network unless it's an isolated lab. Section 5 uses a phone hotspot
  instead.
- **Keep your network details out of reports.** Before sending anything,
  replace MAC addresses, network names (SSIDs), IP addresses and hostnames with
  placeholders such as `AP-1`, `MyNet`, `192.0.2.x`. See *Reporting* below.

## What you need

| Item | Notes |
|---|---|
| **Seeed XIAO ESP32-C5** | The only supported sensor for now. |
| **USB-C data cable** | Charge-only cables are a common cause of "not found". |
| **Raspberry Pi running Ragnar** | Ragnar at commit **`6d60234`** or later: the patch is checked daily against the newest Ragnar (see 3). |
| A Windows, macOS or Linux computer with Chrome or Edge | For flashing the firmware from the browser. |
| **Optional:** an Android phone | For the evil-twin test (5). iPhones can't rename their hotspot freely. |
| **Optional:** Ragnar's AI turned on | OpenAI or a self-hosted model, for section 9. |

## 1. Flash the sensor (10 min)

1. Plug the XIAO into your computer.
2. Open the [Heimdallr web flasher](https://babular-24365.github.io/heimdallr/flasher/) in Chrome or Edge, click **Install Heimdallr**,
   pick the XIAO's port, then **Install**. Leave **Erase everything first**
   unticked unless the board ran other firmware. When it says **Install
   complete**, click **Done**; if the LED isn't pulsing within a few seconds,
   tap **RESET** on the XIAO. (Running it yourself: see
   [flasher/README.md](../flasher/README.md).) *(Without the web flasher: build and flash with ESP-IDF 5.5.6,
   `idf.py set-target esp32c5`, `idf.py -p <port> flash`; see
   [firmware/README.md](../firmware/README.md).)*
3. If it can't connect: hold **BOOT**, tap **RESET**, release **BOOT**, retry.

| Check | Pass |
|---|---|
| 1.1 After flashing, the board's LED pulses about once a second | Heartbeat = the sniffer is running |
| 1.2 *(optional)* In a serial monitor at any baud, a `{"t":"hello",...,"ver":"0.4.0"}` line, then `ap` lines | Firmware 0.4.0, hearing APs |

## 2. Install the bridge on the Pi (10 min)

Plug the XIAO into the Pi, get this repository onto it (as in the
[quick start](../README.md#manual-installation)), then install the bridge:

```bash
git clone https://github.com/babular-24365/heimdallr.git ~/heimdallr
cd ~/heimdallr/bridge && sudo bash install.sh
```

| Check | Pass |
|---|---|
| 2.1 The installer finishes and its self-test passes | No errors at the end |
| 2.2 `systemctl status heimdallr-bridge --no-pager` | `active (running)` |
| 2.3 `journalctl -u heimdallr-bridge -n 30 --no-pager` | A line naming the sensor's port (for example `/dev/ttyACM0`), no tracebacks |
| 2.4 `sudo python3 -m heimdallr_bridge --test-finding` | Within about 30 s a **medium** "Heimdallr test finding" in **Network → Watchtower** and on the **Dashboard** |
| 2.5 Unplug the XIAO for 10 s, plug it back in | The journal shows it disconnect and reconnect within about 10 s, on its own |
| 2.6 `sudo systemctl restart ragnar` | The bridge restarts with Ragnar (`systemctl status` shows a fresh start time) |
| 2.7 If other USB serial devices are attached (a CYD, a GPS, ...) | They keep working; the bridge never takes their port |

## 3. Apply the Ragnar patch (10 min)

The patch is tested on Ragnar **`3e1688f`** and checked daily against the newest Ragnar
(see [Compatibility](../README.md#compatibility)). If `git apply --check` prints
`error:` lines, tell us your Ragnar version (`git log --oneline -1`) and skip to 4
with what works.

```bash
cp ~/heimdallr/ragnar/heimdallr-nodes.patch ~/
cd /home/ragnar/Ragnar
git apply --check ~/heimdallr-nodes.patch      # no error: lines
git apply ~/heimdallr-nodes.patch
sudo systemctl restart ragnar
```

On a freshly installed Ragnar, `git apply --check` (and `git apply`) may print:

```
warning: web/index_modern.html has type 100755, expected 100644
warning: web/scripts/ragnar_modern.js has type 100755, expected 100644
```

These are harmless: Ragnar's installer marks every file executable, and the
patch expects them as plain files. Apply the patch anyway. Only `error:` lines
mean the patch doesn't fit.

Then reload the web UI with **Ctrl+F5**.

| Check | Pass |
|---|---|
| 3.1 `git apply --check` printed no `error:` lines (the "has type 100755" warnings on a fresh Ragnar are harmless) | The patch fits your Ragnar |
| 3.2 **Mesh → Heimdallr Nodes** exists | Tab shows the node with a green dot and "seconds ago" |
| 3.3 The tiles fill in | Mgmt frames and Deauth say "since <time>"; Findings says "last 24 h" |
| 3.4 Each bubble opens: Findings, Access Points, PMF Readiness, Timeline, Monitoring, Settings | No errors, no blank sections |
| 3.5 Any other Ragnar feature you use | Still works as before |
| 3.6 Under the node status, a line `Heimdallr: tab … · bridge … · firmware …` | The three versions match the setup report (see *Reporting*); none says "not reported" |

## 4. Your networks and settings (15 min, then wait 15 min)

1. **Monitoring** → tick your own network names → **Save monitoring**.
2. A line "Learning: <network> (15 min left)" appears.
3. After 15 minutes, open **Access Points**, tick **Your networks only**.

| Check | Pass |
|---|---|
| 4.1 Save shows "Saved. The bridge applies it within a few seconds." | No "read-only" warning |
| 4.2 After the learning window, every radio of your networks shows **yours** in the Yours? column | The Monitoring badge shows no count |
| 4.3 The header reads "N of M radios" with the toggle on, "M radios" with it off | Counts make sense |
| 4.4 Alert profile → **Troubleshoot** → Save; turn a phone's Wi-Fi off and on | Within a minute or two an **info** disconnect finding for the phone, with the reason in plain English. The sensor hops channels, so it can take two or three tries. Switch back to **Alert** afterwards. |

## 5. Evil-twin detection (5 min)

Only after 4.2 passed.

1. On an Android phone, start a hotspot with **exactly the name of one of your
   networks** and **no password**. Leave it on for 2 minutes, then turn it off.

| Check | Pass |
|---|---|
| 5.1 Within about a minute, a **high** finding "Unknown AP broadcasting your network '...'" | It says the security differs, e.g. "open, no PMF (yours: wpa2, PMF optional)" |
| 5.2 The same finding in Watchtower and on the Dashboard | High findings reach both |
| 5.3 Access Points (your networks only) lists the phone first, as **untrusted** | The Monitoring badge shows 1 |
| 5.4 After the phone's hotspot is off: **Clear** on Recent findings, confirm | The list says "Cleared …: N older findings hidden", the Findings tile shows 0, **show cleared** brings them back greyed out, and Watchtower still lists them |

The phone stays listed as untrusted until it hasn't been heard for 30 days;
that's expected.

### 5b. Network report card (5 min, longer if you change an AP)

1. Open **Access Points**. The **Your networks** card is at the top.
2. Click **show radios** on one network, then **show all**.
3. *(Optional, on equipment you own)* Turn WPS on for one of your APs, wait
   two minutes, then turn it off again.

| Check | Pass |
|---|---|
| 5.5 One line per network of yours, with a grade, its security and the issues behind the grade; hovering an issue explains it | Grades match what you know of your setup (for example "fair" for WPA2/WPA3 transition mode) |
| 5.6 **show radios** narrows the list to that network, the radios behind the grade first; **show all** brings everything back | The header says "… only" while narrowed |
| 5.7 Badges in the Security column (WPS on, TKIP, Transition, …) on your radios and the neighbours' | Neighbours get badges but no card line |
| 5.8 *(optional)* WPS turned on gives a **high** `own_ap_downgrade` "now advertises weaker protection: WPS turned on", the card turns **weak**, and it recovers after you turn WPS off | Within two minutes |

With firmware 0.4.0 the card grades only security and PMF and says to update
the firmware for the WPS and TKIP checks.

Karma, beacon floods, join floods and fake channel switches need an attack
tool to trigger: don't try them unless you run one in a lab, on equipment and
networks you own. During the 24-hour run (step 8), none of them should appear.
If one does, report it with its summary: it's either a real event or a false
alarm we need to tune.

## 6. PMF readiness and timeline (15 min)

1. Turn Wi-Fi off and on, on two or three devices on your network.

| Check | Pass |
|---|---|
| 6.1 **PMF Readiness** lists them with a status (ready / would lose Wi-Fi / unknown / open) | Phones from the last few years show **ready** |
| 6.2 **Timeline** lists them; picking one shows **Joined <network> · <band> ch N** | Times match when you reconnected |
| 6.3 Some reconnects may be missing | Expected: the sensor hops channels. Note roughly how many of your reconnects appeared. |
| 6.4 A device without a name shows *unnamed* (or *private address*) with an **ⓘ** | Hovering the ⓘ explains how to identify it, and that one you can't account for should be treated as possibly unauthorized |
| 6.5 On an unnamed device you have identified, click **Name**, enter a name | It shows at once with "(named here)", in PMF Readiness and in the Timeline |
| 6.6 **Rename** it and leave the name empty | The name is removed and the ⓘ comes back |
| 6.7 A device Ragnar already names | Has no Name button |

If every device already has a name, skip 6.4–6.6 and note that in your report.

## 7. Channel focus (5 min)

1. **Settings** → tick **Listen only on your networks' channels** → Save.
   Leave **Still sweep the other channels, slowly** ticked.
2. Wait two minutes. On the Pi, run this, then again a minute later (it must
   run from the bridge's folder; use `~/heimdallr/bridge` if you run the
   bridge from the clone):

   ```
   cd /opt/heimdallr/bridge && python3 -m heimdallr_bridge --report
   ```
3. Untick the sweep, Save, and look at Settings again.
4. Tick the sweep again, then untick channel focus and Save.

| Check | Pass |
|---|---|
| 7.1 While on, Settings shows the channels it's listening on | They're your APs' channels |
| 7.2 Under the sweep, Settings says "Sweeping: one other channel every 10 s" | Sweep running (firmware 0.5.0 or later) |
| 7.3 The report's `Sweep:` line counts visits, and the count grows on the second run | The sensor leaves your channels now and then |
| 7.4 With the sweep off, Settings warns in amber that an impersonator on another channel would go unheard | The gap is shown, not hidden |
| 7.5 After turning focus off, the Channel tile goes back to changing and the sweep tick box is greyed out | Hopping restored |

With firmware 0.4.0, 7.2 says the firmware can't sweep yet: that's expected
until you reflash.

### 7b. Wi-Fi Defense with the sensor (10 min)

Needs firmware 0.6.0, bridge 0.10.0 and patch 0.13.0. Reload the web UI with
**Ctrl+F5** first: Wi-Fi Defense's script is cached.

1. Open Ragnar's **Wi-Fi Defense** tab and look at **Monitor adapter**.
2. Choose **Heimdallr sensor (XIAO)**, leave the channel on `hop`, 15 s, and
   press **Scan**.
3. Type the channel of one of your APs into the channel box, set 60 s, Scan
   again, and watch the Heimdallr Nodes tab's Channel tile during the scan and
   after it (it updates every 30 s).
4. Press **Enable monitor** with the sensor chosen.
5. Look at the adapter lists under **Airtime & link quality** and **Client
   isolation**.
6. Tick **Continuous** for 2 minutes, then Stop.
7. *(If you have a USB adapter in monitor mode)* Scan the same pinned channel
   with each, one after the other.

| Check | Pass |
|---|---|
| 7b.1 The list shows **Heimdallr sensor (XIAO)** | Listed and selectable. With older firmware: greyed out with "update its firmware to 0.6.0" |
| 7b.2 The hop scan finishes and the status line reads "N frames · time · Heimdallr sensor · ch …" | Your APs are in **Access Points seen**; the channels listed are the sensor's channel plan |
| 7b.3 The pinned scan lists only that channel; the Channel tile shows it during the scan and goes back to changing afterwards | The sensor returns to its plan |
| 7b.4 Enable monitor says "No need: the Heimdallr sensor is always listening" | Nothing breaks |
| 7b.5 The sensor is greyed out there, with "needs a USB adapter here" | Those tools stay with the USB adapter |
| 7b.6 Continuous runs without errors, and the Heimdallr Nodes tab keeps counting frames | Both jobs run side by side |
| 7b.7 *(USB adapter)* Both scans list about the same APs | Note the frame counts of each |
| 7b.8 A hop scan in a busy place with enterprise APs (guest networks) doesn't say **Under Attack** for a beacon flood | Access Points seen has a Band column. Any beacon-flood card lists each band and how many guest/IoT BSSIDs it left out |
| 7b.9 After one **Trust current APs**, a neighbour's network heard from a new radio shows as **Untrusted radio on a network that isn't yours** (a warning), not an evil twin | Needs your networks set in the Heimdallr Nodes tab. An untrusted radio on one of *your* networks is still a critical evil twin |

If the status line ever says "the sensor dropped N frames", note N and where
you were: it tells us how busy the air was for the sensor's USB link.

### 7c. Handshakes and deep scan (15 min)

Needs firmware 0.7.0, bridge 0.14.0 and patch 0.15.0. Reload with **Ctrl+F5**.

1. Run `python3 -m heimdallr_bridge --report` (in `/opt/heimdallr/bridge`) and look at **Handshakes** under Sensor.
2. Disconnect a phone from one of your networks and reconnect it. Then open its **Timeline**.
3. Type a wrong password for one of your networks on a phone or laptop, then cancel.
4. Open **Settings** and look at the two new tick boxes. Tick **Check for leaked saved-network names**, read the question, accept, Save.
5. In **Wi-Fi Defense**, choose the sensor, tick **Deep scan**, 30 s, Scan. Untick the leak check in Heimdallr Settings and scan again.
6. Leave it running through a busy hour (arrival or lunch).

| Check | Pass |
|---|---|
| 7c.1 `--report` shows data frames checked and handshake messages counting; `eap_dropped` stays 0 or small | The sensor keeps up with the data frames on your busiest channel |
| 7c.2 The phone's timeline shows "logged in (full handshake)" | The sensor heard the login |
| 7c.3 The wrong password shows "handshake started but not finished (messages 1-2): usually a wrong password", or a disconnect "right after joining: … wrong password". Android uses a different private address per network: look for a new device at the top of the Timeline | One of the two, within about a minute; if neither, the sensor may have been on another channel: tick "Listen only on your networks' channels" and try again |
| 7c.4 Both tick boxes are there; the leak check asks before turning on, and then says how many of your devices it watches | No error on Save |
| 7c.5 The deep scan's status line has no "firmware 0.7.0" note; with the leak check off it says the leak check was off | `deep` scans run like normal ones |
| 7c.6 *(if your APs hand out PMKIDs)* One `pmkid_exposed` (low) per radio, and a **PMKID** badge on the report card | Informational |
| 7c.7 No `handshake_harvest` or `pmkid_harvest` (high) during the busy hour, unless you know of an attack | Mediums: note how many, and send `--why`-style details if you can |
| 7c.8 The Heimdallr Nodes tab and the frame counters keep going as before | Listening to data frames doesn't slow the rest down |

## 8. Leave it running for a day

Leave everything as it is (profile **Alert**) for 24 hours, then look at
**Findings** and the Dashboard.

| Check | Pass |
|---|---|
| 8.1 The node is still green, frames still counting | No crashes or stalls |
| 8.1b No `karma_ap`, `beacon_flood`, `join_flood` or `csa_spoof` findings, unless you know of an attack | Report any you get, with the summary |
| 8.1c *(firmware 0.7.0)* No high `pmkid_harvest` or `handshake_harvest`, unless you know of an attack | Note any mediums and when they came |
| 8.2 Note each **high** finding | Was it a real problem, a misbehaving AP of yours, or a false alarm? Your judgement is the most useful part of this test. |

## 9. AI features (optional, 15 min)

Needs Ragnar's AI on. Tell us your **provider and model** (e.g. OpenAI
gpt-5.4-nano, Ollama qwen2.5:3b) and whether it has a GPU.

**On a self-hosted model, let the Dashboard finish first:** wait until its AI
cards have loaded before 9.1–9.4, or the request queues behind Ragnar's AI
Insights (see [Heimdallr - AI Insights Integration](../README.md#heimdallr---ai-insights-integration)).
If one still times out, wait a minute and retry, and note it in your report.
That isn't a failure.

| Check | Pass |
|---|---|
| 9.1 **Explain** on a finding | An answer with Verdict / Evidence / Likely cause / Recommended actions, within 3 minutes |
| 9.2 **Explain with AI** on a device in Timeline | A short history and likely cause |
| 9.3 **PMF Readiness** → pick a network with devices that would lose Wi-Fi → **Plan with AI** | **Readiness** says "Not ready yet" and names those devices; **Blockers** lists exactly them, one line each, matching the tiles. Rollout steps deal with them *before* requiring PMF and end with setting PMF back to optional if a device can't join. No access point is listed as a device. |
| 9.4 **Plan with AI** on a network with none at risk | **Readiness** says "Ready for the devices seen so far"; **Blockers** says "None" |
| 9.5 With "All networks" selected | The button reads "Pick a network to plan" |
| 9.6 Chat assistant: "what has Heimdallr seen today?" | It uses the Heimdallr tool and the answer matches the tab |
| 9.7 Dashboard → *Passive Monitoring & Wi-Fi Defense* → Show More | A **Wi-Fi sensor** section; the title includes "Heimdallr: N in 24 h" |
| 9.8 Wi-Fi Defense scan (a USB adapter or the Heimdallr sensor) → **Analyze with AI** | A **Heimdallr sensor** section; status says "covers ... + Heimdallr sensor" |

For each, note whether the answer was **right**, **partly right** or
**wrong**, and how long it took. Wrong answers are as useful as right ones.
In a Plan with AI, Readiness and Blockers are written by Heimdallr itself;
the Rollout steps and Watch-outs are the AI's, so judge those most closely.

## 10. Remove it (5 min)

```bash
cd /home/ragnar/Ragnar && git apply -R ~/heimdallr-nodes.patch && sudo systemctl restart ragnar
cd ~/heimdallr/bridge && sudo bash install.sh uninstall
```

| Check | Pass |
|---|---|
| 10.1 The Heimdallr Nodes tab is gone after Ctrl+F5 | Ragnar is as before |
| 10.2 `systemctl status heimdallr-bridge` | Not found / inactive |

## Reporting

One report per setup, filed in the repository as an issue: **New issue → Test
report**. The form asks for:

1. **The setup report.** On the Pi, run this and paste the whole output:

   ```bash
   cd ~/heimdallr/bridge && python3 -m heimdallr_bridge --report
   ```

   It lists versions, settings and counts only (firmware, Ragnar version,
   USB devices, how many APs, devices and findings), never a MAC address,
   network name, IP address or device name, so it's safe to paste as it is.
2. **The checks that failed or were skipped**, one line each, e.g.
   `2.5 fail: took about 40 s to reconnect`. Anything you don't list counts as
   passed.
3. **Your judgement of each high finding** from the 24-hour run (section 8),
   using placeholders like "my AP-2".
4. **The AI provider and model**, if you tried section 9, and anything in
   this plan that was confusing.

For something broken, use **New issue → Bug report** instead. It asks for the
same report with the bridge log added:

```bash
cd ~/heimdallr/bridge && sudo python3 -m heimdallr_bridge --report --with-log
```

The log part replaces MAC addresses, IPs and every network and device name
Heimdallr or Ragnar knows with `MAC-1`, `IP-1`, `NAME-1` and so on. That
masking is best-effort, so **read it before posting**. Please never send the
files in `/var/lib/heimdallr/`: they list the devices on your network.
