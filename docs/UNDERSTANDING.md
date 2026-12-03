# Understanding what Heimdallr shows

Heimdallr hears every Wi-Fi network around it, including ones your own
equipment broadcasts that you never set up yourself. This guide explains what
you'll see in the **Heimdallr Nodes** tab, which of it is normal, and how to
tell when something deserves a closer look.

Heimdallr's rule throughout: **a false alarm is better than a missed threat.**
When it isn't sure, it tells you and leaves the decision to you.

## Networks you didn't create

Your access points almost certainly broadcast more networks than the ones you
configured. Typical extras:

- **Hidden networks.** A hidden network sends beacons with an empty name.
  Access points use them for their own purposes: linking to each other
  wirelessly (mesh), letting new devices of the same brand join for setup, or
  a hidden network you created yourself.
- **System networks with generated names.** Some vendors give these
  networks names made of a word and a string of letters and digits. On
  UniFi, for example:
  - `element-` followed by 16 characters: the network new UniFi devices join
    to be adopted over Wi-Fi (the **Auto-Link** setting, called *New Device
    Auto-Link* or *Element Adoption* in some versions).
  - `vwire-` followed by 16 characters: the wireless link between access
    points (the **Wireless Meshing** setting).

  These come from community reports rather than vendor documentation, and
  menus move between versions; use your controller's settings search.
- **Addresses your controller doesn't list.** Every network on every band of
  an access point has its own radio address (BSSID). Controllers usually show
  one address per access point, so most of these won't appear there. That
  doesn't make them strangers.

**Why Heimdallr can show a hidden network's name** when other Wi-Fi scanners
show it blank: it also listens to the replies an access point sends when a
device asks for that network by name, and keeps the name once it has heard
one. It's the same hidden network; Heimdallr just knows what it's called.

**If you don't need them**, you can usually switch them off: on UniFi, turn off
Auto-Link (if you adopt devices with a cable) and Wireless Meshing (if every
access point is wired). The access points are reconfigured when you save,
which may restart their radios: see *Restarts cause short-lived alarms* below.

## "Yours", hints, and what they mean

The **Yours?** column in **Access Points**:

| What it says | What it means |
|---|---|
| **yours** | Trusted: learned as yours, or trusted by you |
| **yours** · same AP | Trusted automatically as another radio of an access point you already trust (same first five address bytes) |
| **yours** · trusted by you | You clicked **Trust** |
| **not trusted** | Broadcasting one of your network names from a radio Heimdallr hasn't learned as yours: an evil-twin alert |
| **marked not yours** | You clicked **Untrust** |
| **looks like another network of your AP: check, then Trust** | Not trusted, but its address follows the pattern of one of your trusted radios |
| **your AP's hidden network** | A hidden network whose address follows the pattern of one of your trusted radios |
| **a network of your AP** | A named network that isn't one of yours, coming from your access point's hardware (a system network, for example) |
| *(empty)* | A neighbour's network, or one Heimdallr can't place |

**How the "your AP" hints work.** Access points make each extra network's
address from their own by small, predictable changes. Heimdallr compares a
radio's address with your trusted radios and recognises three patterns:

1. the first five bytes are identical (another radio of the same access point);
2. the fourth byte differs and the "locally administered" bit is set, with
   the rest identical;
3. the first byte differs and the "locally administered" bit is set, with the
   last five bytes identical.

A stranger's access point matching that closely by chance is about one in a
trillion. **But a hint is not proof:** anyone impersonating your network can
copy an address. That's why Heimdallr never trusts a radio because of a hint.
Trust only comes from the 15-minute learning window after you tick a network
as yours, or from your own **Trust** click.

**How to check a radio really is yours:** power-cycle one access point at a
time and watch **Last heard** in Access Points. A radio that stops updating
while that access point is off, and comes back when it's on, belongs to it.
Your controller's client and device lists don't help here, since they don't
show these extra addresses.

## Restarts cause short-lived alarms

When an access point restarts (a power cycle, a firmware update, or saving
settings that re-provision it), Heimdallr can report, all within a minute or
two:

- **Broadcast deauth, 1 frame:** the access point telling its devices it's
  going away. A handful of frames like this is routine; attacks send floods.
- **A deauth flood from one of your devices:** a laptop or phone repeatedly
  giving up on an access point that just vanished.
- **"Now advertises weaker protection"** and then **"keeps switching
  between …"**: while booting, an access point briefly advertises default
  security settings before its configuration loads, which looks like a
  downgrade and then like two transmitters sharing its address.

**With firmware 0.4.0 or later, Heimdallr notices restarts itself.** The
sensor reports when one of your access points stops beaconing and when it's
back. Access Points shows "stopped beaconing …" and then "restarted … (down
N s)", and a finding about an access point that restarted within the last
three minutes says so in its text ("This AP restarted: it was silent for 50 s
and came back 12 s ago …"). The finding still counts at its usual severity:
an explanation, not a pardon.

Note when you restarted equipment. Findings from that minute are almost
certainly the restart. The same findings **at a time nobody touched anything**,
or a downgrade that **doesn't go away** after a few minutes, are worth
investigating: that's what an impersonator would look like too.

**Explain** helps here: its signal check compares the deauths' signal strength
with the access point's usual beacon signal (with firmware 0.4.0, an average
over many beacons and how much it normally varies). A close match means the
access point itself sent them; one far outside its usual range suggests a
different transmitter using its address. Its **Restart check** says when the
access point restarted near the finding.

## A deauth flood that may be your own access point

Busy offices see bursts of deauths from their own access points every
morning, after breaks and after lunch: devices that wake up, come back in
range or walk past send data to an access point that has already dropped
them, and it tells them to reconnect. When every frame in a 10 s burst is
like that (your trusted radio, a stale-session reason, about the signal of its
own beacons), Heimdallr rates it `medium`: "turned away … with stale
sessions".

When such a flood still shows **high**, one frame in the window didn't fit.
Explain on the finding gives a command to run on the Pi; it lists each sender
and why its frames did or didn't fit:

```bash
cd /opt/heimdallr/bridge && sudo python3 -m heimdallr_bridge --why --ch 11 --since 10:00 --until 10:45
```

The usual answers: a radio of yours that isn't trusted yet (a printer's Wi-Fi
Direct, a new access point: trust it in Access Points), or a sender you can't
account for, which is what an attack looks like. The output is safe to paste
into a GitHub issue.

Two things that look odd in it are normal (bridge 0.13.1):

- **A neighbour's access point clearing its own stale sessions.** Its frames
  are checked the same way against its own beacons ("fits (a neighbour's
  AP)"), and they don't make your burst HIGH: a deauth under a neighbour's
  address can only disconnect the neighbour's devices. A neighbour's burst on
  its own is `low`. Only take a network off **Your networks** if it really
  isn't yours: a radio broadcasting one of your networks is never treated as
  a harmless neighbour.
- **"heard from its own channel".** A strong 2.4 GHz access point is also
  heard, much weaker, a few channels away. That copy is judged on the access
  point's own channel instead.

Every Explain answer for these findings ends with a **Check** line written by
Heimdallr, not the AI: the one check only you can do, such as looking in the
access point's own log.

## Keeping the list tidy

| Tool | Where | What it does | Use it when |
|---|---|---|---|
| **Last heard** | Access Points | When each radio was last reported. The sensor re-reports radios it still hears at least every 10 minutes, so anything older than about 15 minutes has gone quiet. | Checking whether a network is still on air |
| **Clear** | Findings | Hides the findings listed now from the list, the Findings tile and the Dashboard's Wi-Fi sensor section, which says how many were cleared. **show cleared** brings them back. Nothing is deleted: Watchtower, Explain and the timeline keep them. | You've dealt with what's listed and want new findings to stand out |
| **Forget old radios** | Access Points | Removes radios not heard for 15 minutes, an hour or a day. Learned trust, settings and names stay. | You switched networks off and want them out of the list |
| **Start fresh** | Settings | Forgets the learned access points, PMF readiness, the timeline and which radios were learned as yours, then learns your networks' radios again for 15 minutes. Settings, Trust / Untrust choices and device names stay. | After re-provisioning or replacing access points (their radios can come back with new addresses, which raise evil-twin alerts every hour until trusted), other big changes to your network, or to start over |
| *(automatic)* | | Radios not heard for 30 days are forgotten | |

**Clearing can't silence a problem that's still going on:** a radio still
impersonating your network raises a new finding within the hour, and a new
finding shows as usual.

**Radios that are still on air always come back**, within about 10 minutes.
Forgetting them doesn't stop them broadcasting; if one keeps returning, it's
still being sent, and the place to switch it off is the equipment itself.

After **Start fresh**, a radio of yours that isn't heard during the 15-minute
learning window (one on a channel the sensor rarely visits, for example) will
raise an evil-twin alert when it turns up later. Check it, then click
**Trust**.

## The report card

The **Your networks** card at the top of Access Points grades each network of
yours by its **weakest radio**: one forgotten AP with WPS on makes the whole
network weak.

| Grade | When |
|---|---|
| **weak** | Open (not Enhanced Open), WEP, WPA1, TKIP allowed, or WPS on |
| **fair** | WPA2-Personal with PMF off, or an AP that hands out PMKIDs on a password network |
| **good** | WPA2-Personal with PMF on, WPA2/WPA3 transition mode, Enterprise with PMF not required, or Enhanced Open |
| **strong** | WPA3, or Enterprise with PMF required |

- **Transition mode** (WPA2/WPA3) grades "good" with a badge (patch
  0.15.1; it was "fair" before). Devices that can use WPA3 do, older ones
  use WPA2, so it's never weaker than WPA2 alone. An attacker can still push
  devices down to WPA2: switch to WPA3 only once PMF Readiness shows every
  device can.
- **A grade that moved** with nobody touching the AP: look under the radio's
  security in Access Points. Since bridge 0.14.1 a radio of yours says
  "changed 3 h ago: wpa2 → wpa2/wpa3" for a week after any change, upgrades
  included (a weaker setting is also a HIGH finding). If nobody changed the
  AP's settings, find out who. A radio that keeps flipping back and forth on
  its own is more likely the sensor misreading it: please report it.
- **WPS active** means someone pressed the WPS button: for about two
  minutes, any device can join. If nobody did, find out who.
- **WPS locked** means the AP stopped accepting WPS PINs, usually after
  failed guesses. Turn WPS off.
- **Hidden** and **802.11r** don't change the grade. Hiding a network's name
  adds no security; fast roaming is fine on its own.
- **What a grade can't see:** the Wi-Fi password's strength, or which login
  method an Enterprise network uses. "Strong" doesn't mean nothing to check.

Turning WPS or TKIP on, like weaker security or PMF, also raises a high
"now advertises weaker protection" finding, in case it wasn't you.

## Attacks beyond deauth

| Finding | What it means | Innocent cause |
|---|---|---|
| `karma_ap` | One radio used several network names within a minute: a rogue AP answering as whatever network devices ask for | None known: real access points give each network its own address |
| `beacon_flood` | Dozens of new networks in a minute, mostly with made-up addresses | A busy event nearby brings many new radios, but with real addresses |
| `own_ap_channel_switch` (low) | Your AP announced it's moving channel | Radar on a DFS channel (52 to 144), or auto-channel |
| `csa_spoof` | That announcement was fake: the AP stayed put, or the signal wasn't your AP's | An AP that cancels a switch, which is rare |
| `join_flood` | An AP flooded with join requests from made-up devices | After an AP restart every device rejoins, but those are your own devices |

Each finding says which of these applies. If you can't account for one,
treat it as an attack: find the transmitter by its signal strength.

## Handshakes, PMKIDs and saved networks

With firmware 0.7.0 the sensor also watches devices logging in to your
networks (the 4-way handshake). It sends only which handshake message it
heard, never anything that could be used to crack a password.

| Finding | What it means | Innocent cause |
|---|---|---|
| `pmkid_exposed` (low) | Your AP hands out a PMKID, which can be cracked offline if the password is weak | It's an AP setting (fast roaming or PMKSA caching), not an attack. Use a long random password, or WPA3 |
| `pmkid_harvest` | Your AP sent its PMKID to a device that never answered: how PMKID-grabbing tools work | A device walking out of range, or the sensor missing a weak device's answer. One is medium; several in a minute are high |
| `handshake_harvest` | A device logged in again right after a deauth that wasn't your AP's own: someone may have forced it, to capture the handshake | Your AP's broadcast deauths when it restarts (medium) |
| `pnl_leak` (low) | One of your devices asks for networks it remembers by name, which an evil twin can copy | Older laptops and some IoT devices do this; forget old networks on the device |

The leak check is **off** until you turn it on in Settings, because it reads
the network names your devices ask for (often homes and hotels). It only
reads your own devices, never passers-by, and the names never reach the AI.

The device timeline also shows each login: "logged in (full handshake)", or
"handshake started but not finished", which usually means a wrong password.
When the sensor missed the handshake but saw the AP disconnect a device
within seconds of joining, the disconnect says "right after joining: often
a wrong password" (or "possibly", for a reason that also means an expired
session). If nobody you know was typing a password then, find out which
device it is: something may be guessing your password.

## Wi-Fi Defense with the sensor

With the Ragnar patch, Ragnar's Wi-Fi Defense tab can use the Heimdallr
sensor instead of a USB adapter in monitor mode. Its detectors work the same
way. A few things differ from an adapter:

- **It hears what the sensor is listening to.** With the channel box on
  `hop`, the scan follows the sensor's own channel plan. With channel focus
  on, that's only your networks' channels, plus the slow sweep, so a short
  scan won't see much else. The status line lists the channels heard. Type a
  channel number to scan one channel; the sensor goes back to its plan
  afterwards.
- **Counts can be a lower bound.** The sensor sends at most 400 frames a
  second over USB. In very busy air it drops some beacons, and the status
  line says how many it dropped. A flood is still a flood.
- **No 6 GHz,** and no Airtime or Client isolation: those need all data
  frames, which the sensor doesn't send.
- **Deep scan works with firmware 0.7.0:** the sensor adds handshake
  summaries, so Ragnar's PMKID-harvest and handshake-harvest cards work as
  with an adapter. The PNL leak card needs the leak check on in Heimdallr
  Settings; the status line says when it was off. Ragnar's own cards keep
  their rating; where Heimdallr reads one differently (a PMKID is your AP's
  setting, or the deauth before a handshake was your own AP's), the card adds
  a "Heimdallr:" note.
- **The same attack can show up twice:** once in Wi-Fi Defense and once in
  Heimdallr's Findings, because both are watching. That's expected.

## Unnamed devices

In **PMF Readiness** and the **Timeline**, a device without a name shows as
*unnamed* or *private address*, with an **ⓘ**:

- **Unnamed:** Ragnar's scans haven't found it. Identify it from your access
  point or controller's client list (vendor, IP address) or its own web page,
  then give it a name with **Name**.
- **Private address:** usually a phone, tablet or laptop with Wi-Fi privacy
  on. Match it in your controller's client list.

Either way, **a device you can't account for should be treated as possibly
unauthorized**: block it at the access point or controller, then find out what
it is.
