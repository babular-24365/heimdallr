# Heimdallr bridge (Pi side)

Runs on the Ragnar Pi. **Proof of concept so far:** naming the devices in Heimdallr's frames with what Ragnar already knows. The serial reader and Watchtower output come next (Phase 2).

## Device names from Ragnar

`heimdallr_bridge/ragnar_devices.py` looks up each MAC address in a frame (sender, receiver, AP) and labels it. It only reads Ragnar's data and never writes to it.

| Source on the Pi | What it gives |
|---|---|
| `<ragnar>/data/networks/<network>/db/<network>.db`, table `hosts` | The devices behind Ragnar's network view: MAC, IP, hostname, vendor, network |
| `<ragnar>/data/asset_meta.json` | Names you assign in Ragnar's **Asset Inventory**. These take priority over hostnames, so naming a device in Ragnar names it in Heimdallr too. |
| `known` in Heimdallr's config | Your own MAC or MAC-prefix names. Best for AP radios, which Ragnar never sees directly. |

Each address gets one of these match types:

| `match` | Meaning |
|---|---|
| `exact` | Ragnar knows this MAC. The name comes from your Asset Inventory label, else hostname, else vendor and IP. |
| `config` | Matched a `known` entry; the longest prefix wins |
| `near` | Same first five bytes as a device Ragnar knows (ignoring the locally-administered bit). Usually one of that AP's radios (BSSIDs). This is a heuristic. |
| `broadcast` | `ff:ff:ff:ff:ff:ff`, sent to everyone |
| `private` | A randomized (private) address not in Ragnar, typically a phone using privacy addressing |
| `unknown` | Not found |

How it reads Ragnar:
- **Read-only, never blocking.** Databases are opened read-only (`mode=ro`). Ragnar runs them in WAL mode, so reads never block its scanner, and a write Ragnar hasn't finished is simply not seen yet.
- **Cached.** Data reloads at most once a minute.
- **Cleaned up.** Ragnar's placeholder addresses (`00:00:…`) are ignored. When a device appears on several networks, the live, most recent record wins.

**Limits:**
- Ragnar only sees devices on networks the Pi is connected to. **Guest-network or other-VLAN clients won't be found**; they show as `private` or `unknown`.
- If Ragnar's login and database encryption are turned on, the files may not be readable. Reading Ragnar's web API (`/api/network`, `/api/inventory`) would be the fallback, and it needs a login session.

## Try it on the Ragnar Pi

Copy the `bridge` folder to the Pi, then from inside it:

```bash
python3 -m heimdallr_bridge.ragnar_devices list
python3 -m heimdallr_bridge.ragnar_devices lookup aa:bb:cc:dd:ee:ff
python3 -m heimdallr_bridge.ragnar_devices annotate capture.log
```

- If Ragnar isn't installed at `/home/ragnar/Ragnar`, add `--ragnar-dir /path/to/Ragnar`.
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

The tests build a fake Ragnar data folder with the same layout, using made-up MAC addresses. They cover:
- the match types
- name priority
- duplicate records across networks
- reading while Ragnar holds an unfinished write
- that the database file is never modified
- reload caching
- the `annotate` command
