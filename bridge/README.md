# Heimdallr bridge (Pi side)

Runs on the Ragnar Pi. **Proof of concept so far:** naming the devices in Heimdallr's frames with what Ragnar already knows. The serial reader and Watchtower output come next (Phase 2).

## Device names from Ragnar

`heimdallr_bridge/ragnar_devices.py` looks up each MAC address in a frame (sender, receiver, AP) and labels it. It only reads Ragnar's data and never writes to it.

| Source on the Pi | What it gives |
|---|---|
| `<ragnar>/data/networks/<network>/db/<network>.db`, table `hosts` | The devices behind Ragnar's network view: MAC, IP, hostname, vendor, network. One database per network Ragnar has scanned. |
| `<ragnar>/data/networks/.last_ssid` | The network Ragnar is scanning now (the active network) |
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

## Try it on the Ragnar Pi

Copy the `bridge` folder to the Pi, then from inside it:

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

The tests build a fake Ragnar data folder with the same layout, using made-up MAC addresses. They cover:
- the match types
- name priority and cleanup, including Ragnar's "unknown" values and repeated hostnames
- duplicate records across networks
- the active network: ranking, flags on earlier scans, and the `list` scopes
- reading while Ragnar holds an unfinished write
- that the database file is never modified
- reload caching
- the `annotate` command
