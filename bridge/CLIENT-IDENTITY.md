# Local client identity

Bridge 0.22.0 · Schema 1 · Managed inventory

For cross-project review, share this guide and synthetic examples only.
The live client file contains private network and device data.

## Data flow

| Code | Inputs and use |
|---|---|
| XIAO `sta` | Reports the client MAC, association type, BSSID, SSID, channel, signal, RSN, PMF and security. No hostname or keys required. |
| `Bridge._refresh_client_identities` | Checks the last associated BSSID against existing trusted radios. Channel focus grants no trust. |
| `DeviceDirectory.client_identity` | Resolves exact aliases, asset labels and network-specific inventory evidence. |
| `ClientBook.update_identity` | Saves the optional object in the local client record without changing radio timestamps, counts or PMF readiness. |
| `python3 -m heimdallr_bridge.clients` | Uses the display name in the local PMF report and always prints the MAC. |
| `report.known_names` | Adds cached display names and hostnames to diagnostic log masking, subject to the existing three-character minimum. |

The new object stays in the local inventory. This release adds no identity
fields to findings, timeline events, engagement records or serial messages.
Existing display labels in those paths remain unchanged. Identity has no
effect on trust, severity, alert thresholds or channel selection.

## Client record

Synthetic excerpt from `/var/lib/heimdallr/clients.json`.

```json
{
  "02:00:00:00:00:01": {
    "last_seen": 1796781888,
    "identity": {
      "schema": 1,
      "display_name": "Service cart",
      "source": "config",
      "user_defined": true,
      "hostname": "cart-01",
      "vendor": null,
      "inventory_last_seen": "2026-12-09T02:00:00"
    }
  }
}
```

- The outer MAC remains the key. A device can change addresses. Never
  combine records based on a name, vendor, signal or address prefix.
- `source` describes the selected display name. Priority is `config` (full
  MAC alias in `known`), `ragnar_label` (asset label), then `ragnar_hostname`.
  The first two are user-defined and apply across managed networks for that
  exact MAC. Prefix and nearby-radio guesses do not qualify.
- `hostname` and `vendor` come from the Ragnar host record matching both
  MAC and network name. Existing hostname cleanup removes local suffixes.
  A vendor is a hint. With only a vendor, display name and source are null.
- `inventory_last_seen` is the host row's timestamp string or null. Preserve
  its format and any supplied offset. A zone-free time has unknown offset.
  This timestamp describes the Ragnar scan. It cannot date an alias edit.
  Outer `last_seen` records wireless observation time in Unix seconds.
- The object may be absent. Ignore unknown schema versions. Fall back to
  the legacy display label or MAC. Escape names as untrusted text.

## Refresh and retention

Refresh occurs on startup, association, settings reload and sensor heartbeats.
The directory normally reloads every 60 seconds. Full-MAC aliases work
without Ragnar. A lookup returning no evidence removes the object, including
when inventory is missing. Switching to an untrusted radio removes it too.
Legacy `name` and `match` retain their existing semantics and may contain
older display text. ClientBook uses its existing save interval, 30-day cutoff
on load and Start fresh action.

## Change history

| Bridge | Schema | Producers | Consumers |
|---|---|---|---|
| 0.22.0 | 1 | Full-MAC aliases, asset labels, network-scoped host inventory | Local PMF report and diagnostic name masking |

Record future sources, precedence, timestamps, scope, retention and consumers
here. Direct DHCP lease import, discovery, router connectors and web alias
editing are future work.
