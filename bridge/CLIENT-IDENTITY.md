# Local client identity

Bridge 0.23.0 · Schema 1 · Managed inventory

For cross-project review, share this guide and synthetic examples only.
The live client file contains private network and device data.

## Data flow

| Code | Inputs and use |
|---|---|
| XIAO `sta` | Reports the client MAC, association type, BSSID, SSID, channel, signal, RSN, PMF and security. No hostname or keys required. |
| `Bridge._refresh_client_identities` | Classifies the last associated BSSID using existing trust and explicit inventory permissions. Channel focus grants no permission. |
| `DeviceDirectory.client_identity` | Resolves exact aliases, asset labels and network-specific inventory evidence for Trusted radios only. |
| `LocalInventory.enrich` | Checks an administrator-provided lease file or snapshot for an exact MAC on a mapped Trusted or Managed radio. |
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
    "inventory_class": "trusted",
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
  MAC alias in `known`), `ragnar_label` (asset label), `dhcp`, `router`,
  `ragnar_hostname`, then `discovery`.
  The first two are user-defined and apply across trusted networks for that
  exact MAC. Prefix and nearby-radio guesses do not qualify.
- By default `hostname` and `vendor` come from the Ragnar host record matching
  both MAC and network name. Ragnar hostname cleanup removes local suffixes.
  A vendor is a hint. With only a vendor, display name and source are null.
- `inventory_last_seen` is the host row's timestamp string or null. Preserve
  its format and any supplied offset. A zone-free time has unknown offset.
  This timestamp describes the Ragnar scan. It cannot date an alias edit.
  Outer `last_seen` records wireless observation time in Unix seconds.
- The object may be absent. Ignore unknown schema versions. For Managed
  clients fall back to the MAC. Other classes retain legacy labels.
  Escape names as untrusted text.

## Inventory permissions

Bridge 0.23.0 records `inventory_class` on each client even if no name was
found. It describes the last radio observed for that client. It does not
establish device ownership or authorize any action against the client.

| Value | Eligible evidence |
|---|---|
| `trusted` | Existing manually trusted or learned radio. Local aliases, Ragnar inventory and any mapped exports. |
| `managed` | Explicitly authorized customer radio. Only its mapped local exports. No fallback to global names in the Bridge PMF report. |
| `unmanaged` | No new identity enrichment. Existing observation and detection continue. |

Explicit distrust takes precedence, followed by existing trust, then
membership in `managed_bssids`. All other radios are Unmanaged. List exact
radio addresses individually. There is no wildcard, prefix, SSID inheritance
or focus override. Management neither starts nor disables existing trust
learning. Avoid adding customer SSIDs to your own networks.

## Optional offline imports

Disabled by default. For a customer radio authorized for inventory, add
both settings in `/etc/ragnar/heimdallr.json`. For an already trusted radio
only the file mapping is needed. Radios sharing one DHCP scope can use the
same stem. Keep separate customer inventories in separate files.

```json
{
  "managed_bssids": ["02:00:00:00:00:02"],
  "client_inventory": {"02:00:00:00:00:02": "lab"}
}
```

An administrator supplies one or both files under
`/var/lib/heimdallr/inventory/`. Keep the directory private to the administrator
and the Bridge. Replace exports atomically. Use regular UTF-8 files up to
1 MiB and stems of 1–48 ASCII letters, digits, underscores or hyphens.

- `lab.leases` accepts a local dnsmasq IPv4 lease export with absolute Unix
  expiry seconds. Zero means infinite. Expired leases, conflicting names
  for one MAC and invalid hostnames are ignored. IPs and lease client IDs
  are never copied into the identity. A synthetic row follows.

  ```text
  0 02:00:00:00:00:01 192.0.2.10 cart-01 *
  ```

- `lab.json` accepts a snapshot produced by an existing router or local
  discovery inventory. Use one entry per MAC. Source must be `router` or
  `discovery`. Supply an actual observation time in Unix seconds. Future
  entries and observations at least 24 hours old are ignored.

  ```json
  {"02:00:00:00:00:01": {"hostname": "cart-01", "source": "router", "last_seen": 1796781888}}
  ```

An imported hostname adds `hostname_source`, `hostname_last_seen` and
`hostname_expires_at`. The two times are Unix seconds or null. DHCP exports
provide expiry only, so their last-seen value is null. An infinite lease has
null expiry. Remove stale infinite leases from the export. A configured alias
or asset label keeps its display priority. `inventory_last_seen` continues
to refer exclusively to Ragnar. Reading an export never creates a client.
The Bridge makes no discovery requests and stores no router credentials.

## Refresh and retention

Refresh occurs on startup, association, settings reload and sensor heartbeats.
The directory and local exports normally reload every 60 seconds, on the
next eligible lookup. The Bridge checks expiration on every lookup. Missing
or invalid files fall back to the remaining sources. Full-MAC aliases work
without Ragnar. A lookup returning no evidence removes the object, including
when inventory is missing. Removing authorization or roaming to an
unmanaged radio clears the imported identity on refresh.
Legacy `name` and `match` retain their existing semantics and may contain
older display text. ClientBook uses its existing save interval, 30-day cutoff
on load and Start fresh action.

## Ragnar patch 0.20.0 compatibility checklist

Patch 0.19.0 reads legacy `name` and `match` through `_pmf_report`.
Patch 0.20.0 adds local inventory to Access Points and PMF Readiness.
Use these checks when validating the upgrade.

- Show the effective classification separately from ownership. Gate editing
  on Bridge 0.23.0 or newer. For older records with no class, preserve
  legacy behavior and leave the classification unknown.
- Offer Manage and Remove management on individual radios. Save
  `managed_bssids` and `client_inventory` together, preserving unrelated
  settings. Keep existing Trust, Untrust and own-network settings independent.
  Show conflicts with existing trust or distrust before saving. Warn when
  an inventory file mapping is missing.
- In PMF readiness, show the MAC alongside a safe text label, source and
  freshness. Managed clients with no scoped identity must display their
  MAC even when the legacy fields contain a name from another site.
- Test round trips, revocation, roaming, two customers with the same client
  MAC, mixed Bridge versions and zero changes to trust or detector settings.

## Change history

| Bridge | Schema | Producers | Consumers |
|---|---|---|---|
| 0.22.0 | 1 | Full-MAC aliases, asset labels, network-scoped host inventory | Local PMF report and diagnostic name masking |
| 0.23.0 | 1 | Optional scoped DHCP, router and local discovery exports | Same local consumers, hostname provenance and per-radio inventory class |

Record future sources, precedence, timestamps, scope, retention and consumers
here. Live discovery, direct router connectors and web alias editing remain
future work.
