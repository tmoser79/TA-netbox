# Add-on for NetBox

## About

Add-on for NetBox is a Splunk technology add-on with app id `TA-netbox`. A modular input periodically polls the NetBox REST API and writes a full inventory snapshot. JSON fields are extracted at search time. The indexed events supply NetBox as CMDB context for Splunk Enterprise Security.

The add-on is meant to run on a heavy forwarder or Splunk Cloud input tier.

Splunk technology add-on, app id `TA-netbox`, that periodically polls the NetBox REST API and indexes a full inventory snapshot. It is meant to run on a **heavy forwarder** or Splunk Cloud input tier and supply NetBox as CMDB context for Splunk Enterprise Security Exposure Analytics.

The collector takes a **full periodic snapshot**. It does not stream NetBox change events. Each successful run emits the current set of selected objects so later lookups and entity discovery can be rebuilt from a complete inventory.

The app id and install folder stay `TA-netbox`. The display name is `Add-on for NetBox`. The credential realm remains `TA-netbox`.

## Input design

This app uses **one modular input type**, `netbox`, that can select object types. A single stanza is enough for a heavy forwarder. Separate stanzas can still be created when different indexes, intervals, or object subsets are required.

Each run collects any combination of:

| Object type | NetBox endpoint | Sourcetype |
| --- | --- | --- |
| `devices` | `/api/dcim/devices/` | `netbox:device` |
| `virtual_machines` | `/api/virtualization/virtual-machines/` | `netbox:virtual_machine` |
| `ip_addresses` | `/api/ipam/ip-addresses/` | `netbox:ip_address` |
| `mac_addresses` | `/api/dcim/mac-addresses/` | `netbox:mac_address` |
| `sites` | `/api/dcim/sites/` | `netbox:site` |
| `interfaces` | `/api/dcim/interfaces/` | `netbox:interface` |
| `vm_interfaces` | `/api/virtualization/interfaces/` | `netbox:vm_interface` |
| `prefixes` | `/api/ipam/prefixes/` | `netbox:prefix` |
| `vrfs` | `/api/ipam/vrfs/` | `netbox:vrf` |
| `vlans` | `/api/ipam/vlans/` | `netbox:vlan` |
| `clusters` | `/api/virtualization/clusters/` | `netbox:cluster` |
| `tenants` | `/api/tenancy/tenants/` | `netbox:tenant` |
| `contacts` | `/api/tenancy/contacts/` | `netbox:contact` |
| `regions` | `/api/dcim/regions/` | `netbox:region` |
| `locations` | `/api/dcim/locations/` | `netbox:location` |
| `racks` | `/api/dcim/racks/` | `netbox:rack` |
| `platforms` | `/api/dcim/platforms/` | `netbox:platform` |
| `device_roles` | `/api/dcim/device-roles/` | `netbox:device_role` |
| `manufacturers` | `/api/dcim/manufacturers/` | `netbox:manufacturer` |
| `inventory_items` | `/api/dcim/inventory-items/` | `netbox:inventory_item` |
| `virtual_chassis` | `/api/dcim/virtual-chassis/` | `netbox:virtual_chassis` |
| `fhrp_groups` | `/api/ipam/fhrp-groups/` | `netbox:fhrp_group` |
| `services` | `/api/ipam/services/` | `netbox:service` |

The default selection is all of these types. One JSON event is written per object. `object_types` can still limit a stanza to a subset.

## Package the app

[Create a release with the title TA-netbox](https://github.com/tmoser79/TA-netbox/releases/new?title=TA-netbox). Choose a tag and publish the release. GitHub Actions attaches the tagged TGZ and ZIP packages, both with a single `TA-netbox/` directory.

Build a Cloud-ready archive that extracts to a single `TA-netbox` directory. Exclude tests, Git metadata, bytecode, and hidden files.

```bash
rm -rf /tmp/ta-pack && mkdir -p /tmp/ta-pack/TA-netbox
tar -C . --exclude='.git' --exclude='tests' --exclude='__pycache__' \
  --exclude='.gitignore' --exclude='*.pyc' -cf - . \
  | tar -C /tmp/ta-pack/TA-netbox -xf -
find /tmp/ta-pack/TA-netbox -type d -exec chmod 755 {} \;
find /tmp/ta-pack/TA-netbox -type f -exec chmod 644 {} \;
chmod 755 /tmp/ta-pack/TA-netbox/bin/netbox.py
tar -C /tmp/ta-pack -czf TA-netbox.tgz TA-netbox
```

Validate the package with AppInspect before upload:

```bash
splunk-appinspect inspect TA-netbox.tgz --mode precert --included-tags cloud
splunk-appinspect inspect TA-netbox.tgz --mode precert --included-tags private_victoria
splunk-appinspect inspect TA-netbox.tgz --mode precert --included-tags private_classic
```

## Heavy forwarder install

1. Copy this directory to the heavy forwarder as `$SPLUNK_HOME/etc/apps/TA-netbox`.
2. Create the destination index if it does not already exist, for example `netbox`. Index creation is an admin task and is not done by the add-on.
3. Restart Splunk, or reload the app.
4. Confirm the modular input is registered:

```bash
$SPLUNK_HOME/bin/splunk cmd python $SPLUNK_HOME/etc/apps/TA-netbox/bin/netbox.py --scheme
```

Search-time field extraction for the JSON sourcetypes is defined in `default/props.conf` with `KV_MODE = json`. The add-on does not use indexed JSON extraction. Install the app on search heads so those props are available at search time.

The modular input declares `python.version = python3` and `python.required = 3.9, 3.13`. Splunk selects the highest available interpreter from that list. The collector uses the standard library only.

## Splunk Cloud install

Upload the packaged `TA-netbox.tgz` as a private app. Splunk Cloud reruns AppInspect during install.

- Victoria Experience: install the app through Splunk Web or ACS. Modular inputs can run on the search head.
- Classic Experience: modular inputs run on an Inputs Data Manager. Self-service install on the IDM is not available; request the vetted package through Splunk Support. Also install the app on the search tier so `props.conf` is available.
- Enterprise Security search heads should receive the app when ES mapping will run there. Keep the input enabled on only one collection tier so the snapshot is not ingested twice.

Store the NetBox token with the credential-store REST endpoint as `sc_admin`. Do not put the token in `inputs.conf` or `passwords.conf`.

## Store the API token

Create a **read-only** NetBox API token. Prefer a v2 token (`nbt_<key>.<token>`). The add-on sends `GET` only and never writes to NetBox.

Store the token in the Splunk credential store on the heavy forwarder. Do **not** put the token in `inputs.conf`.

```bash
curl -k -u admin:<password> \
  https://localhost:8089/servicesNS/nobody/TA-netbox/storage/passwords \
  -d name=netbox_api_token \
  -d realm=TA-netbox \
  --data-urlencode password@-
```

Paste the token on stdin when prompted by `--data-urlencode password@-`, or pass `password=<token>` in a protected bootstrap step. Splunk encrypts the value with the local `splunk.secret`. Encrypted credentials cannot be copied from another instance.

Default credential coordinates:

- realm: `TA-netbox`
- name: `netbox_api_token`

Override them per input with `credential_realm` and `credential_name` if needed.

## Configure the input

Create `$SPLUNK_HOME/etc/apps/TA-netbox/local/inputs.conf`:

```ini
[netbox://inventory]
disabled = 0
interval = 86400
index = netbox
sourcetype = netbox
netbox_url = https://netbox.example.com
credential_name = netbox_api_token
credential_realm = TA-netbox
verify_ssl = true
object_types = devices,virtual_machines,ip_addresses,mac_addresses,sites,interfaces,vm_interfaces,prefixes,vrfs,vlans,clusters,tenants,contacts,regions,locations,racks,platforms,device_roles,manufacturers,inventory_items,virtual_chassis,fhrp_groups,services
page_size = 250
```

| Setting | Purpose |
| --- | --- |
| `netbox_url` | NetBox base URL. Must use `https` |
| `credential_name` / `credential_realm` | Token location in the Splunk credential store |
| `verify_ssl` | Must be `true`. TLS certificate verification cannot be disabled |
| `object_types` | Subset of the implemented NetBox object types. Default is all of them |
| `fields_<object_type>` | Optional comma-separated allowlist for one type, for example `fields_devices = nt_host,ip,mac,status,site`. Empty or omitted emits the whole object. A non-empty list keeps the named fields plus `object_type` and `id` |
| `sourcetype` | Prefix for per-object sourcetypes (`netbox` produces `netbox:device`, and so on) |
| `index` | Destination index |
| `interval` | Seconds between snapshots. `86400` is once per day |
| `page_size` | REST page size, 1–1000 |

To forward only selected fields for one type, set that type's allowlist. Leave the setting empty to emit the whole object:

```ini
fields_devices = nt_host,ip,mac,dns,serial,status,site
fields_sites =
```

There is no checkbox UI for field selection. CIM aliases at search time can use only fields that the input actually emitted.

Restart Splunk or reload inputs after saving the stanza.

A daily interval matches typical CMDB enrichment cadence. The script runs once per interval, writes the snapshot, and exits.

## Collection behavior

- REST lists use cursor pagination (`start` and `limit`) and follow the `next` link. If an older NetBox rejects `start`, the client falls back to offset pagination.
- Page size is honored and clamped to 1000.
- Transient HTTP failures (`429`, `500`, `502`, `503`, `504`) and connection errors are retried with backoff.
- After each successfully indexed page the input writes a checkpoint under the modular-input checkpoint directory. A failed run resumes at the unfinished page instead of skipping the rest of that object type. The checkpoint is removed only after every selected type finishes. The next successful interval starts a new full snapshot from the beginning.
- Authentication uses `Authorization: Bearer nbt_...` for v2 tokens and `Authorization: Token ...` for legacy v1 tokens.
- NetBox is contacted only over HTTPS with certificate verification enabled. The token is read from the Splunk credential store with the modular-input session key.

## Event fields

Each event is one JSON object. Splunk extracts the JSON keys at search time. Flattened fields intended for later Exposure Analytics mapping:

| Field | Typical NetBox source |
| --- | --- |
| `nt_host` | Device or VM name; parent device or VM for IP and MAC objects |
| `ip` | Primary IPv4/IPv6, or the IP object address without the prefix length |
| `mac` | Primary MAC, or the MAC object value |
| `dns` | `dns_name` on the primary or listed IP address |
| `serial` | Device or VM serial |
| `status` | Object status value |
| `site` | Site name |

The original NetBox payload is kept in `source_record`. Collection time is `snapshot_time` and is also used as the Splunk event time.

NetBox `last_updated` is copied to `netbox_last_updated`. It is **not** mapped to last seen. NetBox describes intended inventory state, not the last time an asset was observed on the network. Exposure Analytics sources built from this data should be treated as passive CMDB context.

This add-on indexes raw snapshots. Mapping those events into an ES lookup or entity-discovery source is a later search or ES configuration step.

## CIM fields

`default/props.conf` keeps `KV_MODE = json` and adds CIM Inventory aliases only where the snapshot already has a source field. Native JSON fields such as `serial`, `status`, `description`, `os`, `ip`, `mac`, `name`, and `interface` already use CIM Inventory names when NetBox provides them.

| Sourcetype | CIM field | Source |
| --- | --- | --- |
| `netbox:device` | `dest_host`, `dest` | `nt_host` |
| `netbox:device` | `dest_ip`, `dest` | `ip` |
| `netbox:device` | `mac` | lowercased `mac` |
| `netbox:device` | `vendor_product` | `vendor` and `product` |
| `netbox:virtual_machine` | `dest_host`, `dest_ip`, `dest` | `nt_host`, `ip` |
| `netbox:virtual_machine` | `hypervisor` | `primary_host` |
| `netbox:virtual_machine` | `mac` | lowercased `mac` |
| `netbox:ip_address` | `dest_host`, `dest_ip`, `dest` | `nt_host`, `ip` |
| `netbox:ip_address` | `mac` | lowercased `mac` when present |
| `netbox:mac_address` | `dest_host`, `dest` | `nt_host` |
| `netbox:mac_address` | `mac` | lowercased `mac` |
| `netbox:site` | none added | site records are locations, not compute or DNS events |
| `netbox:interface` | `dest_host`, `dest`, `mac` | `nt_host`, lowercased `mac` |
| `netbox:vm_interface` | `dest_host`, `dest`, `mac` | `nt_host`, lowercased `mac` |
| `netbox:inventory_item` | `dest_host`, `dest` | `nt_host` |
| `netbox:virtual_chassis` | `dest_host`, `dest` | `nt_host` |
| `netbox:service` | `dest_host`, `dest` | `nt_host` |
| other new sourcetypes | none added | no host, IP, or MAC source to alias |

Not mapped, because NetBox snapshots do not provide the source or the CIM meaning differs:

- Inventory `dns` is a name server. The event field `dns` is the NetBox `dns_name`.
- Inventory `enabled`, `family`, `version`, `cpu_*`, `mem`, and storage fields have no collected source.
- `dest_bunit`, `dest_category`, `dest_priority`, and `cim_entity_zone` are left to asset correlation.
- Network Resolution (DNS) describes query and response traffic. These sourcetypes are inventory snapshots, so `query`, `answer`, `message_type`, and related DNS fields are not created.
- `netbox:site` has `status`, `description`, and `name`, but no host, IP, MAC, or serial to alias.

## Tests

Tests mock HTTP and do not call a real NetBox.

```bash
python3 -m unittest discover -s tests -v
```

Covered cases include cursor pagination, the Authorization header, event shaping, retries, checkpoint resume after a failed page, and rejection of plaintext HTTP or disabled TLS verification.
