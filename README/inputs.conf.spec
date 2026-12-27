[netbox://<name>]
account = <string>
* Name of a NetBox connection created under Configuration > Account.
* The account supplies both URL and token. Leave unset for legacy inputs.

netbox_url = <string>
* For legacy inputs with no account only.
* Base URL of the NetBox instance, for example https://netbox.example.com
* Use https unless allow_http is explicitly enabled on this legacy stanza.
* Do not include a trailing /api path; the add-on appends REST endpoints itself.

credential_name = <string>
* Username of the NetBox API token in the Splunk credential store.
* Default: netbox_api_token
* The token itself must not be placed in inputs.conf.

credential_realm = <string>
* Realm of the NetBox API token in the Splunk credential store.
* Default: TA-netbox

allow_http = <boolean>
* Default false. Legacy URL inputs only. True permits transmitting the API
  token over plain HTTP. Named accounts use the setting on their own account.
* This setting never disables certificate verification on HTTPS.

verify_ssl = <boolean>
* Verify the TLS certificate presented by NetBox.
* Default: true
* Must remain true. Certificate verification cannot be disabled.

python.version = python3
* Legacy interpreter selector for Splunk releases that still read python.version.

python.required = 3.9, 3.13
* Python versions supported by this modular input.
* Splunk selects the highest available version from this list.

omit_null_fields = <boolean>
* Default: true. Remove null values after field selection, including nested
  source_record properties and null list entries. Keep false, 0, empty strings,
  empty objects and empty lists. Set false to preserve explicit JSON nulls.

object_types = <string>
* Comma-separated object types to collect in each full snapshot.
* Valid values: devices, virtual_machines, ip_addresses, mac_addresses, sites,
  interfaces, vm_interfaces, prefixes, vrfs, vlans, clusters, tenants, contacts,
  regions, locations, racks, platforms, device_roles, manufacturers,
  inventory_items, virtual_chassis, fhrp_groups, services
* Default: all of the valid values listed above

page_size = <integer>
* Number of objects requested per REST page. Valid range is 1-1000.
* Default: 250
* Values above 1000 are clamped to 1000, the usual NetBox MAX_PAGE_SIZE.

sourcetype = <string>
* Prefix for the per-object sourcetypes. Default: netbox
* Events are written as <prefix>:<object>, for example <prefix>:device,
  <prefix>:interface, and <prefix>:prefix.

index = <string>
* Destination index for the snapshot events.

interval = <integer>
* Seconds between snapshot runs. Daily collection (86400) matches typical
  CMDB enrichment cadence. The modular input performs one full snapshot
  per invocation and then exits.

disabled = <boolean>
* Disable or enable this input stanza.

fields_<object_type> = <string>
* Optional comma-separated allowlist of fields emitted for one object type.
* Use the object type key, for example fields_devices or fields_interfaces.
* If the setting is omitted or empty, that type emits the whole shaped object.
* A non-empty list keeps only the named fields, plus object_type and id.
* CIM aliases can use only fields that remain in the event.

fields_devices = <string>
* Field allowlist for devices. Empty emits the whole object.

fields_virtual_machines = <string>
* Field allowlist for virtual_machines. Empty emits the whole object.

fields_ip_addresses = <string>
* Field allowlist for ip_addresses. Empty emits the whole object.

fields_mac_addresses = <string>
* Field allowlist for mac_addresses. Empty emits the whole object.

fields_sites = <string>
* Field allowlist for sites. Empty emits the whole object.

fields_interfaces = <string>
* Field allowlist for interfaces. Empty emits the whole object.

fields_vm_interfaces = <string>
* Field allowlist for vm_interfaces. Empty emits the whole object.

fields_prefixes = <string>
* Field allowlist for prefixes. Empty emits the whole object.

fields_vrfs = <string>
* Field allowlist for vrfs. Empty emits the whole object.

fields_vlans = <string>
* Field allowlist for vlans. Empty emits the whole object.

fields_clusters = <string>
* Field allowlist for clusters. Empty emits the whole object.

fields_tenants = <string>
* Field allowlist for tenants. Empty emits the whole object.

fields_contacts = <string>
* Field allowlist for contacts. Empty emits the whole object.

fields_regions = <string>
* Field allowlist for regions. Empty emits the whole object.

fields_locations = <string>
* Field allowlist for locations. Empty emits the whole object.

fields_racks = <string>
* Field allowlist for racks. Empty emits the whole object.

fields_platforms = <string>
* Field allowlist for platforms. Empty emits the whole object.

fields_device_roles = <string>
* Field allowlist for device_roles. Empty emits the whole object.

fields_manufacturers = <string>
* Field allowlist for manufacturers. Empty emits the whole object.

fields_inventory_items = <string>
* Field allowlist for inventory_items. Empty emits the whole object.

fields_virtual_chassis = <string>
* Field allowlist for virtual_chassis. Empty emits the whole object.

fields_fhrp_groups = <string>
* Field allowlist for fhrp_groups. Empty emits the whole object.

fields_services = <string>
* Field allowlist for services. Empty emits the whole object.
