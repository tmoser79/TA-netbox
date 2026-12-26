[netbox://<name>]
netbox_url = <string>
* Base URL of the NetBox instance, for example https://netbox.example.com
* Must use https. Plain HTTP is rejected.
* Do not include a trailing /api path; the add-on appends REST endpoints itself.

credential_name = <string>
* Username of the NetBox API token in the Splunk credential store.
* Default: netbox_api_token
* The token itself must not be placed in inputs.conf.

credential_realm = <string>
* Realm of the NetBox API token in the Splunk credential store.
* Default: TA-netbox

verify_ssl = <boolean>
* Verify the TLS certificate presented by NetBox.
* Default: true
* Must remain true. Certificate verification cannot be disabled.

python.version = python3
* Legacy interpreter selector for Splunk releases that still read python.version.

python.required = 3.9, 3.13
* Python versions supported by this modular input.
* Splunk selects the highest available version from this list.

object_types = <string>
* Comma-separated object types to collect in each full snapshot.
* Valid values: devices, virtual_machines, ip_addresses, mac_addresses, sites
* Default: devices,virtual_machines,ip_addresses,mac_addresses,sites

page_size = <integer>
* Number of objects requested per REST page. Valid range is 1-1000.
* Default: 250
* Values above 1000 are clamped to 1000, the usual NetBox MAX_PAGE_SIZE.

sourcetype = <string>
* Prefix for the per-object sourcetypes. Default: netbox
* Events are written as <prefix>:device, <prefix>:virtual_machine,
  <prefix>:ip_address, <prefix>:mac_address, and <prefix>:site.

index = <string>
* Destination index for the snapshot events.

interval = <integer>
* Seconds between snapshot runs. Daily collection (86400) matches typical
  CMDB enrichment cadence. The modular input performs one full snapshot
  per invocation and then exits.

disabled = <boolean>
* Disable or enable this input stanza.
