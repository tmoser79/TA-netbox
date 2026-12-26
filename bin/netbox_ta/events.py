"""Shape NetBox REST objects into Splunk JSON events."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any, Dict, Optional


OBJECT_SPECS = {
    "devices": {
        "endpoint": "/api/dcim/devices/",
        "sourcetype_suffix": "device",
        "object_type": "device",
    },
    "virtual_machines": {
        "endpoint": "/api/virtualization/virtual-machines/",
        "sourcetype_suffix": "virtual_machine",
        "object_type": "virtual_machine",
    },
    "ip_addresses": {
        "endpoint": "/api/ipam/ip-addresses/",
        "sourcetype_suffix": "ip_address",
        "object_type": "ip_address",
    },
    "mac_addresses": {
        "endpoint": "/api/dcim/mac-addresses/",
        "sourcetype_suffix": "mac_address",
        "object_type": "mac_address",
    },
    "sites": {
        "endpoint": "/api/dcim/sites/",
        "sourcetype_suffix": "site",
        "object_type": "site",
    },
    "interfaces": {
        "endpoint": "/api/dcim/interfaces/",
        "sourcetype_suffix": "interface",
        "object_type": "interface",
    },
    "vm_interfaces": {
        "endpoint": "/api/virtualization/interfaces/",
        "sourcetype_suffix": "vm_interface",
        "object_type": "vm_interface",
    },
    "prefixes": {
        "endpoint": "/api/ipam/prefixes/",
        "sourcetype_suffix": "prefix",
        "object_type": "prefix",
    },
    "vrfs": {
        "endpoint": "/api/ipam/vrfs/",
        "sourcetype_suffix": "vrf",
        "object_type": "vrf",
    },
    "vlans": {
        "endpoint": "/api/ipam/vlans/",
        "sourcetype_suffix": "vlan",
        "object_type": "vlan",
    },
    "clusters": {
        "endpoint": "/api/virtualization/clusters/",
        "sourcetype_suffix": "cluster",
        "object_type": "cluster",
    },
    "tenants": {
        "endpoint": "/api/tenancy/tenants/",
        "sourcetype_suffix": "tenant",
        "object_type": "tenant",
    },
    "contacts": {
        "endpoint": "/api/tenancy/contacts/",
        "sourcetype_suffix": "contact",
        "object_type": "contact",
    },
    "regions": {
        "endpoint": "/api/dcim/regions/",
        "sourcetype_suffix": "region",
        "object_type": "region",
    },
    "locations": {
        "endpoint": "/api/dcim/locations/",
        "sourcetype_suffix": "location",
        "object_type": "location",
    },
    "racks": {
        "endpoint": "/api/dcim/racks/",
        "sourcetype_suffix": "rack",
        "object_type": "rack",
    },
    "platforms": {
        "endpoint": "/api/dcim/platforms/",
        "sourcetype_suffix": "platform",
        "object_type": "platform",
    },
    "device_roles": {
        "endpoint": "/api/dcim/device-roles/",
        "sourcetype_suffix": "device_role",
        "object_type": "device_role",
    },
    "manufacturers": {
        "endpoint": "/api/dcim/manufacturers/",
        "sourcetype_suffix": "manufacturer",
        "object_type": "manufacturer",
    },
    "inventory_items": {
        "endpoint": "/api/dcim/inventory-items/",
        "sourcetype_suffix": "inventory_item",
        "object_type": "inventory_item",
    },
    "virtual_chassis": {
        "endpoint": "/api/dcim/virtual-chassis/",
        "sourcetype_suffix": "virtual_chassis",
        "object_type": "virtual_chassis",
    },
    "fhrp_groups": {
        "endpoint": "/api/ipam/fhrp-groups/",
        "sourcetype_suffix": "fhrp_group",
        "object_type": "fhrp_group",
    },
    "services": {
        "endpoint": "/api/ipam/services/",
        "sourcetype_suffix": "service",
        "object_type": "service",
    },
}

DEFAULT_OBJECT_TYPES = list(OBJECT_SPECS.keys())

# Fields that later SPL can map onto Exposure Analytics context.
MAPPING_FIELDS = ("nt_host", "ip", "mac", "dns", "serial", "status", "site")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sourcetype_for(object_key: str, prefix: str = "netbox") -> str:
    spec = OBJECT_SPECS[object_key]
    clean = (prefix or "netbox").strip().rstrip(":")
    return "{0}:{1}".format(clean, spec["sourcetype_suffix"])


def shape_event(
    object_key: str,
    record: Dict[str, Any],
    snapshot_time: Optional[str] = None,
) -> Dict[str, Any]:
    if object_key not in OBJECT_SPECS:
        raise ValueError("Unsupported object type: {0}".format(object_key))
    if not isinstance(record, dict):
        raise ValueError("NetBox object must be a JSON object")

    spec = OBJECT_SPECS[object_key]
    event = {
        "object_type": spec["object_type"],
        "id": record.get("id"),
        "snapshot_time": snapshot_time or utc_now_iso(),
        "netbox_url": record.get("url"),
        "display": record.get("display") or record.get("display_name") or record.get("name"),
        "description": _text(record.get("description")),
        "source_record": record,
    }

    last_updated = record.get("last_updated")
    if last_updated:
        # Keep the NetBox modification time under an explicit name. Do not emit
        # lastseen / last_seen; last_updated is not network last-seen.
        event["netbox_last_updated"] = last_updated
    created = record.get("created")
    if created:
        event["netbox_created"] = created

    shaper = {
        "devices": _shape_device,
        "virtual_machines": _shape_virtual_machine,
        "ip_addresses": _shape_ip_address,
        "mac_addresses": _shape_mac_address,
        "sites": _shape_site,
        "interfaces": _shape_interface,
        "vm_interfaces": _shape_vm_interface,
        "prefixes": _shape_prefix,
        "vrfs": _shape_vrf,
        "vlans": _shape_vlan,
        "clusters": _shape_cluster,
        "tenants": _shape_tenant,
        "contacts": _shape_contact,
        "regions": _shape_region,
        "locations": _shape_location,
        "racks": _shape_rack,
        "platforms": _shape_platform,
        "device_roles": _shape_device_role,
        "manufacturers": _shape_manufacturer,
        "inventory_items": _shape_inventory_item,
        "virtual_chassis": _shape_virtual_chassis,
        "fhrp_groups": _shape_fhrp_group,
        "services": _shape_service,
    }[object_key]
    shaper(event, record)
    _ensure_mapping_fields(event)
    return event


def _ensure_mapping_fields(event: Dict[str, Any]) -> None:
    for field in MAPPING_FIELDS:
        event.setdefault(field, None)


def _shape_device(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    name = _text(record.get("name"))
    event["name"] = name
    event["nt_host"] = name
    event["serial"] = _text(record.get("serial"))
    event["asset_tag"] = _text(record.get("asset_tag"))
    event["status"] = _choice(record.get("status"))
    event["site"] = _nested_name(record.get("site"))
    event["role"] = _nested_name(record.get("role") or record.get("device_role"))
    event["platform"] = _nested_name(record.get("platform"))
    event["os"] = event["platform"]
    event["tenant"] = _nested_name(record.get("tenant"))
    event["location"] = _nested_name(record.get("location"))
    event["rack"] = _nested_name(record.get("rack"))

    device_type = record.get("device_type") or {}
    if isinstance(device_type, dict):
        event["product"] = _text(device_type.get("model") or device_type.get("display"))
        event["vendor"] = _nested_name(device_type.get("manufacturer"))
        event["device_type"] = _text(device_type.get("display") or device_type.get("model"))
    else:
        event["product"] = None
        event["vendor"] = None
        event["device_type"] = None

    primary = _first_ip(
        record.get("primary_ip4"),
        record.get("primary_ip"),
        record.get("primary_ip6"),
        record.get("oob_ip"),
    )
    event["ip"] = primary["ip"]
    event["dns"] = primary["dns"]
    event["mac"] = _mac_value(record.get("primary_mac_address"))
    event["latitude"] = record.get("latitude")
    event["longitude"] = record.get("longitude")


def _shape_virtual_machine(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    name = _text(record.get("name"))
    event["name"] = name
    event["nt_host"] = name
    event["serial"] = _text(record.get("serial"))
    event["status"] = _choice(record.get("status"))
    event["site"] = _nested_name(record.get("site"))
    event["role"] = _nested_name(record.get("role"))
    event["platform"] = _nested_name(record.get("platform"))
    event["os"] = event["platform"]
    event["tenant"] = _nested_name(record.get("tenant"))
    event["cluster"] = _nested_name(record.get("cluster"))
    event["primary_host"] = _nested_name(record.get("device")) or event["cluster"]

    primary = _first_ip(
        record.get("primary_ip4"),
        record.get("primary_ip"),
        record.get("primary_ip6"),
    )
    event["ip"] = primary["ip"]
    event["dns"] = primary["dns"]
    event["mac"] = _mac_value(record.get("primary_mac_address"))


def _shape_ip_address(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    address = _text(record.get("address"))
    event["address"] = address
    event["ip"] = _host_ip(address)
    event["dns"] = _text(record.get("dns_name"))
    event["status"] = _choice(record.get("status"))
    event["tenant"] = _nested_name(record.get("tenant"))
    event["vrf"] = _nested_name(record.get("vrf"))
    event["role"] = _choice(record.get("role")) or _nested_name(record.get("role"))
    event["assigned_object_type"] = record.get("assigned_object_type")
    event["assigned_object_id"] = record.get("assigned_object_id")

    assigned = record.get("assigned_object") if isinstance(record.get("assigned_object"), dict) else {}
    host = _nested_name(assigned.get("device")) or _nested_name(assigned.get("virtual_machine"))
    event["nt_host"] = host
    event["interface"] = _text(assigned.get("name") or assigned.get("display"))
    event["site"] = _nested_name(assigned.get("site")) or _nested_name(
        (assigned.get("device") or {}).get("site") if isinstance(assigned.get("device"), dict) else None
    )
    event["mac"] = _mac_value(assigned.get("mac_address") or assigned.get("primary_mac_address"))
    event["serial"] = None
    event["family"] = _choice(record.get("family"))


def _shape_mac_address(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    mac = _mac_value(record.get("mac_address") or record.get("display"))
    event["mac"] = mac
    event["mac_address"] = mac
    event["assigned_object_type"] = record.get("assigned_object_type")
    event["assigned_object_id"] = record.get("assigned_object_id")

    assigned = record.get("assigned_object") if isinstance(record.get("assigned_object"), dict) else {}
    host = _nested_name(assigned.get("device")) or _nested_name(assigned.get("virtual_machine"))
    event["nt_host"] = host
    event["interface"] = _text(assigned.get("name") or assigned.get("display"))
    event["site"] = _nested_name(assigned.get("site"))
    event["ip"] = None
    event["dns"] = None
    event["serial"] = None
    event["status"] = None


def _shape_site(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    name = _text(record.get("name"))
    event["name"] = name
    event["site"] = name
    event["slug"] = _text(record.get("slug"))
    event["status"] = _choice(record.get("status"))
    event["region"] = _nested_name(record.get("region"))
    event["tenant"] = _nested_name(record.get("tenant"))
    event["facility"] = _text(record.get("facility"))
    event["physical_address"] = _text(record.get("physical_address"))
    event["latitude"] = record.get("latitude")
    event["longitude"] = record.get("longitude")
    event["time_zone"] = _text(record.get("time_zone"))
    event["nt_host"] = None
    event["ip"] = None
    event["mac"] = None
    event["dns"] = None
    event["serial"] = None


def _shape_interface(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    name = _text(record.get("name"))
    event["name"] = name
    event["interface"] = name
    event["nt_host"] = _nested_name(record.get("device"))
    event["mac"] = _mac_value(record.get("mac_address") or record.get("primary_mac_address"))
    event["enabled"] = record.get("enabled")
    event["status"] = _enabled_status(record.get("enabled"))
    event["type"] = _choice(record.get("type"))
    event["mtu"] = record.get("mtu")
    device = record.get("device") if isinstance(record.get("device"), dict) else {}
    event["site"] = _nested_name(device.get("site"))
    event["ip"] = None
    event["dns"] = None
    event["serial"] = None


def _shape_vm_interface(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    name = _text(record.get("name"))
    event["name"] = name
    event["interface"] = name
    event["nt_host"] = _nested_name(record.get("virtual_machine"))
    event["mac"] = _mac_value(record.get("mac_address") or record.get("primary_mac_address"))
    event["enabled"] = record.get("enabled")
    event["status"] = _enabled_status(record.get("enabled"))
    event["mtu"] = record.get("mtu")
    event["site"] = None
    event["ip"] = None
    event["dns"] = None
    event["serial"] = None


def _shape_prefix(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    prefix = _text(record.get("prefix"))
    event["prefix"] = prefix
    event["name"] = prefix
    event["status"] = _choice(record.get("status"))
    event["vrf"] = _nested_name(record.get("vrf"))
    event["tenant"] = _nested_name(record.get("tenant"))
    event["vlan"] = _nested_name(record.get("vlan"))
    event["role"] = _nested_name(record.get("role"))
    scope = record.get("scope") if isinstance(record.get("scope"), dict) else {}
    event["site"] = _nested_name(record.get("site")) or _nested_name(scope)
    event["nt_host"] = None
    event["ip"] = None
    event["mac"] = None
    event["dns"] = None
    event["serial"] = None


def _shape_vrf(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    event["name"] = _text(record.get("name"))
    event["rd"] = _text(record.get("rd"))
    event["tenant"] = _nested_name(record.get("tenant"))
    event["enforce_unique"] = record.get("enforce_unique")
    _clear_host_fields(event)


def _shape_vlan(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    event["name"] = _text(record.get("name"))
    event["vid"] = record.get("vid")
    event["status"] = _choice(record.get("status"))
    event["site"] = _nested_name(record.get("site"))
    event["tenant"] = _nested_name(record.get("tenant"))
    event["role"] = _nested_name(record.get("role"))
    event["group"] = _nested_name(record.get("group"))
    event["nt_host"] = None
    event["ip"] = None
    event["mac"] = None
    event["dns"] = None
    event["serial"] = None


def _shape_cluster(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    event["name"] = _text(record.get("name"))
    event["status"] = _choice(record.get("status"))
    event["site"] = _nested_name(record.get("site"))
    event["tenant"] = _nested_name(record.get("tenant"))
    event["cluster_type"] = _nested_name(record.get("type"))
    event["cluster_group"] = _nested_name(record.get("group"))
    _clear_host_fields(event, keep_site=True)


def _shape_tenant(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    event["name"] = _text(record.get("name"))
    event["slug"] = _text(record.get("slug"))
    event["tenant"] = event["name"]
    event["group"] = _nested_name(record.get("group"))
    _clear_host_fields(event)


def _shape_contact(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    event["name"] = _text(record.get("name"))
    event["title"] = _text(record.get("title"))
    event["phone"] = _text(record.get("phone"))
    event["email"] = _text(record.get("email"))
    event["contact_group"] = _nested_name(record.get("group"))
    _clear_host_fields(event)


def _shape_region(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    event["name"] = _text(record.get("name"))
    event["slug"] = _text(record.get("slug"))
    event["region"] = event["name"]
    event["parent"] = _nested_name(record.get("parent"))
    _clear_host_fields(event)


def _shape_location(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    event["name"] = _text(record.get("name"))
    event["slug"] = _text(record.get("slug"))
    event["status"] = _choice(record.get("status"))
    event["site"] = _nested_name(record.get("site"))
    event["tenant"] = _nested_name(record.get("tenant"))
    event["parent"] = _nested_name(record.get("parent"))
    event["location"] = event["name"]
    event["nt_host"] = None
    event["ip"] = None
    event["mac"] = None
    event["dns"] = None
    event["serial"] = None


def _shape_rack(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    event["name"] = _text(record.get("name"))
    event["status"] = _choice(record.get("status"))
    event["site"] = _nested_name(record.get("site"))
    event["location"] = _nested_name(record.get("location"))
    event["tenant"] = _nested_name(record.get("tenant"))
    event["role"] = _nested_name(record.get("role"))
    event["serial"] = _text(record.get("serial"))
    event["asset_tag"] = _text(record.get("asset_tag"))
    event["facility_id"] = _text(record.get("facility_id"))
    event["rack"] = event["name"]
    event["nt_host"] = None
    event["ip"] = None
    event["mac"] = None
    event["dns"] = None


def _shape_platform(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    event["name"] = _text(record.get("name"))
    event["slug"] = _text(record.get("slug"))
    event["platform"] = event["name"]
    event["os"] = event["name"]
    event["vendor"] = _nested_name(record.get("manufacturer"))
    _clear_host_fields(event)


def _shape_device_role(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    event["name"] = _text(record.get("name"))
    event["slug"] = _text(record.get("slug"))
    event["role"] = event["name"]
    event["vm_role"] = record.get("vm_role")
    _clear_host_fields(event)


def _shape_manufacturer(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    event["name"] = _text(record.get("name"))
    event["slug"] = _text(record.get("slug"))
    event["vendor"] = event["name"]
    _clear_host_fields(event)


def _shape_inventory_item(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    event["name"] = _text(record.get("name"))
    event["label"] = _text(record.get("label"))
    event["serial"] = _text(record.get("serial"))
    event["asset_tag"] = _text(record.get("asset_tag"))
    event["part_id"] = _text(record.get("part_id"))
    event["nt_host"] = _nested_name(record.get("device"))
    event["vendor"] = _nested_name(record.get("manufacturer"))
    event["role"] = _nested_name(record.get("role"))
    device = record.get("device") if isinstance(record.get("device"), dict) else {}
    event["site"] = _nested_name(device.get("site"))
    event["status"] = None
    event["ip"] = None
    event["mac"] = None
    event["dns"] = None


def _shape_virtual_chassis(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    event["name"] = _text(record.get("name"))
    event["domain"] = _text(record.get("domain"))
    event["nt_host"] = _nested_name(record.get("master")) or event["name"]
    master = record.get("master") if isinstance(record.get("master"), dict) else {}
    event["site"] = _nested_name(master.get("site"))
    event["member_count"] = record.get("member_count")
    event["status"] = None
    event["ip"] = None
    event["mac"] = None
    event["dns"] = None
    event["serial"] = None


def _shape_fhrp_group(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    event["name"] = _text(record.get("name")) or _text(record.get("display"))
    event["protocol"] = _choice(record.get("protocol"))
    event["group_id"] = record.get("group_id")
    event["auth_type"] = _choice(record.get("auth_type"))
    _clear_host_fields(event)


def _shape_service(event: Dict[str, Any], record: Dict[str, Any]) -> None:
    event["name"] = _text(record.get("name"))
    event["protocol"] = _choice(record.get("protocol"))
    ports = record.get("ports")
    event["ports"] = ports if isinstance(ports, list) else ports
    parent = record.get("parent") if isinstance(record.get("parent"), dict) else {}
    event["nt_host"] = _nested_name(record.get("device")) or _nested_name(
        record.get("virtual_machine")
    ) or _nested_name(parent)
    event["site"] = _nested_name(parent.get("site"))
    event["ip"] = None
    event["mac"] = None
    event["dns"] = None
    event["serial"] = None
    event["status"] = None


def _clear_host_fields(event: Dict[str, Any], keep_site: bool = False) -> None:
    event["nt_host"] = None
    event["ip"] = None
    event["mac"] = None
    event["dns"] = None
    event["serial"] = None
    event.setdefault("status", None)
    if not keep_site:
        event.setdefault("site", None)


def _enabled_status(value: Any) -> Optional[str]:
    if value is True:
        return "enabled"
    if value is False:
        return "disabled"
    return None


def _first_ip(*candidates: Any) -> Dict[str, Optional[str]]:
    for candidate in candidates:
        parsed = _ip_fields(candidate)
        if parsed["ip"]:
            return parsed
    return {"ip": None, "dns": None}


def _ip_fields(value: Any) -> Dict[str, Optional[str]]:
    if not value:
        return {"ip": None, "dns": None}
    if isinstance(value, str):
        return {"ip": _host_ip(value), "dns": None}
    if isinstance(value, dict):
        address = value.get("address") or value.get("display")
        return {
            "ip": _host_ip(address) if address else None,
            "dns": _text(value.get("dns_name")),
        }
    return {"ip": None, "dns": None}


def _host_ip(address: Any) -> Optional[str]:
    text = _text(address)
    if not text:
        return None
    try:
        if "/" in text:
            return str(ipaddress.ip_interface(text).ip)
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text.split("/")[0]


def _mac_value(value: Any) -> Optional[str]:
    if not value:
        return None
    if isinstance(value, dict):
        return _text(value.get("mac_address") or value.get("display") or value.get("address"))
    return _text(value)


def _choice(value: Any) -> Optional[str]:
    if value is None or value == "":
        return None
    if isinstance(value, dict):
        chosen = value.get("value")
        if chosen is None:
            chosen = value.get("label")
        return _text(chosen)
    return _text(value)


def _nested_name(value: Any) -> Optional[str]:
    if not value:
        return None
    if isinstance(value, dict):
        return _text(value.get("name") or value.get("display") or value.get("label"))
    return _text(value)


def _text(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return text or None
