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
