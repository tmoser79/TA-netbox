"""Collect a full NetBox snapshot for the selected object types."""

from __future__ import annotations

import json
from typing import Any, Callable, Dict, Iterable, List, Optional

from netbox_ta.checkpoint import (
    checkpoint_path,
    clear_checkpoint,
    input_fingerprint,
    load_checkpoint,
    matching_checkpoint,
    save_checkpoint,
)
from netbox_ta.client import NetBoxClient
from netbox_ta.events import DEFAULT_OBJECT_TYPES, OBJECT_SPECS, shape_event, sourcetype_for, utc_now_iso


EmitFn = Callable[[Dict[str, Any], str], None]


def parse_object_types(value: Optional[str]) -> List[str]:
    if value is None or str(value).strip() == "":
        return list(DEFAULT_OBJECT_TYPES)
    raw = [part.strip().lower().replace("-", "_") for part in str(value).split(",")]
    aliases = {
        "device": "devices",
        "virtual_machine": "virtual_machines",
        "vm": "virtual_machines",
        "vms": "virtual_machines",
        "ip_address": "ip_addresses",
        "ip": "ip_addresses",
        "ips": "ip_addresses",
        "mac_address": "mac_addresses",
        "mac": "mac_addresses",
        "macs": "mac_addresses",
        "site": "sites",
        "interface": "interfaces",
        "vm_interface": "vm_interfaces",
        "vminterface": "vm_interfaces",
        "prefix": "prefixes",
        "vrf": "vrfs",
        "vlan": "vlans",
        "cluster": "clusters",
        "tenant": "tenants",
        "contact": "contacts",
        "region": "regions",
        "location": "locations",
        "rack": "racks",
        "platform": "platforms",
        "device_role": "device_roles",
        "manufacturer": "manufacturers",
        "inventory_item": "inventory_items",
        "virtual_chassis": "virtual_chassis",
        "fhrp_group": "fhrp_groups",
        "service": "services",
    }
    selected = []
    for item in raw:
        if not item:
            continue
        key = aliases.get(item, item)
        if key not in OBJECT_SPECS:
            raise ValueError(
                "Unknown object type {0!r}. Choose from: {1}".format(
                    item, ", ".join(DEFAULT_OBJECT_TYPES)
                )
            )
        if key not in selected:
            selected.append(key)
    if not selected:
        raise ValueError("object_types must select at least one object type")
    return selected


ALWAYS_EMITTED_FIELDS = ("object_type", "id")


def parse_field_allowlists(params: Optional[Dict[str, str]]) -> Dict[str, List[str]]:
    """Return per-type field allowlists from fields_<object_type> settings.

    An omitted or empty value means that type emits the whole shaped object.
    """
    allowlists: Dict[str, List[str]] = {}
    if not params:
        return allowlists
    for object_key in DEFAULT_OBJECT_TYPES:
        raw = params.get("fields_{0}".format(object_key))
        if raw is None or str(raw).strip() == "":
            continue
        fields = []
        for part in str(raw).split(","):
            name = part.strip()
            if not name:
                continue
            if not name.replace("_", "").isalnum() or name[0].isdigit():
                raise ValueError(
                    "fields_{0} contains an invalid field name {1!r}".format(
                        object_key, name
                    )
                )
            if name not in fields:
                fields.append(name)
        if fields:
            allowlists[object_key] = fields
    return allowlists


def apply_field_allowlist(
    event: Dict[str, Any],
    fields: Optional[List[str]],
) -> Dict[str, Any]:
    if not fields:
        return event
    keep = set(fields)
    keep.update(ALWAYS_EMITTED_FIELDS)
    return {key: value for key, value in event.items() if key in keep}


def _without_nulls(value: Any) -> Any:
    """Drop JSON nulls without modifying the API record or dropping falsey values."""
    if isinstance(value, dict):
        return {key: _without_nulls(item) for key, item in value.items() if item is not None}
    if isinstance(value, list):
        return [_without_nulls(item) for item in value if item is not None]
    return value


def collect_snapshot(
    client: NetBoxClient,
    object_types: Iterable[str],
    emit: EmitFn,
    sourcetype_prefix: str = "netbox",
    checkpoint_dir: Optional[str] = None,
    input_name: str = "default",
    netbox_url: Optional[str] = None,
    field_allowlists: Optional[Dict[str, List[str]]] = None,
    omit_null_fields: bool = True,
) -> Dict[str, int]:
    selected = list(object_types)
    snapshot_time = utc_now_iso()
    counts = {key: 0 for key in selected}

    ckpt_file = None
    allowlists = field_allowlists or {}
    fingerprint = input_fingerprint(
        netbox_url or client.base_url, selected, client.page_size, allowlists,
        omit_null_fields=omit_null_fields,
    )
    state = None
    if checkpoint_dir:
        ckpt_file = checkpoint_path(checkpoint_dir, input_name)
        state = matching_checkpoint(load_checkpoint(ckpt_file), fingerprint)

    completed = list(state.get("completed_types") or []) if state else []

    for object_key in selected:
        if object_key in completed:
            continue

        spec = OBJECT_SPECS[object_key]
        start_url = None
        pagination = "cursor"
        if state and state.get("current_type") == object_key:
            start_url = state.get("next_url") or None
            pagination = state.get("pagination") or "cursor"

        sourcetype = sourcetype_for(object_key, sourcetype_prefix)
        for page in client.iter_pages(
            spec["endpoint"], start_url=start_url, pagination=pagination
        ):
            for record in page["results"]:
                event = shape_event(object_key, record, snapshot_time=snapshot_time)
                event = apply_field_allowlist(event, allowlists.get(object_key))
                if omit_null_fields:
                    event = _without_nulls(event)
                emit(event, sourcetype)
                counts[object_key] += 1

            if ckpt_file:
                save_checkpoint(
                    ckpt_file,
                    {
                        "fingerprint": fingerprint,
                        "completed_types": completed,
                        "current_type": object_key,
                        "next_url": page.get("next"),
                        "pagination": page.get("pagination") or pagination,
                        "emitted": counts,
                    },
                )

        completed.append(object_key)
        if ckpt_file:
            save_checkpoint(
                ckpt_file,
                {
                    "fingerprint": fingerprint,
                    "completed_types": completed,
                    "current_type": None,
                    "next_url": None,
                    "pagination": pagination,
                    "emitted": counts,
                },
            )
        state = None

    if ckpt_file:
        clear_checkpoint(ckpt_file)
    return counts


def event_json(event: Dict[str, Any]) -> str:
    return json.dumps(event, separators=(",", ":"), ensure_ascii=False, default=str)
