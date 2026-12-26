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


def collect_snapshot(
    client: NetBoxClient,
    object_types: Iterable[str],
    emit: EmitFn,
    sourcetype_prefix: str = "netbox",
    checkpoint_dir: Optional[str] = None,
    input_name: str = "default",
    netbox_url: Optional[str] = None,
) -> Dict[str, int]:
    selected = list(object_types)
    snapshot_time = utc_now_iso()
    counts = {key: 0 for key in selected}

    ckpt_file = None
    fingerprint = input_fingerprint(
        netbox_url or client.base_url, selected, client.page_size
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
