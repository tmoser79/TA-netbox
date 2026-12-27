"""Checkpoint incomplete NetBox snapshot runs."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from typing import Any, Dict, Optional


CHECKPOINT_VERSION = 1


def input_fingerprint(
    netbox_url: str,
    object_types: list,
    page_size: int,
    field_allowlists: Optional[Dict[str, Any]] = None,
    *, omit_null_fields: bool = True,
) -> str:
    material = json.dumps(
        {
            "netbox_url": netbox_url.rstrip("/"),
            "object_types": list(object_types),
            "page_size": int(page_size),
            "field_allowlists": field_allowlists or {},
            "omit_null_fields": omit_null_fields,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def checkpoint_path(checkpoint_dir: str, input_name: str) -> str:
    safe = "".join(ch if ch.isalnum() or ch in "-._" else "_" for ch in input_name)
    if not safe:
        safe = "default"
    return os.path.join(checkpoint_dir, "netbox_{0}.json".format(safe))


def load_checkpoint(path: str) -> Optional[Dict[str, Any]]:
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("version") != CHECKPOINT_VERSION:
        return None
    return data


def save_checkpoint(path: str, state: Dict[str, Any]) -> None:
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    payload = dict(state)
    payload["version"] = CHECKPOINT_VERSION
    fd, tmp_path = tempfile.mkstemp(prefix=".netbox_ckpt_", dir=directory or None)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def clear_checkpoint(path: str) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        return


def matching_checkpoint(
    state: Optional[Dict[str, Any]],
    fingerprint: str,
) -> Optional[Dict[str, Any]]:
    if not state:
        return None
    if state.get("fingerprint") != fingerprint:
        return None
    return state
