"""NetBox REST authorization header construction."""

from __future__ import annotations

import ipaddress
import json
import re


class IncompleteToken(ValueError):
    """The visible NetBox v2 key is not the whole credential."""


def permission_error(body: bytes, status: int, endpoint: str) -> str:
    """Map known NetBox errors to safe messages, including only a validated source IP."""
    try:
        data = json.loads(body) if len(body) <= 8192 else None
    except (ValueError, RecursionError):
        data = None
    detail = data.get("detail") if isinstance(data, dict) else None
    if isinstance(detail, str):
        detail = detail.strip().lower().rstrip(".")
        messages = {
            "invalid v2 token": "NetBox rejected the v2 token. Paste the complete nbt_<key>.<secret> shown at creation.",
            "invalid v1 token": "NetBox rejected a legacy token. For v2 paste the full value starting with nbt_.",
            "token disabled": "The NetBox API token is disabled.",
            "token expired": "The NetBox API token expired. Replace it in Configuration > Account.",
            "user inactive": "The NetBox user who owns this token is inactive.",
            "authentication credentials were not provided": "NetBox received no credentials. Check whether a proxy strips Authorization.",
            "you do not have permission to perform this action": "NetBox denied this operation. Check the API user's view permissions.",
        }
        if detail in messages:
            return messages[detail]
        if detail.startswith("invalid authorization header"):
            return "Invalid Authorization header. Paste the full v2 token including the dot and secret."
        if detail.startswith("client ip address could not be determined"):
            return "NetBox cannot determine the source IP. Check trusted proxy headers and token Allowed IPs."
        source = re.fullmatch(r"source ip ([0-9a-f:.]+) is not permitted to authenticate using this token", detail)
        if source:
            try:
                ip = ipaddress.ip_address(source.group(1))
                return f"Source IP {ip} is blocked by the token's Allowed IPs. Check the collector address or NAT."
            except ValueError:
                pass
    if status == 401:
        return "Authentication failed. Check the complete API token and expiry."
    if "/api/status/" in endpoint:
        return "Status access denied. Check the token, allowed IPs and reverse proxy."
    return "Access denied. Check the token, allowed IPs and NetBox view permissions."


def authorization_header(token: str) -> str:
    """Return the Authorization header value for a NetBox API token.

    v2 tokens start with ``nbt_`` and use ``Bearer``. Legacy v1 tokens use
    ``Token``. The add-on only issues GET requests; a read-only token is enough.
    """
    if token is None:
        raise ValueError("NetBox API token is missing")
    value = str(token).strip()
    if not value:
        raise ValueError("NetBox API token is empty")

    lowered = value.lower()
    if lowered.startswith("bearer "):
        value = value[7:].strip()
    elif lowered.startswith("token "):
        value = value[6:].strip()

    if not value:
        raise ValueError("NetBox API token is empty")

    if value.startswith("nbt_"):
        key, _, secret = value[4:].partition(".")
        if (not key or not secret or "<" in value or ">" in value or "*" in value
                or "…" in value or "..." in value or any(c.isspace() for c in value)):
            raise IncompleteToken("Incomplete v2 token. Paste nbt_<key>.<secret> from token creation.")
        return "Bearer {0}".format(value)
    return "Token {0}".format(value)
