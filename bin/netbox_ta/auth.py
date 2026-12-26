"""NetBox REST authorization header construction."""

from __future__ import annotations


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
        return "Bearer {0}".format(value)
    return "Token {0}".format(value)
