"""Read the NetBox API token from the Splunk credential store."""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional
from xml.etree import ElementTree


APP_NAME = "TA-netbox"
DEFAULT_REALM = "TA-netbox"
DEFAULT_CREDENTIAL_NAME = "netbox_api_token"


class CredentialError(RuntimeError):
    """Raised when the Splunk credential store cannot return the token."""


def _ssl_context_for_splunkd(server_uri: str) -> ssl.SSLContext:
    """Verify TLS except for the local Splunk management port.

    Modular inputs receive a session key for the local splunkd instance, which
    commonly presents a self-signed certificate on loopback. Outbound credential
    lookups to any other host keep certificate verification enabled.
    """
    host = (urllib.parse.urlparse(server_uri).hostname or "").lower()
    if host in ("localhost", "127.0.0.1", "::1"):
        return ssl._create_unverified_context()
    return ssl.create_default_context()


def fetch_splunk_credential(
    server_uri: str,
    session_key: str,
    credential_name: str = DEFAULT_CREDENTIAL_NAME,
    credential_realm: str = DEFAULT_REALM,
    app_name: str = APP_NAME,
    timeout: float = 30.0,
    opener: Optional[urllib.request.OpenerDirector] = None,
) -> str:
    """Return the clear-text token stored under realm:name in this app."""
    if not server_uri:
        raise CredentialError("Splunk server_uri is missing; cannot read the credential store")
    if not session_key:
        raise CredentialError("Splunk session_key is missing; cannot read the credential store")
    if not credential_name:
        raise CredentialError("credential_name is required")

    realm = credential_realm or DEFAULT_REALM
    cred_id = "{0}:{1}:".format(realm, credential_name)
    encoded = urllib.parse.quote(cred_id, safe="")
    base = server_uri.rstrip("/")
    url = (
        "{0}/servicesNS/nobody/{1}/storage/passwords/{2}?output_mode=json"
    ).format(base, urllib.parse.quote(app_name, safe=""), encoded)

    request = urllib.request.Request(
        url,
        method="GET",
        headers={
            "Authorization": "Splunk {0}".format(session_key),
            "Accept": "application/json",
        },
    )

    try:
        if opener is not None:
            response = opener.open(request, timeout=timeout)
        else:
            response = urllib.request.urlopen(
                request, timeout=timeout, context=_ssl_context_for_splunkd(server_uri)
            )
        try:
            body = response.read()
        finally:
            response.close()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace") if exc.fp else ""
        raise CredentialError(
            "Credential store returned HTTP {0} for {1}: {2}".format(
                exc.code, cred_id, detail.strip() or exc.reason
            )
        ) from exc
    except urllib.error.URLError as exc:
        raise CredentialError(
            "Unable to reach the Splunk credential store: {0}".format(exc.reason)
        ) from exc

    token = _extract_clear_password(body)
    if not token:
        raise CredentialError(
            "Credential {0} was found but contained no password value".format(cred_id)
        )
    return token


def _extract_clear_password(body: bytes) -> str:
    text = body.decode("utf-8")
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        payload = json.loads(text)
        entries = payload.get("entry") or []
        if not entries:
            return ""
        content = entries[0].get("content") or {}
        return str(content.get("clear_password") or content.get("password") or "")

    root = ElementTree.fromstring(body)
    ns = {
        "atom": "http://www.w3.org/2005/Atom",
        "s": "http://dev.splunk.com/ns/rest",
    }
    for key in root.findall(".//s:key[@name='clear_password']", ns):
        if key.text:
            return key.text
    for key in root.findall(".//{http://dev.splunk.com/ns/rest}key"):
        if key.attrib.get("name") == "clear_password" and key.text:
            return key.text
    return ""
