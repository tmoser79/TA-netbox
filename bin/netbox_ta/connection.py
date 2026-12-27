"""One bounded read-only status check from the Splunk collector."""

import json
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request

from netbox_ta.account import http_enabled, load_account
from netbox_ta.auth import IncompleteToken, permission_error
from netbox_ta.client import NetBoxClient, NoRedirect, normalize_base_url
from netbox_ta.credentials import CredentialError

TIMEOUT = 8
MAX_BODY = 128 * 1024


def status_request(url, headers):
    request = urllib.request.Request(url, headers=headers, method="GET")
    opener = urllib.request.build_opener(NoRedirect())
    try:
        with opener.open(request, timeout=TIMEOUT) as response:
            return response.status, response.read(MAX_BODY + 1)
    except urllib.error.HTTPError as error:
        with error:
            body = error.read(8193) if error.code in (401, 403) and error.fp else b""
            return error.code, body


def check_status(url, token, probe="status", *, allow_http=False):
    """Read one bounded response. Discard response bodies and headers after parsing."""
    if probe not in ("status", "devices"):
        return 0, "Select a supported connection test."
    try:
        # Permit a token-free reachability check even before opting in to HTTP.
        base = normalize_base_url(url, allow_http=allow_http or not token)
        parsed = urllib.parse.urlsplit(base)
        public = parsed.scheme == "http" and not allow_http
        if public:
            if probe != "status":
                return 0, "Enable Allow HTTP to test devices over HTTP."
            headers = {}
        else:
            if not token or any(char.isspace() for char in token):
                raise ValueError
            headers = NetBoxClient(base, token, allow_http=allow_http).request_headers()
        headers.update({"Content-Type": "application/json", "Accept": "application/json; indent=4"})
        path = "/api/status/" if probe == "status" else "/api/dcim/devices/?limit=1"
        code, body = status_request(base + path, headers)
    except IncompleteToken as exc:
        return 0, str(exc)
    except ValueError:
        return 0, "Check the NetBox base URL and token."
    except (OSError, urllib.error.URLError) as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, ConnectionRefusedError):
            port = parsed.port or (80 if parsed.scheme == "http" else 443)
            return 0, f"TCP port {port} refused the connection. Check the listener and firewall on the NetBox host."
        if isinstance(reason, ssl.SSLError):
            return 0, "TLS failed. Check the certificate name and the collector's trusted CA."
        if isinstance(reason, socket.gaierror):
            return 0, "The collector could not resolve the NetBox hostname."
        if isinstance(reason, (TimeoutError, socket.timeout)):
            return 0, "NetBox did not respond in time. Check routing and the firewall."
        return 0, "Cannot connect from the collector. Check the host and port."

    if public and code in (401, 403):
        return code, "Server reached. Anonymous access denied. Enable Allow HTTP or use HTTPS to test the token."
    if code in (401, 403):
        return code, permission_error(body, code, path)
    if code != 200:
        messages = {
            404: "API endpoint not found. Check the NetBox base URL.",
            429: "Rate limit reached. Try again later.",
        }
        if 300 <= code < 400:
            return code, "Redirect refused. Use the final HTTPS base URL."
        return code, messages.get(code, "NetBox API request failed.")

    try:
        payload = json.loads(body) if len(body) <= MAX_BODY else None
        if probe == "devices":
            devices = payload.get("results") if isinstance(payload, dict) else None
            if not isinstance(devices, list):
                return code, "Expected a NetBox device list. Check the API URL."
            if not devices:
                return code, "No devices visible to this token. Check DCIM > Device > View and object filters."
            count = payload.get("count")
            if type(count) is int and count > 0:
                return code, f"Devices visible to this token: {count}. No events were indexed."
            return code, "Device read succeeded. No events were indexed."
        version = payload.get("netbox-version") if isinstance(payload, dict) else None
        if isinstance(version, str) and re.fullmatch(r"[0-9][A-Za-z0-9.+_-]{0,62}", version):
            if public:
                return code, f"NetBox {version} reachable via HTTP. No token sent. Enable Allow HTTP or use HTTPS for collection."
            return code, f"NetBox {version} responded. Inventory permissions were not tested."
    except (ValueError, RecursionError):
        pass
    return code, "Expected NetBox JSON. Check the base URL and reverse proxy."


def check_connection(session_key, account="", netbox_url="", password="", probe="status", allow_http=""):
    if account:
        if password or netbox_url:
            return 0, "Use a saved account or a URL and token, not both."
        try:
            netbox_url, password = load_account(session_key, account)
        except CredentialError:
            return 0, "Could not read the stored account. Check Configuration > Account."
        # load_account grants HTTP only for the stored URL, never a request override.
        allow_http = netbox_url.startswith("http://")
    return check_status(netbox_url, password, probe, allow_http=http_enabled(allow_http))
