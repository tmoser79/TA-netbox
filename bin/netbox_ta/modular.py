"""Splunk modular input protocol for the NetBox inventory collector."""

from __future__ import annotations

import sys
import time
from typing import Any, Dict, List, Optional
from xml.etree import ElementTree
from xml.sax.saxutils import escape

from netbox_ta.client import DEFAULT_PAGE_SIZE, NetBoxClient, clamp_page_size, normalize_base_url
from netbox_ta.collector import (
    collect_snapshot,
    event_json,
    parse_field_allowlists,
    parse_object_types,
)
from netbox_ta.credentials import (
    DEFAULT_CREDENTIAL_NAME,
    DEFAULT_REALM,
    fetch_splunk_credential,
)


SCHEME = """<scheme>
  <title>NetBox inventory</title>
  <description>Periodically poll the NetBox REST API and emit a full JSON snapshot of the selected NetBox object types.</description>
  <use_external_validation>true</use_external_validation>
  <streaming_mode>xml</streaming_mode>
  <use_single_instance>false</use_single_instance>
  <endpoint>
    <args>
      <arg name="account">
        <title>NetBox account</title>
        <description>Account created in Configuration, or omit for a legacy netbox_url input.</description>
        <required_on_create>false</required_on_create>
        <required_on_edit>false</required_on_edit>
      </arg>
      <arg name="netbox_url">
        <title>NetBox base URL</title>
        <description>Base URL of the NetBox instance, for example https://netbox.example.com</description>
        <required_on_create>false</required_on_create>
        <required_on_edit>false</required_on_edit>
      </arg>
      <arg name="credential_name">
        <title>Credential name</title>
        <description>Name of the API token in the Splunk credential store. The token is never stored in inputs.conf.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="credential_realm">
        <title>Credential realm</title>
        <description>Realm of the API token in the Splunk credential store.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="allow_http">
        <title>Allow HTTP (legacy URL only)</title>
        <description>Permit sending the token over unencrypted HTTP for this legacy URL. Named accounts control their own transport.</description>
        <required_on_create>false</required_on_create>
        <data_type>boolean</data_type>
      </arg>
      <arg name="verify_ssl">
        <title>Verify TLS</title>
        <description>Verify the NetBox TLS certificate. Must be true.</description>
        <required_on_create>false</required_on_create>
        <data_type>boolean</data_type>
      </arg>
      <arg name="omit_null_fields">
        <title>Omit null fields</title>
        <description>Remove JSON null values recursively from the snapshot after field selection. Enabled by default.</description>
        <required_on_create>false</required_on_create>
        <data_type>boolean</data_type>
      </arg>
      <arg name="object_types">
        <title>Object types</title>
        <description>Comma-separated object types. Default is every implemented type, including devices, interfaces, prefixes, and the other CMDB objects listed in inputs.conf.spec.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_devices">
        <title>Device fields</title>
        <description>Optional comma-separated allowlist of emitted device fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="page_size">
        <title>Page size</title>
        <description>REST page size, 1-1000. Default 250.</description>
        <required_on_create>false</required_on_create>
        <data_type>number</data_type>
      </arg>
      <arg name="fields_virtual_machines">
        <title>virtual_machines fields</title>
        <description>Optional comma-separated allowlist of emitted virtual_machines fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_ip_addresses">
        <title>ip_addresses fields</title>
        <description>Optional comma-separated allowlist of emitted ip_addresses fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_mac_addresses">
        <title>mac_addresses fields</title>
        <description>Optional comma-separated allowlist of emitted mac_addresses fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_sites">
        <title>sites fields</title>
        <description>Optional comma-separated allowlist of emitted sites fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_interfaces">
        <title>interfaces fields</title>
        <description>Optional comma-separated allowlist of emitted interfaces fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_vm_interfaces">
        <title>vm_interfaces fields</title>
        <description>Optional comma-separated allowlist of emitted vm_interfaces fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_prefixes">
        <title>prefixes fields</title>
        <description>Optional comma-separated allowlist of emitted prefixes fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_vrfs">
        <title>vrfs fields</title>
        <description>Optional comma-separated allowlist of emitted vrfs fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_vlans">
        <title>vlans fields</title>
        <description>Optional comma-separated allowlist of emitted vlans fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_clusters">
        <title>clusters fields</title>
        <description>Optional comma-separated allowlist of emitted clusters fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_tenants">
        <title>tenants fields</title>
        <description>Optional comma-separated allowlist of emitted tenants fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_contacts">
        <title>contacts fields</title>
        <description>Optional comma-separated allowlist of emitted contacts fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_regions">
        <title>regions fields</title>
        <description>Optional comma-separated allowlist of emitted regions fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_locations">
        <title>locations fields</title>
        <description>Optional comma-separated allowlist of emitted locations fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_racks">
        <title>racks fields</title>
        <description>Optional comma-separated allowlist of emitted racks fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_platforms">
        <title>platforms fields</title>
        <description>Optional comma-separated allowlist of emitted platforms fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_device_roles">
        <title>device_roles fields</title>
        <description>Optional comma-separated allowlist of emitted device_roles fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_manufacturers">
        <title>manufacturers fields</title>
        <description>Optional comma-separated allowlist of emitted manufacturers fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_inventory_items">
        <title>inventory_items fields</title>
        <description>Optional comma-separated allowlist of emitted inventory_items fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_virtual_chassis">
        <title>virtual_chassis fields</title>
        <description>Optional comma-separated allowlist of emitted virtual_chassis fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_fhrp_groups">
        <title>fhrp_groups fields</title>
        <description>Optional comma-separated allowlist of emitted fhrp_groups fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
      <arg name="fields_services">
        <title>services fields</title>
        <description>Optional comma-separated allowlist of emitted services fields. Empty emits the whole object. object_type and id are always kept.</description>
        <required_on_create>false</required_on_create>
      </arg>
    </args>
  </endpoint>
</scheme>
"""


def log(level: str, message: str) -> None:
    sys.stderr.write("{0} {1}\n".format(level, message))
    sys.stderr.flush()


def print_scheme() -> None:
    sys.stdout.write(SCHEME)
    sys.stdout.flush()


def validate_arguments() -> None:
    xml_text = sys.stdin.read()
    params = _params_from_validation_xml(xml_text)
    _validate_params(params)


def run() -> None:
    xml_text = sys.stdin.read()
    definition = parse_input_xml(xml_text)
    stanzas = definition.get("stanzas") or []
    if not stanzas:
        log("ERROR", "No NetBox input stanzas were provided")
        sys.exit(1)

    failed = False
    for stanza in stanzas:
        try:
            _run_stanza(definition, stanza)
        except Exception as exc:
            failed = True
            log("ERROR", "Input {0} failed: {1}".format(stanza.get("name"), exc))
    if failed:
        sys.exit(2)


def parse_input_xml(xml_text: str) -> Dict[str, Any]:
    root = ElementTree.fromstring(xml_text)
    stanzas = []
    for stanza in root.findall("./configuration/stanza"):
        params = {}
        for param in stanza.findall("param"):
            params[param.attrib.get("name")] = (param.text or "").strip()
        stanzas.append({"name": stanza.attrib.get("name") or "netbox://default", "params": params})
    return {
        "server_host": _child_text(root, "server_host"),
        "server_uri": _child_text(root, "server_uri"),
        "session_key": _child_text(root, "session_key"),
        "checkpoint_dir": _child_text(root, "checkpoint_dir"),
        "stanzas": stanzas,
    }


def _run_stanza(definition: Dict[str, Any], stanza: Dict[str, Any]) -> None:
    params = stanza["params"]
    _validate_params(params)

    if params.get("account"):
        # Resolve the URL and token together so a stanza cannot redirect a saved token.
        from netbox_ta.account import load_account

        url, token = load_account(definition.get("session_key") or "", params["account"])
    else:
        url = normalize_base_url(params["netbox_url"], allow_http=_as_bool(params.get("allow_http"), default=False))
        token = fetch_splunk_credential(
            server_uri=definition.get("server_uri") or "",
            session_key=definition.get("session_key") or "",
            credential_name=params.get("credential_name") or DEFAULT_CREDENTIAL_NAME,
            credential_realm=params.get("credential_realm") or DEFAULT_REALM,
        )

    verify_ssl = _as_bool(params.get("verify_ssl"), default=True)
    if not verify_ssl:
        raise ValueError("verify_ssl must be true; TLS certificate verification cannot be disabled")
    page_size = clamp_page_size(params.get("page_size") or DEFAULT_PAGE_SIZE)
    object_types = parse_object_types(params.get("object_types"))
    field_allowlists = parse_field_allowlists(params)
    sourcetype_prefix = _sourcetype_prefix(params.get("sourcetype"))
    index = params.get("index") or "default"
    host = params.get("host") or definition.get("server_host")
    source = "netbox:{0}".format(stanza["name"])

    client = NetBoxClient(
        netbox_url=url,
        # The validated URL already includes the transport choice for this specific account or stanza.
        allow_http=url.startswith("http://"),
        token=token,
        verify_ssl=verify_ssl,
        page_size=page_size,
    )

    sys.stdout.write("<stream>\n")
    sys.stdout.flush()

    def emit(event: Dict[str, Any], sourcetype: str) -> None:
        _write_event(
            data=event_json(event),
            sourcetype=sourcetype,
            index=index,
            host=host,
            source=source,
        )

    counts = collect_snapshot(
        client=client,
        object_types=object_types,
        emit=emit,
        sourcetype_prefix=sourcetype_prefix,
        checkpoint_dir=definition.get("checkpoint_dir") or None,
        input_name=stanza["name"],
        netbox_url=url,
        field_allowlists=field_allowlists,
        omit_null_fields=_as_bool(params.get("omit_null_fields"), default=True),
    )

    sys.stdout.write("</stream>\n")
    sys.stdout.flush()
    log(
        "INFO",
        "Completed NetBox snapshot for {0}: {1}".format(stanza["name"], counts),
    )


def _write_event(
    data: str,
    sourcetype: str,
    index: str,
    host: Optional[str],
    source: str,
) -> None:
    safe = data.replace("]]>", "]]]]><![CDATA[>")
    parts = [
        "<event>",
        "<time>{0}</time>".format(int(time.time())),
        "<source>{0}</source>".format(escape(source)),
        "<sourcetype>{0}</sourcetype>".format(escape(sourcetype)),
        "<index>{0}</index>".format(escape(index)),
    ]
    if host:
        parts.append("<host>{0}</host>".format(escape(host)))
    parts.append("<data><![CDATA[{0}]]></data>".format(safe))
    parts.append("</event>")
    sys.stdout.write("".join(parts) + "\n")
    sys.stdout.flush()


def _validate_params(params: Dict[str, str]) -> None:
    if not params.get("account"):
        normalize_base_url(params.get("netbox_url") or "", allow_http=_as_bool(params.get("allow_http"), default=False))
    parse_object_types(params.get("object_types"))
    parse_field_allowlists(params)
    _as_bool(params.get("omit_null_fields"), default=True)
    if params.get("page_size"):
        clamp_page_size(params.get("page_size"))
    if params.get("verify_ssl") not in (None, ""):
        if not _as_bool(params.get("verify_ssl"), default=True):
            raise ValueError("verify_ssl must be true; TLS certificate verification cannot be disabled")
    interval = params.get("interval")
    if interval not in (None, ""):
        try:
            if int(interval) < 1:
                raise ValueError
        except ValueError as exc:
            raise ValueError("interval must be a positive integer number of seconds") from exc


def _params_from_validation_xml(xml_text: str) -> Dict[str, str]:
    root = ElementTree.fromstring(xml_text)
    params: Dict[str, str] = {}
    for item in root.findall("./item"):
        name = item.attrib.get("name")
        params[name] = (item.text or "").strip()
        for param in item.findall("param"):
            params[param.attrib.get("name")] = (param.text or "").strip()
    if not params:
        for param in root.findall(".//param"):
            params[param.attrib.get("name")] = (param.text or "").strip()
    return params


def _child_text(root: ElementTree.Element, name: str) -> str:
    node = root.find(name)
    if node is None or node.text is None:
        return ""
    return node.text.strip()


def _as_bool(value: Optional[str], default: bool) -> bool:
    if value is None or str(value).strip() == "":
        return default
    lowered = str(value).strip().lower()
    if lowered in ("1", "true", "yes", "y", "on"):
        return True
    if lowered in ("0", "false", "no", "n", "off"):
        return False
    raise ValueError("Boolean value expected, got {0!r}".format(value))


def _sourcetype_prefix(value: Optional[str]) -> str:
    text = (value or "netbox").strip()
    if ":" in text:
        text = text.split(":", 1)[0]
    return text or "netbox"
