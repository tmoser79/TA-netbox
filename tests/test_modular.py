"""Exercise the same XML entry points that splunkd uses."""

import io
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
from xml.etree import ElementTree

from helpers import ROOT, page
from netbox_ta import modular


class ModularInputTests(unittest.TestCase):
    def test_scheme_leaves_internal_arguments_to_splunk(self):
        xml = subprocess.check_output([sys.executable, str(Path(ROOT) / "netbox.py"), "--scheme"])
        args = ElementTree.fromstring(xml).findall("./endpoint/args/arg")
        names = {arg.attrib["name"] for arg in args}
        self.assertIn("netbox_url", names)
        self.assertEqual(len(args), len(names))
        reserved = {"sourcetype", "source", "host", "index", "interval", "disabled"}
        self.assertFalse(names & reserved, names & reserved)

    def _device_json(self, record, **settings):
        stanza = {"name": "netbox://inventory", "params": {
            "netbox_url": "https://netbox.example.com", "object_types": "devices", **settings,
        }}
        output = io.StringIO()
        with patch.object(modular, "fetch_splunk_credential", return_value="mock"), \
                patch.object(modular, "NetBoxClient") as client, redirect_stdout(output):
            client.return_value.iter_pages.return_value = [page([record])]
            modular._run_stanza({}, stanza)
        return json.loads(ElementTree.fromstring(output.getvalue()).findtext("event/data"))

    def test_omit_nulls_in_event_and_original_record_without_dropping_falsey_values(self):
        record = {"id": 34, "name": "lab", "tenant": None, "weight": 0, "enabled": False,
                  "description": "", "tags": [], "config": {"empty": None},
                  "custom_fields": {"office": None, "list": [None, {"ok": False, "empty": None}, 0, "null"]}}
        event = self._device_json(record)
        self.assertNotIn("tenant", event)
        self.assertNotIn("ip", event)
        self.assertEqual(event["source_record"], {
            "id": 34, "name": "lab", "weight": 0, "enabled": False, "description": "",
            "tags": [], "config": {}, "custom_fields": {"list": [{"ok": False}, 0, "null"]},
        })
        self.assertIs(event["source_record"]["enabled"], False)
        self.assertIs(type(event["source_record"]["weight"]), int)
        self.assertIn("tenant", record)
        self.assertIsNone(record["custom_fields"]["list"][0])

    def test_allowlist_and_null_filter_work_together(self):
        record = {"id": 5, "name": "gw", "primary_ip4": None, "site": None}
        result = self._device_json(record, fields_devices="nt_host,ip,site", omit_null_fields="1")
        self.assertEqual(set(result), {"object_type", "id", "nt_host"})
        self.assertEqual(result["id"], 5)
        self.assertEqual(result["nt_host"], "gw")

    def test_explicit_nulls_can_be_kept_for_legacy_snapshots(self):
        record = {"id": 1, "name": "lab", "site": None, "tags": [None]}
        event = self._device_json(record, omit_null_fields="0")
        self.assertIsNone(event["site"])
        self.assertEqual(event["source_record"], record)

    def test_invalid_null_setting_rejected_during_input_validation(self):
        with self.assertRaises(ValueError):
            modular._validate_params({"account": "home", "omit_null_fields": "invalid"})

    def test_stanza_sourcetype_still_controls_output(self):
        stanza = {"name": "netbox://lab", "params": {
            "netbox_url": "https://netbox.example.com",
            "object_types": "devices",
            "sourcetype": "lab",
        }}
        output = io.StringIO()
        with patch.object(modular, "fetch_splunk_credential", return_value="mock"), \
                patch.object(modular, "NetBoxClient") as client, redirect_stdout(output):
            client.return_value.iter_pages.return_value = [page([{"id": 1, "name": "router"}])]
            modular._run_stanza({}, stanza)
        stream = ElementTree.fromstring(output.getvalue())
        self.assertEqual(stream.findtext("event/sourcetype"), "lab:device")
