"""Exercise the same XML entry points that splunkd uses."""

import io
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
