"""Integration boundaries between UCC, encrypted accounts and the collector."""

import io
import sys
import unittest
from pathlib import Path
from contextlib import redirect_stdout
from types import ModuleType
from unittest.mock import Mock, patch

from helpers import ROOT
from netbox_ta import account, modular
from netbox_ta.credentials import CredentialError


class UccTests(unittest.TestCase):
    def setUp(self):
        conf = ModuleType("solnlib.conf_manager")
        conf.ConfManager = Mock()
        self.manager = conf.ConfManager
        self.accounts = self.manager.return_value.get_conf.return_value
        self.modules = patch.dict(sys.modules, {
            "import_declare_test": ModuleType("import_declare_test"),
            "solnlib": ModuleType("solnlib"),
            "solnlib.conf_manager": conf,
        })
        self.modules.start()
        self.addCleanup(self.modules.stop)

    def test_account_is_registered_with_modular_input(self):
        self.assertIn('name="account"', modular.SCHEME)
        self.assertIn('account = <string>', (Path(ROOT).parent / "README/inputs.conf.spec").read_text())

    def test_ui_account_supplies_both_endpoint_and_token(self):
        self.accounts.get.return_value = {"netbox_url": "https://cmdb.example.org/", "api_token": "test-key"}
        stanza = {"name": "netbox://inventory", "params": {
            "account": "home", "index": "netbox", "interval": "900",
            "object_types": "devices,virtual_machines", "page_size": "125",
        }}
        with patch.object(modular, "NetBoxClient") as client, \
                patch.object(modular, "fetch_splunk_credential") as legacy, \
                redirect_stdout(io.StringIO()):
            modular._run_stanza({"session_key": "test-session"}, stanza)
        legacy.assert_not_called()
        self.manager.assert_called_once_with(
            "test-session", "TA-netbox",
            realm="__REST_CREDENTIAL__#TA-netbox#configs/conf-ta-netbox_account",
        )
        self.manager.return_value.get_conf.assert_called_once_with("ta-netbox_account")
        self.accounts.get.assert_called_once_with("home")
        self.assertEqual(client.call_args.kwargs["netbox_url"], "https://cmdb.example.org")
        self.assertEqual(client.call_args.kwargs["token"], "test-key")
        self.assertEqual(client.call_args.kwargs["page_size"], 125)

    def test_legacy_http_stanza_requires_explicit_opt_in(self):
        params = {"netbox_url": "http://inventory.example:8000", "object_types": "devices"}
        with patch.object(modular, "NetBoxClient") as client, \
                patch.object(modular, "fetch_splunk_credential", return_value="dummy") as legacy, \
                redirect_stdout(io.StringIO()):
            with self.assertRaises(ValueError):
                modular._run_stanza({}, {"name": "netbox://lab", "params": params})
            legacy.assert_not_called()
            params["allow_http"] = "true"
            modular._run_stanza({}, {"name": "netbox://lab", "params": params})
            self.assertTrue(client.call_args.kwargs["allow_http"])
            self.assertTrue(client.call_args.kwargs["verify_ssl"])

    def test_http_account_polls_a_single_device_on_explicit_port(self):
        from netbox_ta import client
        from netbox_ta.connection import check_connection
        from xml.etree import ElementTree

        self.accounts.get.return_value = {
            "netbox_url": "http://inventory.example:8000", "allow_http": "1",
            "api_token": "nbt_test.dummy",
        }
        stanza = {"name": "netbox://inventory", "params": {
            "account": "home", "index": "netbox", "object_types": "devices",
        }}
        body = b'{"count":1,"next":null,"results":[{"id":1,"name":"lab-router"}]}'
        out = io.StringIO()
        with patch.object(client, "default_http", return_value=(200, {}, body)) as get, redirect_stdout(out):
            modular._run_stanza({"session_key": "test-session"}, stanza)
        self.assertEqual(get.call_count, 1)
        self.assertTrue(get.call_args.args[1].startswith("http://inventory.example:8000/api/dcim/devices/?"))
        self.assertEqual(get.call_args.args[2]["Authorization"], "Bearer nbt_test.dummy")
        self.assertTrue(get.call_args.kwargs["allow_http"])
        event = ElementTree.fromstring(out.getvalue()).find("event")
        self.assertEqual(event.findtext("sourcetype"), "netbox:device")
        self.assertIn("lab-router", event.findtext("data"))
        self.assertNotIn("nbt_test", out.getvalue())
        with patch("netbox_ta.connection.status_request", return_value=(200, body)) as check:
            code, msg = check_connection("test-session", account="home", probe="devices")
        self.assertEqual(code, 200)
        self.assertIn("1", msg)
        self.assertEqual(check.call_args.args[1]["Authorization"], "Bearer nbt_test.dummy")

    def test_http_disabled_for_existing_accounts_by_default(self):
        for flag in (False, "0", "false", None):
            self.accounts.get.return_value = {
                "netbox_url": "http://inventory.example:8000", "allow_http": flag, "api_token": "key",
            }
            with self.assertRaises(CredentialError):
                account.load_account("session", "home")

    def test_missing_account_does_not_expose_secrets_or_use_legacy_credentials(self):
        self.accounts.get.side_effect = ValueError("sensitive-response")
        with self.assertRaises(CredentialError) as error:
            account.load_account("session", "missing")
        self.assertNotIn("sensitive-response", str(error.exception))

    def test_rejects_plain_http_and_masked_tokens(self):
        for url, token in [("http://cmdb.local", "key"), ("https://cmdb.local", "******")]:
            with self.subTest(url=url):
                self.accounts.get.return_value = {"netbox_url": url, "api_token": token}
                with self.assertRaises(CredentialError):
                    account.load_account("session", "home")
