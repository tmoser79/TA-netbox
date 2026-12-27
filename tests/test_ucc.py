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
