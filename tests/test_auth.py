from __future__ import annotations

import unittest

from helpers import MockHttp, page

from netbox_ta.auth import authorization_header
from netbox_ta.client import NetBoxClient


class AuthHeaderTests(unittest.TestCase):
    def test_v2_token_uses_bearer(self):
        self.assertEqual(
            authorization_header("nbt_AbCdEf.secretvalue"),
            "Bearer nbt_AbCdEf.secretvalue",
        )

    def test_v1_token_uses_token_scheme(self):
        self.assertEqual(
            authorization_header("0123456789abcdef"),
            "Token 0123456789abcdef",
        )

    def test_strips_existing_prefix(self):
        self.assertEqual(
            authorization_header("Bearer nbt_key.plain"),
            "Bearer nbt_key.plain",
        )
        self.assertEqual(
            authorization_header("Token legacyplain"),
            "Token legacyplain",
        )

    def test_rejects_empty_token(self):
        with self.assertRaises(ValueError):
            authorization_header("  ")

    def test_client_sends_authorization_header_on_get(self):
        url = "https://netbox.example.com/api/dcim/sites/?limit=250&start=0"
        http = MockHttp({url: (200, {}, page([{"id": 1, "name": "HQ"}]))})
        client = NetBoxClient(
            "https://netbox.example.com",
            "nbt_key.secret",
            page_size=250,
            http_fn=http,
            sleeper=lambda _: None,
        )
        list(client.iter_pages("/api/dcim/sites/"))
        self.assertEqual(len(http.calls), 1)
        call = http.calls[0]
        self.assertEqual(call["method"], "GET")
        self.assertEqual(call["headers"]["Authorization"], "Bearer nbt_key.secret")
        self.assertEqual(call["headers"]["Accept"], "application/json")
        self.assertTrue(call["verify_ssl"])

    def test_client_sends_v1_token_header(self):
        url = "https://netbox.example.com/api/dcim/sites/?limit=50&start=0"
        http = MockHttp({url: (200, {}, page([]))})
        client = NetBoxClient(
            "https://netbox.example.com/",
            "legacy-token",
            page_size=50,
            http_fn=http,
            sleeper=lambda _: None,
        )
        list(client.iter_pages("/api/dcim/sites/"))
        self.assertEqual(http.calls[0]["headers"]["Authorization"], "Token legacy-token")


if __name__ == "__main__":
    unittest.main()
