from __future__ import annotations

import unittest

from helpers import MockHttp, page

from netbox_ta.client import NetBoxAPIError, NetBoxClient, clamp_page_size


class PaginationTests(unittest.TestCase):
    def test_cursor_start_is_preferred_and_page_size_is_respected(self):
        first = "https://netbox.example.com/api/dcim/devices/?limit=2&start=0"
        second = "https://netbox.example.com/api/dcim/devices/?limit=2&start=3"
        http = MockHttp(
            {
                first: (
                    200,
                    {},
                    page(
                        [{"id": 1, "name": "a"}, {"id": 2, "name": "b"}],
                        next_url=second,
                    ),
                ),
                second: (200, {}, page([{"id": 3, "name": "c"}])),
            }
        )
        client = NetBoxClient(
            "https://netbox.example.com",
            "nbt_k.t",
            page_size=2,
            http_fn=http,
            sleeper=lambda _: None,
        )
        pages = list(client.iter_pages("/api/dcim/devices/"))
        ids = [obj["id"] for page_data in pages for obj in page_data["results"]]
        self.assertEqual(ids, [1, 2, 3])
        self.assertIn("start=0", http.calls[0]["url"])
        self.assertIn("limit=2", http.calls[0]["url"])
        self.assertNotIn("offset=", http.calls[0]["url"])
        self.assertEqual(http.calls[1]["url"], second)
        self.assertEqual(pages[0]["pagination"], "cursor")

    def test_follows_relative_next_url(self):
        first = "https://netbox.example.com/api/ipam/ip-addresses/?limit=1&start=0"
        http = MockHttp(
            {
                first: (
                    200,
                    {},
                    page(
                        [{"id": 10, "address": "192.0.2.10/32"}],
                        next_url="/api/ipam/ip-addresses/?limit=1&start=11",
                    ),
                ),
                "https://netbox.example.com/api/ipam/ip-addresses/?limit=1&start=11": (
                    200,
                    {},
                    page([{"id": 11, "address": "192.0.2.11/32"}]),
                ),
            }
        )
        client = NetBoxClient(
            "https://netbox.example.com",
            "token",
            page_size=1,
            http_fn=http,
            sleeper=lambda _: None,
        )
        results = [
            obj
            for page_data in client.iter_pages("/api/ipam/ip-addresses/")
            for obj in page_data["results"]
        ]
        self.assertEqual([item["id"] for item in results], [10, 11])

    def test_falls_back_to_offset_when_cursor_start_is_rejected(self):
        cursor = "https://netbox.example.com/api/dcim/sites/?limit=2&start=0"
        offset = "https://netbox.example.com/api/dcim/sites/?limit=2&offset=0"
        http = MockHttp(
            {
                cursor: (400, {}, {"detail": "start is not supported"}),
                offset: (200, {}, page([{"id": 1, "name": "HQ"}])),
            }
        )
        client = NetBoxClient(
            "https://netbox.example.com",
            "token",
            page_size=2,
            http_fn=http,
            sleeper=lambda _: None,
        )
        pages = list(client.iter_pages("/api/dcim/sites/"))
        self.assertEqual(pages[0]["pagination"], "offset")
        self.assertEqual(pages[0]["results"][0]["name"], "HQ")
        self.assertEqual([call["url"] for call in http.calls], [cursor, offset])

    def test_page_size_is_clamped_to_netbox_maximum(self):
        self.assertEqual(clamp_page_size(5000), 1000)
        with self.assertRaises(ValueError):
            clamp_page_size(0)

    def test_client_refuses_non_get(self):
        from netbox_ta.client import default_http

        with self.assertRaises(NetBoxAPIError):
            default_http("POST", "https://netbox.example.com/api/dcim/devices/", {}, 5, True)

    def test_account_opt_in_does_not_follow_cross_origin_pagination(self):
        from netbox_ta.client import NetBoxAPIError
        from unittest.mock import Mock
        http = Mock()
        client = NetBoxClient("http://lab.example:8000", "test-token", allow_http=True, http_fn=http)
        for url in ["http://other.example:8000/api/", "http://lab.example/api/", "https://lab.example:8000/api/"]:
            with self.assertRaises(NetBoxAPIError):
                client.get_json(url)
        http.assert_not_called()

    def test_rejects_plaintext_http_and_disabled_tls(self):
        from netbox_ta.client import default_http, normalize_base_url

        with self.assertRaises(ValueError):
            normalize_base_url("http://netbox.example.com")
        with self.assertRaises(NetBoxAPIError):
            default_http("GET", "https://netbox.example.com/api/dcim/devices/", {}, 5, False)


if __name__ == "__main__":
    unittest.main()
