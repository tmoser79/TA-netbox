from __future__ import annotations

import unittest

from helpers import MockHttp, page

from netbox_ta.client import NetBoxAPIError, NetBoxClient


class RetryTests(unittest.TestCase):
    def test_retries_transient_http_errors_then_succeeds(self):
        url = "https://netbox.example.com/api/dcim/sites/?limit=10&start=0"
        attempts = {"n": 0}
        sleeps = []

        def handler(_call):
            attempts["n"] += 1
            if attempts["n"] < 3:
                return 503, {"Retry-After": "0"}, {"detail": "try later"}
            return 200, {}, page([{"id": 1, "name": "HQ"}])

        http = MockHttp({url: handler})
        client = NetBoxClient(
            "https://netbox.example.com",
            "token",
            page_size=10,
            max_retries=3,
            http_fn=http,
            sleeper=sleeps.append,
        )
        pages = list(client.iter_pages("/api/dcim/sites/"))
        self.assertEqual(pages[0]["results"][0]["name"], "HQ")
        self.assertEqual(attempts["n"], 3)
        self.assertEqual(sleeps, [0.0, 0.0])

    def test_does_not_retry_auth_failures(self):
        url = "https://netbox.example.com/api/dcim/sites/?limit=10&start=0"
        http = MockHttp({url: (403, {}, {"detail": "forbidden"})})
        client = NetBoxClient(
            "https://netbox.example.com",
            "token",
            page_size=10,
            max_retries=3,
            http_fn=http,
            sleeper=lambda _: None,
        )
        with self.assertRaises(NetBoxAPIError) as ctx:
            list(client.iter_pages("/api/dcim/sites/"))
        self.assertEqual(ctx.exception.status, 403)
        self.assertEqual(len(http.calls), 1)


if __name__ == "__main__":
    unittest.main()
