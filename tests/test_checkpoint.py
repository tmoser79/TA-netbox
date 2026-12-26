from __future__ import annotations

import os
import tempfile
import unittest

from helpers import MockHttp, page

from netbox_ta.checkpoint import load_checkpoint
from netbox_ta.client import NetBoxAPIError, NetBoxClient
from netbox_ta.collector import collect_snapshot


class CheckpointTests(unittest.TestCase):
    def test_failed_page_is_retried_and_success_clears_checkpoint(self):
        first = "https://netbox.example.com/api/dcim/devices/?limit=1&start=0"
        second = "https://netbox.example.com/api/dcim/devices/?limit=1&start=2"
        attempts = {"second": 0}

        def second_page(_call):
            attempts["second"] += 1
            if attempts["second"] == 1:
                return 503, {}, {"detail": "unavailable"}
            return 200, {}, page([{"id": 2, "name": "b", "status": {"value": "active"}}])

        http = MockHttp(
            {
                first: (
                    200,
                    {},
                    page(
                        [{"id": 1, "name": "a", "status": {"value": "active"}}],
                        next_url=second,
                    ),
                ),
                second: second_page,
            }
        )
        client = NetBoxClient(
            "https://netbox.example.com",
            "nbt_k.t",
            page_size=1,
            max_retries=0,
            http_fn=http,
            sleeper=lambda _: None,
        )

        emitted = []

        def emit(event, sourcetype):
            emitted.append((event["id"], sourcetype))

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(NetBoxAPIError):
                collect_snapshot(
                    client,
                    ["devices"],
                    emit,
                    checkpoint_dir=tmp,
                    input_name="netbox://inventory",
                    netbox_url="https://netbox.example.com",
                )
            self.assertEqual(emitted, [(1, "netbox:device")])
            ckpt_files = os.listdir(tmp)
            self.assertEqual(len(ckpt_files), 1)
            state = load_checkpoint(os.path.join(tmp, ckpt_files[0]))
            self.assertEqual(state["current_type"], "devices")
            self.assertEqual(state["next_url"], second)

            counts = collect_snapshot(
                client,
                ["devices"],
                emit,
                checkpoint_dir=tmp,
                input_name="netbox://inventory",
                netbox_url="https://netbox.example.com",
            )
            self.assertEqual(counts["devices"], 1)
            self.assertEqual(emitted, [(1, "netbox:device"), (2, "netbox:device")])
            self.assertEqual(os.listdir(tmp), [])

    def test_successful_run_emits_full_selected_set(self):
        devices = "https://netbox.example.com/api/dcim/devices/?limit=50&start=0"
        sites = "https://netbox.example.com/api/dcim/sites/?limit=50&start=0"
        http = MockHttp(
            {
                devices: (200, {}, page([{"id": 1, "name": "sw1"}])),
                sites: (200, {}, page([{"id": 9, "name": "HQ"}])),
            }
        )
        client = NetBoxClient(
            "https://netbox.example.com",
            "token",
            page_size=50,
            http_fn=http,
            sleeper=lambda _: None,
        )
        emitted = []
        counts = collect_snapshot(
            client,
            ["devices", "sites"],
            lambda event, sourcetype: emitted.append((event["object_type"], event["id"])),
        )
        self.assertEqual(counts, {"devices": 1, "sites": 1})
        self.assertEqual(emitted, [("device", 1), ("site", 9)])


if __name__ == "__main__":
    unittest.main()
