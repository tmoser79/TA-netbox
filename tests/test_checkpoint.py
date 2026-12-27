from __future__ import annotations

import os
import tempfile
import unittest

from helpers import MockHttp, page

from netbox_ta.checkpoint import load_checkpoint
from netbox_ta.client import NetBoxAPIError, NetBoxClient
from netbox_ta.collector import (
    apply_field_allowlist,
    collect_snapshot,
    parse_field_allowlists,
    parse_object_types,
)
from netbox_ta.events import DEFAULT_OBJECT_TYPES


class CheckpointTests(unittest.TestCase):
    def test_changing_json_null_policy_invalidates_partial_snapshots(self):
        from netbox_ta.checkpoint import input_fingerprint

        args = ("https://cmdb.example", ["devices"], 250)
        self.assertNotEqual(input_fingerprint(*args), input_fingerprint(*args, omit_null_fields=False))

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

    def test_default_object_types_include_the_added_cmdb_objects(self):
        selected = parse_object_types(None)
        self.assertEqual(selected, DEFAULT_OBJECT_TYPES)
        for name in (
            "interfaces",
            "vm_interfaces",
            "prefixes",
            "vrfs",
            "vlans",
            "clusters",
            "tenants",
            "contacts",
            "regions",
            "locations",
            "racks",
            "platforms",
            "device_roles",
            "manufacturers",
            "inventory_items",
            "virtual_chassis",
            "fhrp_groups",
            "services",
        ):
            self.assertIn(name, selected)

    def test_collects_a_new_endpoint_with_pagination(self):
        first = "https://netbox.example.com/api/dcim/interfaces/?limit=1&start=0"
        second = "https://netbox.example.com/api/dcim/interfaces/?limit=1&start=2"
        http = MockHttp(
            {
                first: (
                    200,
                    {},
                    page(
                        [{"id": 1, "name": "Gi1/0/1", "device": {"name": "sw1"}}],
                        next_url=second,
                    ),
                ),
                second: (
                    200,
                    {},
                    page([{"id": 2, "name": "Gi1/0/2", "device": {"name": "sw1"}}]),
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
        emitted = []
        counts = collect_snapshot(
            client,
            ["interfaces"],
            lambda event, sourcetype: emitted.append((sourcetype, event["id"], event["nt_host"])),
        )
        self.assertEqual(counts, {"interfaces": 2})
        self.assertEqual(
            emitted,
            [("netbox:interface", 1, "sw1"), ("netbox:interface", 2, "sw1")],
        )

    def test_empty_field_allowlist_emits_the_whole_object(self):
        event = {"object_type": "device", "id": 1, "nt_host": "sw1", "source_record": {"id": 1}}
        self.assertEqual(apply_field_allowlist(event, None), event)
        self.assertEqual(parse_field_allowlists({"fields_devices": ""}), {})

    def test_field_allowlist_keeps_named_fields_plus_identity(self):
        allowlists = parse_field_allowlists({"fields_devices": "nt_host,ip"})
        self.assertEqual(allowlists, {"devices": ["nt_host", "ip"]})
        filtered = apply_field_allowlist(
            {
                "object_type": "device",
                "id": 7,
                "nt_host": "sw1",
                "ip": "10.0.0.1",
                "serial": "SN1",
                "source_record": {"id": 7},
            },
            allowlists["devices"],
        )
        self.assertEqual(
            filtered,
            {"object_type": "device", "id": 7, "nt_host": "sw1", "ip": "10.0.0.1"},
        )

    def test_collect_snapshot_honors_a_type_field_allowlist(self):
        url = "https://netbox.example.com/api/dcim/devices/?limit=50&start=0"
        http = MockHttp({url: (200, {}, page([{"id": 1, "name": "sw1", "serial": "SN1"}]))})
        client = NetBoxClient(
            "https://netbox.example.com",
            "token",
            page_size=50,
            http_fn=http,
            sleeper=lambda _: None,
        )
        emitted = []
        collect_snapshot(
            client,
            ["devices"],
            lambda event, sourcetype: emitted.append(event),
            field_allowlists={"devices": ["nt_host"]},
        )
        self.assertEqual(emitted[0]["nt_host"], "sw1")
        self.assertEqual(emitted[0]["id"], 1)
        self.assertNotIn("serial", emitted[0])
        self.assertNotIn("source_record", emitted[0])


if __name__ == "__main__":
    unittest.main()
