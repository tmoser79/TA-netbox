from __future__ import annotations

import unittest

from helpers import *  # noqa: F401  # sets sys.path

from netbox_ta.events import shape_event, sourcetype_for


class EventShapingTests(unittest.TestCase):
    def test_device_event_exposes_mapping_fields(self):
        record = {
            "id": 7,
            "url": "https://netbox.example.com/api/dcim/devices/7/",
            "name": "edge-sw1",
            "serial": "SN123",
            "status": {"value": "active", "label": "Active"},
            "site": {"id": 1, "name": "prg-dc1", "slug": "prg-dc1"},
            "role": {"id": 2, "name": "access-switch"},
            "platform": {"id": 3, "name": "ios"},
            "tenant": {"id": 4, "name": "netops"},
            "device_type": {
                "id": 5,
                "model": "C9300",
                "display": "Cisco C9300",
                "manufacturer": {"id": 6, "name": "Cisco"},
            },
            "primary_ip4": {
                "id": 8,
                "address": "10.1.2.3/24",
                "dns_name": "edge-sw1.example.com",
            },
            "primary_mac_address": {"id": 9, "mac_address": "aa:bb:cc:dd:ee:ff"},
            "last_updated": "2026-12-01T10:00:00.000Z",
            "created": "2024-01-01",
        }
        event = shape_event("devices", record, snapshot_time="2026-12-26T12:00:00Z")
        self.assertEqual(event["nt_host"], "edge-sw1")
        self.assertEqual(event["ip"], "10.1.2.3")
        self.assertEqual(event["mac"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(event["dns"], "edge-sw1.example.com")
        self.assertEqual(event["serial"], "SN123")
        self.assertEqual(event["status"], "active")
        self.assertEqual(event["site"], "prg-dc1")
        self.assertEqual(event["vendor"], "Cisco")
        self.assertEqual(event["product"], "C9300")
        self.assertEqual(event["os"], "ios")
        self.assertEqual(event["object_type"], "device")
        self.assertEqual(event["snapshot_time"], "2026-12-26T12:00:00Z")
        self.assertEqual(event["netbox_last_updated"], "2026-12-01T10:00:00.000Z")
        self.assertNotIn("lastseen", event)
        self.assertNotIn("last_seen", event)
        self.assertNotIn("lastSeen", event)
        self.assertEqual(sourcetype_for("devices"), "netbox:device")

    def test_virtual_machine_and_site_events(self):
        vm = shape_event(
            "virtual_machines",
            {
                "id": 11,
                "name": "app01",
                "serial": "VM-11",
                "status": {"value": "active"},
                "site": {"name": "prg-dc1"},
                "cluster": {"name": "prod"},
                "primary_ip": {"address": "10.9.8.7/32", "dns_name": "app01.example.com"},
                "last_updated": "2026-12-02T00:00:00Z",
            },
        )
        self.assertEqual(vm["nt_host"], "app01")
        self.assertEqual(vm["ip"], "10.9.8.7")
        self.assertEqual(vm["dns"], "app01.example.com")
        self.assertEqual(vm["primary_host"], "prod")
        self.assertNotIn("last_seen", vm)

        site = shape_event(
            "sites",
            {
                "id": 1,
                "name": "prg-dc1",
                "slug": "prg-dc1",
                "status": {"value": "active"},
                "physical_address": "Prague",
                "latitude": "50.08",
                "longitude": "14.43",
            },
        )
        self.assertEqual(site["site"], "prg-dc1")
        self.assertEqual(site["status"], "active")
        self.assertIsNone(site["nt_host"])
        self.assertEqual(sourcetype_for("sites", "netbox"), "netbox:site")

    def test_ip_and_mac_events_map_host_and_do_not_use_last_updated_as_last_seen(self):
        ip_event = shape_event(
            "ip_addresses",
            {
                "id": 20,
                "address": "2001:db8::10/64",
                "dns_name": "app01.example.com",
                "status": {"value": "active"},
                "assigned_object_type": "virtualization.vminterface",
                "assigned_object": {
                    "name": "eth0",
                    "virtual_machine": {"name": "app01"},
                },
                "last_updated": "2026-12-03T00:00:00Z",
            },
        )
        self.assertEqual(ip_event["ip"], "2001:db8::10")
        self.assertEqual(ip_event["dns"], "app01.example.com")
        self.assertEqual(ip_event["nt_host"], "app01")
        self.assertEqual(ip_event["status"], "active")
        self.assertNotIn("lastseen", ip_event)

        mac_event = shape_event(
            "mac_addresses",
            {
                "id": 21,
                "mac_address": "11:22:33:44:55:66",
                "assigned_object": {
                    "name": "Gi1/0/1",
                    "device": {"name": "edge-sw1"},
                },
                "last_updated": "2026-12-03T00:00:00Z",
            },
        )
        self.assertEqual(mac_event["mac"], "11:22:33:44:55:66")
        self.assertEqual(mac_event["nt_host"], "edge-sw1")
        self.assertNotIn("last_seen", mac_event)
        self.assertEqual(sourcetype_for("mac_addresses"), "netbox:mac_address")
        self.assertEqual(sourcetype_for("ip_addresses"), "netbox:ip_address")
        self.assertEqual(sourcetype_for("virtual_machines"), "netbox:virtual_machine")
        self.assertEqual(sourcetype_for("interfaces"), "netbox:interface")
        self.assertEqual(sourcetype_for("prefixes"), "netbox:prefix")
        self.assertEqual(sourcetype_for("services"), "netbox:service")

    def test_additional_object_types_shape_cmdb_fields(self):
        iface = shape_event(
            "interfaces",
            {
                "id": 30,
                "name": "Gi1/0/1",
                "enabled": True,
                "device": {"name": "edge-sw1", "site": {"name": "prg-dc1"}},
                "mac_address": "AA-BB-CC-DD-EE-01",
                "last_updated": "2026-12-04T00:00:00Z",
            },
        )
        self.assertEqual(iface["nt_host"], "edge-sw1")
        self.assertEqual(iface["interface"], "Gi1/0/1")
        self.assertEqual(iface["status"], "enabled")
        self.assertEqual(iface["site"], "prg-dc1")
        self.assertNotIn("last_seen", iface)

        prefix = shape_event(
            "prefixes",
            {
                "id": 31,
                "prefix": "10.1.2.0/24",
                "status": {"value": "active"},
                "vrf": {"name": "prod"},
                "site": {"name": "prg-dc1"},
            },
        )
        self.assertEqual(prefix["prefix"], "10.1.2.0/24")
        self.assertEqual(prefix["status"], "active")
        self.assertIsNone(prefix["nt_host"])

        contact = shape_event(
            "contacts",
            {"id": 32, "name": "Netops", "email": "netops@example.com"},
        )
        self.assertEqual(contact["name"], "Netops")
        self.assertEqual(contact["email"], "netops@example.com")
        self.assertIsNone(contact["ip"])


if __name__ == "__main__":
    unittest.main()
