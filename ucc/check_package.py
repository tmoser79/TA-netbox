"""Smoke-test the built app without contacting Splunk or NetBox."""
import json
from pathlib import Path
import subprocess
import sys
from xml.etree import ElementTree

app = Path(__file__).resolve().parents[1] / "output" / "TA-netbox"
nav = ElementTree.parse(app / "default/data/ui/nav/default.xml")
assert nav.find("./view[@default='true']").get("name") == "inputs"
for view in ("configuration", "inputs"):
    ElementTree.parse(app / "default/data/ui/views" / (view + ".xml"))
assert "is_visible = true" in (app / "default/app.conf").read_text()
assert (app / "appserver/static/js/build/entry_page.js").is_file()
config = json.loads((app / "appserver/static/js/build/globalConfig.json").read_text())
account = config["pages"]["configuration"]["tabs"][0]
assert account["name"] == "account"
assert next(f for f in account["entity"] if f["field"] == "api_token")["encrypted"]
service = config["pages"]["inputs"]["services"][0]
assert service["name"] == "netbox"
fields = {item["field"]: item for item in service["entity"]}
assert fields["omit_null_fields"]["type"] == "checkbox"
assert fields["omit_null_fields"]["defaultValue"] is True
assert "api_token" not in fields
assert fields["account"]["options"]["referenceName"] == "account"
assert fields["object_types"]["options"]["items"]
xml = subprocess.check_output([sys.executable, "-B", str(app / "bin/netbox.py"), "--scheme"])
args = {a.attrib["name"] for a in ElementTree.fromstring(xml).iter("arg")}
assert "account" in args and "sourcetype" not in args
assert fields.keys() - {"name", "interval", "index"} <= args
for name in ("account", "netbox"):
    assert (app / "bin" / ("TA-netbox_rh_" + name + ".py")).is_file()
    assert "TA-netbox_" + name in (app / "default/restmap.conf").read_text()
assert not any(app.rglob("*.so")), "Build contains platform-dependent native libraries"
control = next(f for f in account["entity"] if f["field"] == "connection_test")
opt_in = next(f for f in account["entity"] if f["field"] == "allow_http")
assert opt_in["type"] == "checkbox" and not opt_in["defaultValue"]
assert "allow_http" in args
assert control["type"] == "custom"
assert (app / "appserver/static/js/build/custom/test_connection.js").is_file()
assert (app / "bin/TA-netbox_rh_test.py").is_file()
assert "members = TA-netbox_test" in (app / "default/restmap.conf").read_text()
assert "pattern = TA-netbox_test" in (app / "default/web.conf").read_text()
print("UCC navigation, forms, REST handlers and modular input scheme OK")
