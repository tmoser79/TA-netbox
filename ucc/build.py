"""Generate the UCC UI and handlers, retaining the existing NetBox collector."""
import configparser
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

UCC = Path(__file__).resolve().parent
ROOT = UCC.parent
APP = "TA-netbox"


def configuration():
    config = json.loads((UCC / "globalConfig.json").read_text())
    defaults = configparser.ConfigParser(interpolation=None)
    defaults.read(ROOT / "default/inputs.conf")
    stanza = defaults["netbox"]
    service = config["pages"]["inputs"]["services"][0]
    fields = service["entity"]
    selector = next(item for item in fields if item["field"] == "object_types")
    objects = stanza["object_types"].split(",")
    selector["defaultValue"] = stanza["object_types"]
    selector["options"]["items"] = [
        {"value": key, "label": key.replace("_", " ").capitalize()} for key in objects
    ]
    allowed = "(" + "|".join(objects) + ")"
    selector["validators"] = [{
        "type": "regex", "pattern": f"^{allowed}(,{allowed})*$",
        "errorMsg": "Choose one or more inventory object types.",
    }]
    # Keep the optional per-object allowlists collapsed on the main form.
    service["groups"] = [{"label": "Snapshot", "fields": [f["field"] for f in fields]}]
    service["groups"].append({
        "label": "Field selection (optional)",
        "fields": ["fields_" + key for key in objects],
        "options": {"isExpandable": True, "expand": False},
    })
    for obj in objects:
        fields.append({
            "type": "text", "field": "fields_" + obj,
            "validators": [{"type": "regex", "pattern": r"^[A-Za-z0-9_,. ]*$",
                            "errorMsg": "Use a comma-separated list of field names."}],
            "label": obj.replace("_", " ").capitalize(),
            "help": "Comma-separated fields. Leave empty to collect all fields.",
        })
    return config


def build():
    config = configuration()
    destination = ROOT / "output" / APP
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        source = stage / "package"
        (source / "lib").mkdir(parents=True)
        shutil.copy2(ROOT / "app.manifest", source)
        shutil.copy2(UCC / "requirements.txt", source / "lib")
        (stage / "globalConfig.json").write_text(json.dumps(config, indent=2))
        subprocess.run(["ucc-gen", "build", "--ta-version", config["meta"]["version"],
                        "--python-binary-name", sys.executable], cwd=stage, check=True)
        app = stage / "output" / APP
        # The hand-written collector implements --scheme and keeps existing checkpoints.
        # UCC supplies the REST endpoints, account encryption and native UI.
        for folder in ("bin", "default", "README", "metadata"):
            shutil.copytree(ROOT / folder, app / folder, dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        # Append to the UCC routes so generated input and account endpoints stay intact.
        for name in ("restmap.conf", "web.conf"):
            with (app / "default" / name).open("a") as out:
                out.write((UCC / ("test-" + name)).read_text())
        custom = app / "appserver/static/js/build/custom"
        custom.mkdir(exist_ok=True)
        shutil.copy2(UCC / "test_connection.js", custom)
        shutil.copy2(ROOT / "README.md", app)
        if destination.exists():
            shutil.rmtree(destination)
        shutil.copytree(app, destination)
    print(destination)


if __name__ == "__main__":
    build()
