"""POST-only transient action. No account is created or modified."""

import import_declare_test  # noqa: F401
from splunk import admin

from netbox_ta.connection import check_connection


class TestConnectionHandler(admin.MConfigHandler):
    fields = ("account", "netbox_url", "password", "probe", "allow_http")

    def setup(self):
        for field in self.fields:
            self.supportedArgs.addOptArg(field)

    def handleCreate(self, confInfo):
        fields = {}
        for key in self.fields:
            values = self.callerArgs.data.get(key)
            fields[key] = (values[0] or "").strip() if values else ""
        fields["probe"] = fields["probe"] or "status"
        code, message = check_connection(self.getSessionKey(), **fields)
        item = confInfo["status"]
        item.append("http_status", str(code))
        item.append("message", message)


if __name__ == "__main__":
    admin.init(TestConnectionHandler, admin.CONTEXT_APP_ONLY)
