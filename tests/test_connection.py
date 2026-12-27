"""Tests for the transient collector-side NetBox status request."""
import ssl
import unittest
from unittest.mock import patch
from urllib.error import URLError

import helpers  # Adds the app's bin directory.
from netbox_ta import connection
from netbox_ta.credentials import CredentialError


class ConnectionTests(unittest.TestCase):
    def setUp(self):
        handler = patch.object(connection, "status_request", return_value=(
            200, b'{"netbox-version":"4.5.2","hostname":"private"}'
        ))
        self.handler = handler
        self.request = handler.start()
        self.addCleanup(handler.stop)

    def test_rejects_missing_or_masked_v2_secret_before_sending(self):
        for token in ("nbt_onlykey", "nbt_key.", "nbt_key.<TOKEN>", "nbt_key.******", "nbt_key.abc..."):
            with self.subTest(token=token):
                code, msg = connection.check_status("https://lab.example", token)
                self.assertEqual(code, 0)
                self.assertIn("v2", msg)
                self.assertNotIn(token, msg)
        self.request.assert_not_called()

    def test_known_denials_are_identified_without_echoing_errors(self):
        import json
        for detail, expected in [
            ("Invalid v2 token", "v2 token"),
            ("Source IP 192.0.2.7 is not permitted to authenticate using this token.", "192.0.2.7"),
            ("Source IP 2001:db8::1 is not permitted to authenticate using this token.", "2001:db8::1"),
            ("Token expired", "expired"),
            ("Token disabled", "disabled"),
            ("User inactive", "inactive"),
            ("Authentication credentials were not provided.", "Authorization"),
            ("You do not have permission to perform this action.", "view permissions"),
            ("Invalid authorization header: secret-echo", "header"),
            ("Source IP secret-echo is not permitted to authenticate using this token.", "denied"),
        ]:
            with self.subTest(reason=detail):
                self.request.return_value = (403, json.dumps({"detail": detail, "token":"secret-echo"}).encode())
                code, msg = connection.check_status("http://netbox.example:8000", "nbt_key.dummy", allow_http=True)
                self.assertEqual(code, 403)
                self.assertIn(expected, msg)
                self.assertNotIn("secret-echo", msg)

    def test_real_http_error_path_keeps_only_the_authentication_reason(self):
        from io import BytesIO
        from urllib.error import HTTPError
        self.handler.stop()
        response = HTTPError("https://cmdb/api/status/", 403, "Forbidden", {},
                             BytesIO(b'{"detail":"Invalid v2 token","private":"secret"}'))
        with patch.object(connection.urllib.request, "build_opener") as build:
            build.return_value.open.side_effect = response
            code, msg = connection.check_status("https://cmdb", "nbt_key.dummy")
        self.assertEqual(code, 403)
        self.assertIn("v2 token", msg)
        self.assertNotIn("private", msg)

    def test_api_status_uses_collector_auth_and_subpath(self):
        code, message = connection.check_connection(
            "session", netbox_url="https://cmdb.example:8000/lab/api/",
            password="nbt_example.dummy",
        )
        self.assertEqual(code, 200)
        self.assertIn("4.5.2", message)
        self.assertNotIn("private", message)
        self.assertEqual(self.request.call_count, 1)
        url, headers = self.request.call_args.args
        self.assertEqual(url, "https://cmdb.example:8000/lab/api/status/")
        self.assertEqual(headers["Authorization"], "Bearer nbt_example.dummy")
        self.assertEqual(headers["Accept"], "application/json; indent=4")
        self.assertEqual(headers["Content-Type"], "application/json")

    def test_saved_account_uses_saved_url_and_legacy_token(self):
        with patch.object(connection, "load_account", return_value=("https://saved", "legacy")) as saved:
            connection.check_connection("session", account="lab")
        saved.assert_called_once_with("session", "lab")
        url, headers = self.request.call_args.args
        self.assertEqual(url, "https://saved/api/status/")
        self.assertEqual(headers["Authorization"], "Token legacy")

    def test_saved_token_cannot_be_sent_to_a_form_url(self):
        with patch.object(connection, "load_account") as saved:
            self.assertEqual(connection.check_connection("session", account="lab", netbox_url="https://other")[0], 0)
            saved.assert_not_called()
        self.request.assert_not_called()

    def test_invalid_account_is_not_leaked(self):
        with patch.object(connection, "load_account", side_effect=CredentialError("sensitive")):
            code, msg = connection.check_connection("session", account="missing")
        self.assertEqual(code, 0)
        self.assertNotIn("sensitive", msg)
        self.request.assert_not_called()

    def test_http_status_accepts_a_bearer_token_only_after_opt_in(self):
        code, message = connection.check_connection(
            "session", netbox_url="http://lab.example:8000", password="nbt_test.dummy", allow_http="1")
        self.assertEqual(code, 200)
        url, headers = self.request.call_args.args
        self.assertEqual(url, "http://lab.example:8000/api/status/")
        self.assertEqual(headers["Authorization"], "Bearer nbt_test.dummy")
        self.assertNotIn("No token", message)

    def test_connection_refused_explains_the_selected_tcp_port(self):
        self.request.side_effect = URLError(ConnectionRefusedError())
        for url, port in (("https://lab.example", 443), ("http://lab.example:8000", 8000)):
            code, message = connection.check_status(url, "demo", allow_http=True)
            self.assertEqual(code, 0)
            self.assertIn(str(port), message)

    def test_empty_devices_and_device_permission_denied(self):
        for response, text in [((200, b'{"results":[],"count":0}'), "No devices"), ((403, b"private"), "denied")]:
            self.request.return_value = response
            code, message = connection.check_status("https://lab.example", "demo", "devices")
            self.assertEqual(code, response[0])
            self.assertIn(text, message)
            self.assertNotIn("private", message)

    def test_plain_http_status_probe_is_anonymous(self):
        code, msg = connection.check_connection("session", netbox_url="http://lab.example:8000/api/status/")
        self.assertIn("No token", msg)
        self.assertEqual(code, 200)
        url, headers = self.request.call_args.args
        self.assertEqual(url, "http://lab.example:8000/api/status/")
        self.assertNotIn("Authorization", headers)
        self.request.return_value = (403, b"")
        self.assertIn("Anonymous", connection.check_status("http://lab.example", "")[1])

    def test_bad_urls_and_tokens_do_not_make_requests(self):
        for url in ("http://cmdb:8000", "https://u:p@cmdb", "https://cmdb?q=x",
                    "https://cmdb/#frag", "https://cmdb:99999", "https://"):
            with self.subTest(url=url):
                self.assertEqual(connection.check_status(url, "secret")[0], 0)
        self.assertEqual(connection.check_status("https://cmdb", "")[0], 0)
        self.request.assert_not_called()

    def test_status_errors_never_display_the_response_body(self):
        for code in (301, 401, 403, 404, 429, 500, 503):
            with self.subTest(status=code):
                self.request.return_value = (code, b"secret upstream error")
                actual, msg = connection.check_status("https://cmdb", "secret")
                self.assertEqual(actual, code)
                self.assertNotIn("secret", msg)
        for body in (b"<html>secret</html>", b"[]", b"{}", b'{"netbox-version":"<invalid>"}'):
            self.request.return_value = 200, body
            self.assertIn("JSON", connection.check_status("https://cmdb", "secret")[1])

    def test_connector_reports_tls_and_timeout_without_details(self):
        for reason, expected in [(ssl.SSLError("secret"), "TLS"), (TimeoutError("secret"), "time")]:
            self.request.side_effect = URLError(reason)
            code, message = connection.check_status("https://lab", "secret")
            self.assertEqual(code, 0)
            self.assertIn(expected, message)
            self.assertNotIn("secret", message)

    def test_read_only_request_is_bounded_and_redirects_are_refused(self):
        self.handler.stop()
        with patch.object(connection.urllib.request, "build_opener") as build:
            res = build.return_value.open.return_value.__enter__.return_value
            res.status, res.read.return_value = 200, b"{}"
            connection.status_request("https://lab/api/status/", {"Accept": "application/json"})
        self.assertIsNone(build.call_args.args[0].redirect_request(None))
        self.assertEqual(build.return_value.open.call_args.args[0].get_method(), "GET")
        self.assertEqual(build.return_value.open.call_args.kwargs["timeout"], 8)
        res.read.assert_called_once_with(connection.MAX_BODY + 1)
