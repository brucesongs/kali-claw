import tempfile
import unittest
from http.client import HTTPConnection
from pathlib import Path

from kali_claw.web import WebServer


ROOT = Path(__file__).resolve().parents[1]
INDEX = ROOT / "src" / "kali_claw" / "web_static" / "index.html"
APP = ROOT / "src" / "kali_claw" / "web_static" / "app.js"
I18N = ROOT / "src" / "kali_claw" / "web_static" / "i18n.js"


class WebV059FrontendTests(unittest.TestCase):
    def test_index_exposes_authorization_lifecycle_and_audit_views(self):
        source = INDEX.read_text(encoding="utf-8")
        required_ids = {
            "dashboard-authorization-status",
            "dashboard-authorization-mode",
            "dashboard-authorization-warning",
            "overview-authorization-status",
            "overview-authorization-mode",
            "overview-authorization-warning",
            "overview-authorization-start",
            "overview-authorization-end",
            "overview-authorization-remaining",
            "authorization-audit-table-body",
        }
        for identifier in required_ids:
            self.assertIn(f'id="{identifier}"', source)
        self.assertIn('data-i18n="s.authorization-audit-log"', source)
        self.assertIn('data-i18n="s.authorization-audit-note"', source)

    def test_app_renders_backend_authorization_and_audit_data(self):
        source = APP.read_text(encoding="utf-8")
        required_tokens = {
            "API_AUTHORIZATION_AUDIT",
            "renderAuthorizationLifecycle",
            "renderAuthorizationAudit",
            "authorization_expiry_warning",
            "expiring-soon",
            "formatAuthorizationRemaining",
            "formatAuthorizationTime",
        }
        for token in required_tokens:
            self.assertIn(token, source)
        self.assertNotIn("innerHTML", source)

    def test_frontend_does_not_use_browser_storage(self):
        source = APP.read_text(encoding="utf-8")
        for forbidden in ("localStorage", "sessionStorage", "document.cookie"):
            self.assertNotIn(forbidden, source)

    def test_bilingual_authorization_audit_copy_has_parity(self):
        source = I18N.read_text(encoding="utf-8")
        required_keys = {
            "s.authorization-audit-log",
            "s.audit-event",
            "s.audit-time",
            "s.authorization-status",
            "s.authorization-mode",
            "s.authorization-warning",
            "s.remaining-seconds",
            "s.audit-source",
            "s.authorization-audit-note",
            "d.authorizationExpiringSoon",
            "d.authorizationExpiringSoonLabel",
            "d.authorizationAuditEventProjectCreated",
            "d.authorizationAuditEventStatusObserved",
            "d.noAuthorizationAuditRecords",
        }
        for key in required_keys:
            self.assertEqual(source.count(f'"{key}":'), 2, key)

    def test_local_static_resources_are_served_without_external_references(self):
        with tempfile.TemporaryDirectory() as temporary:
            server = WebServer(root=Path(temporary), host="127.0.0.1", port=0)
            url = server.start()
            port = int(url.rsplit(":", 1)[1])
            try:
                connection = HTTPConnection("127.0.0.1", port, timeout=8)
                connection.request("GET", "/")
                response = connection.getresponse()
                body = response.read().decode("utf-8")
                self.assertEqual(response.status, 200)
                self.assertIn('href="/static/styles.css"', body)
                self.assertIn('src="/static/app.js"', body)
                self.assertIn('src="/static/i18n.js"', body)
                self.assertIn("default-src 'self'", body)

                for path in ("/static/styles.css", "/static/app.js", "/static/i18n.js"):
                    connection = HTTPConnection("127.0.0.1", port, timeout=8)
                    connection.request("GET", path)
                    response = connection.getresponse()
                    response.read()
                    self.assertEqual(response.status, 200)
                    content_type = response.getheader("Content-Type").split(";")[0]
                    if path == "/static/styles.css":
                        self.assertEqual(content_type, "text/css")
                    else:
                        self.assertIn(content_type, {"application/javascript", "text/javascript"})
            finally:
                server.stop()


if __name__ == "__main__":
    unittest.main()
