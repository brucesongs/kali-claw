import tempfile
import unittest
from http.client import HTTPConnection
from pathlib import Path

from kali_claw.web import WebServer


ROOT = Path(__file__).resolve().parents[1]
INDEX = ROOT / "src" / "kali_claw" / "web_static" / "index.html"
APP = ROOT / "src" / "kali_claw" / "web_static" / "app.js"
I18N = ROOT / "src" / "kali_claw" / "web_static" / "i18n.js"
STYLES = ROOT / "src" / "kali_claw" / "web_static" / "styles.css"


class WebV0510FrontendTests(unittest.TestCase):
    def test_index_exposes_renewal_export_and_boundary_views(self):
        source = INDEX.read_text(encoding="utf-8")
        required_ids = {
            "show-authorization-renewal",
            "authorization-renewal-form",
            "authorization-renewal-table-body",
            "authorization-renewal-result",
            "export-authorization-audit-json",
            "export-authorization-audit-markdown",
            "authorization-audit-export-result",
            "dashboard-authorization-report-boundary",
            "overview-authorization-report-boundary",
        }
        for identifier in required_ids:
            self.assertIn(f'id="{identifier}"', source)
        self.assertIn('data-i18n="s.renew-authorization"', source)
        self.assertIn('data-i18n="s.export-authorization-audit-json"', source)
        self.assertIn('data-i18n="s.export-authorization-audit-markdown"', source)
        self.assertNotIn('name="authorization_content"', source)

    def test_app_uses_backend_authorization_renewal_and_export(self):
        source = APP.read_text(encoding="utf-8")
        required_tokens = {
            "API_AUTHORIZATION_AUDIT_EXPORT",
            "API_AUTHORIZATION_RENEW",
            "normalizeAuthorizationRenewal",
            "renderAuthorizationRenewalComparison",
            "submitAuthorizationRenewal",
            "downloadAuthorizationAuditExport",
            "authorizationAuditMarkdown",
            "URL.createObjectURL",
            "Blob",
        }
        for token in required_tokens:
            self.assertIn(token, source)
        self.assertIn("authorization_report_boundary", source)
        self.assertIn("report_generation_allowed", source)
        self.assertIn("target_interaction_allowed", source)
        self.assertIn("authorization_content: authorizationContent", source)
        self.assertIn('lifecycle.status === "expired"', source)
        self.assertNotIn("Date.now", source)
        self.assertNotIn("new Date().getTime", source)
        self.assertNotIn("performance.now", source)
        self.assertNotIn("innerHTML", source)
        self.assertNotIn("window.open", source)

    def test_frontend_does_not_use_browser_storage(self):
        source = APP.read_text(encoding="utf-8")
        for forbidden in ("localStorage", "sessionStorage", "document.cookie"):
            self.assertNotIn(forbidden, source)

    def test_bilingual_authorization_renewal_copy_has_parity(self):
        source = I18N.read_text(encoding="utf-8")
        required_keys = {
            "s.renew-authorization",
            "s.authorization-renewal-start",
            "s.authorization-renewal-end",
            "s.authorization-renewal-emergency-contact",
            "s.submit-authorization-renewal",
            "s.authorization-renewal-comparison",
            "s.export-authorization-audit-json",
            "s.export-authorization-audit-markdown",
            "d.authorizationReportBoundaryExpired",
            "d.authorizationCurrent",
            "d.authorizationNew",
            "d.authorizationRenewalContactRequired",
            "d.authorizationRenewalSubmitting",
            "d.authorizationRenewalSubmitted",
            "d.authorizationRenewalFailed",
            "d.authorizationAuditExporting",
            "d.authorizationAuditExported",
            "d.authorizationAuditExportFailed",
        }
        for key in required_keys:
            self.assertEqual(source.count(f'"{key}":'), 2, key)

    def test_styles_hide_and_present_authorization_boundary_controls(self):
        source = STYLES.read_text(encoding="utf-8")
        required_tokens = {
            ".authorization-report-boundary",
            ".authorization-actions",
            ".authorization-audit-actions",
            ".authorization-renewal-form",
            ".authorization-renewal-comparison",
        }
        for token in required_tokens:
            self.assertIn(token, source)
        self.assertIn(".authorization-report-boundary.is-hidden", source)
        self.assertIn(".authorization-renewal-form.is-hidden", source)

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
            finally:
                server.stop()


if __name__ == "__main__":
    unittest.main()
