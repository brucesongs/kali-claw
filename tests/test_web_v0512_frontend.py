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


class WebV0512FrontendTests(unittest.TestCase):
    def test_index_exposes_approval_identity_guide_and_delivery_package_views(self):
        source = INDEX.read_text(encoding="utf-8")
        required_ids = {
            "authorization-approval-identity-name",
            "authorization-approval-key-id",
            "authorization-approval-key-fingerprint",
            "authorization-approval-key-algorithm",
            "authorization-approval-identity-status",
            "export-authorization-audit-verification-guide",
            "read-only-delivery-package-status",
            "read-only-delivery-package-hash-status",
            "read-only-delivery-package-signature-status",
            "read-only-delivery-package-signature-algorithm",
            "read-only-delivery-package-signed-at",
            "read-only-delivery-package-file-count",
            "read-only-delivery-package-file-table-body",
            "read-only-delivery-package-result",
            "refresh-read-only-delivery-package",
            "export-read-only-delivery-package",
        }
        for identifier in required_ids:
            self.assertIn(f'id="{identifier}"', source)
        required_i18n_keys = {
            "s.approval-identity-binding",
            "s.approval-identity",
            "s.approval-key-id",
            "s.approval-key-fingerprint",
            "s.approval-key-algorithm",
            "s.approval-identity-status",
            "s.approval-identity-note",
            "s.export-authorization-audit-verification-guide",
            "s.read-only-delivery-package",
            "s.read-only-delivery-package-note",
            "s.refresh-read-only-delivery-package",
            "s.export-read-only-delivery-package",
            "s.package-file-count",
            "s.package-hash",
            "s.package-signature",
        }
        for key in required_i18n_keys:
            self.assertIn(f'data-i18n="{key}"', source)

    def test_app_binds_approval_identity_and_exports_offline_verification_and_package(self):
        source = APP.read_text(encoding="utf-8")
        required_tokens = {
            "API_AUTHORIZATION_APPROVAL_IDENTITY",
            "API_READ_ONLY_DELIVERY_PACKAGE",
            "API_READ_ONLY_DELIVERY_PACKAGE_DOWNLOAD",
            "normalizeAuthorizationApprovalIdentity",
            "renderAuthorizationApprovalIdentity",
            "loadAuthorizationApprovalIdentity",
            "authorizationApprovalIdentityValid",
            "authorizationAuditVerificationGuideMarkdown",
            "downloadAuthorizationAuditVerificationGuide",
            "normalizeReadOnlyDeliveryPackage",
            "renderReadOnlyDeliveryPackage",
            "loadReadOnlyDeliveryPackage",
            "downloadReadOnlyDeliveryPackage",
            "readOnlyDeliveryPackageDownloadFilename",
        }
        for token in required_tokens:
            self.assertIn(token, source)
        self.assertIn("authorization/approval-identity", source)
        self.assertIn("reports/read-only-package", source)
        self.assertIn("reports/read-only-package/download", source)
        self.assertIn("state.status?.authorization_approval_identity", source)
        self.assertIn("state.project?.authorization_approval_identity", source)
        self.assertIn('request.status !== "pending" || !state.authorizationApprovalIdentityValid', source)
        self.assertIn("d.authorizationApprovalIdentityRequired", source)
        self.assertIn("readOnlyPackageButton.disabled = false", source)

    def test_frontend_does_not_use_browser_storage_or_client_time(self):
        source = APP.read_text(encoding="utf-8")
        for forbidden in (
            "localStorage",
            "sessionStorage",
            "document.cookie",
            "Date.now",
            "new Date().getTime",
            "performance.now",
            "innerHTML",
            "window.open",
        ):
            self.assertNotIn(forbidden, source)

    def test_bilingual_approval_identity_guide_and_package_copy_has_parity(self):
        source = I18N.read_text(encoding="utf-8")
        required_keys = {
            "s.approval-identity-binding",
            "s.approval-identity",
            "s.approval-key-id",
            "s.approval-key-fingerprint",
            "s.approval-key-algorithm",
            "s.approval-identity-status",
            "s.approval-identity-note",
            "s.export-authorization-audit-verification-guide",
            "s.read-only-delivery-package",
            "s.read-only-delivery-package-note",
            "s.refresh-read-only-delivery-package",
            "s.export-read-only-delivery-package",
            "s.package-file-count",
            "s.package-hash",
            "s.package-signature",
            "s.no-read-only-delivery-package-files",
            "s.no-read-only-delivery-package-result",
            "d.authorizationApprovalIdentityBound",
            "d.authorizationApprovalIdentityInvalid",
            "d.authorizationApprovalIdentityUnknown",
            "d.authorizationApprovalIdentityRequired",
            "d.authorizationAuditGuideExporting",
            "d.authorizationAuditGuideExported",
            "d.authorizationAuditGuideExportFailed",
            "d.authorizationAuditGuideEmpty",
            "d.readOnlyDeliveryPackageReady",
            "d.readOnlyDeliveryPackageEmpty",
            "d.readOnlyDeliveryPackageUnavailable",
            "d.readOnlyDeliveryPackageNoFiles",
            "d.readOnlyDeliveryPackageExporting",
            "d.readOnlyDeliveryPackageExported",
            "d.readOnlyDeliveryPackageExportedLabel",
            "d.readOnlyDeliveryPackageExportFailed",
        }
        for key in required_keys:
            self.assertEqual(source.count(f'"{key}":'), 2, key)

    def test_styles_present_approval_identity_and_delivery_package_panels(self):
        source = STYLES.read_text(encoding="utf-8")
        required_tokens = {
            ".authorization-approval-identity",
            ".authorization-approval-identity-grid",
            ".read-only-delivery-package",
            ".read-only-delivery-package-summary",
        }
        for token in required_tokens:
            self.assertIn(token, source)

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
