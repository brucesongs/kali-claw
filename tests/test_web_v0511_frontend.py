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


class WebV0511FrontendTests(unittest.TestCase):
    def test_index_exposes_renewal_approval_and_signed_export_views(self):
        source = INDEX.read_text(encoding="utf-8")
        required_ids = {
            "authorization-renewal-request-table-body",
            "authorization-renewal-approval-result",
            "authorization-renewal-approval-form",
            "authorization-renewal-approved-by",
            "authorization-renewal-approval-note",
            "authorization-audit-hash-chain-status",
            "authorization-audit-signature-status",
            "authorization-audit-signature-algorithm",
            "authorization-audit-signed-at",
            "authorization-audit-event-count",
            "authorization-audit-checklist",
            "report-readonly-banner",
        }
        for identifier in required_ids:
            self.assertIn(f'id="{identifier}"', source)
        required_i18n_keys = {
            "s.pending-authorization-renewals",
            "s.authorization-audit-export-status",
            "s.hash-chain",
            "s.signature-status",
            "s.signature-algorithm",
            "s.signed-at",
            "s.verification-checklist",
            "s.report-readonly-mode",
            "s.report-readonly-detail",
        }
        for key in required_i18n_keys:
            self.assertIn(f'data-i18n="{key}"', source)
        self.assertEqual(source.count('id="authorization-renewal-table-body"'), 1)
        self.assertIn('<th data-i18n="s.audit-event"></th>', source)

    def test_app_renders_backend_renewal_approval_and_signed_export_state(self):
        source = APP.read_text(encoding="utf-8")
        required_tokens = {
            "API_AUTHORIZATION_RENEWAL_DECISION",
            "normalizeAuthorizationRenewalRequests",
            "renderAuthorizationRenewalRequests",
            "submitAuthorizationRenewalApproval",
            "normalizeAuthorizationAuditExport",
            "renderAuthorizationAuditExport",
            "loadAuthorizationAuditExport",
            "authorizationAuditMarkdown",
            "verification_checklist",
            "signature_valid",
            "signature_algorithm",
            "setReportReadonly",
            "report-readonly-mode",
            "authorizationReadonly",
        }
        for token in required_tokens:
            self.assertIn(token, source)
        self.assertIn("authorization/renew/${encodeURIComponent(decision)}", source)
        self.assertIn("API_AUTHORIZATION_RENEWAL_REQUESTS", source)
        self.assertIn("authorization/renewal-requests", source)
        self.assertIn("renewal_requests", source)
        self.assertIn("request.proposed_authorization", source)
        self.assertIn("request_id: requestId", source)
        self.assertIn("approved_by: reviewer", source)
        self.assertIn("rejected_by: reviewer", source)
        self.assertIn("audit_event_id", source)
        self.assertIn("boundary?.report_read_only === true", source)
        self.assertIn("state.status?.report_read_only === true", source)
        for form_id in ("agent-run-form", "retest-form", "artifact-form", "artifact-upload-form"):
            self.assertIn(f'"{form_id}"', source)
        self.assertNotIn('lifecycle.status === "expired"', source)
        self.assertNotIn("Date.now", source)
        self.assertNotIn("new Date().getTime", source)
        self.assertNotIn("performance.now", source)
        self.assertNotIn("innerHTML", source)
        self.assertNotIn("window.open", source)

    def test_frontend_does_not_use_browser_storage(self):
        source = APP.read_text(encoding="utf-8")
        for forbidden in ("localStorage", "sessionStorage", "document.cookie"):
            self.assertNotIn(forbidden, source)

    def test_bilingual_renewal_approval_and_signed_export_copy_has_parity(self):
        source = I18N.read_text(encoding="utf-8")
        required_keys = {
            "s.pending-authorization-renewals",
            "s.request-id",
            "s.requested-at",
            "s.approval-reviewer",
            "s.approval-note",
            "s.approval-reviewer",
            "s.approval-note",
            "s.approve",
            "s.reject",
            "s.report-readonly-mode",
            "s.report-readonly-detail",
            "s.authorization-audit-export-status",
            "s.hash-chain",
            "s.signature-status",
            "s.signature-algorithm",
            "s.signed-at",
            "s.event-count",
            "s.verification-checklist",
            "d.authorizationAuditEventRenewalRequested",
            "d.authorizationAuditEventRenewalApproved",
            "d.authorizationAuditEventRenewalRejected",
            "d.authorizationRenewalApproving",
            "d.authorizationRenewalApproved",
            "d.authorizationRenewalRejected",
            "d.authorizationRenewalApprovalFailed",
            "d.authorizationRenewalReviewerRequired",
            "d.noPendingAuthorizationRenewals",
            "d.authorizationAuditHashChainValid",
            "d.authorizationAuditHashChainInvalid",
            "d.authorizationAuditHashChainUnknown",
            "d.authorizationAuditSignatureValid",
            "d.authorizationAuditSignatureInvalid",
            "d.authorizationAuditSignatureUnknown",
            "d.authorizationAuditVerificationFailed",
            "d.authorizationAuditChecklistEmpty",
        }
        for key in required_keys:
            self.assertEqual(source.count(f'"{key}":'), 2, key)

    def test_styles_present_readonly_approval_and_export_controls(self):
        source = STYLES.read_text(encoding="utf-8")
        required_tokens = {
            ".report-readonly-banner",
            ".report-readonly-banner.is-hidden",
            ".report-readonly-mode #agent-run-form",
            ".report-readonly-mode #retest-form",
            ".report-readonly-mode #artifact-form",
            ".report-readonly-mode #artifact-upload-form",
            ".authorization-renewal-requests",
            ".authorization-renewal-approval-form",
            ".approval-button-group",
            ".authorization-audit-summary",
            ".authorization-audit-checklist",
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
