"""Static acceptance checks for the v0.5.3-alpha Web UI frontend."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from bs4 import BeautifulSoup


WEB_STATIC = Path(__file__).resolve().parents[1] / "src" / "kali_claw" / "web_static"


class WebV053FrontendTests(unittest.TestCase):
    """Verify the four new pages without requiring a browser or backend."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.index = (WEB_STATIC / "index.html").read_text(encoding="utf-8")
        cls.app = (WEB_STATIC / "app.js").read_text(encoding="utf-8")
        cls.i18n = (WEB_STATIC / "i18n.js").read_text(encoding="utf-8")

    def messages(self) -> dict[str, dict[str, str]]:
        match = re.search(
            r"const MESSAGES = (\{.*?\n\});\n  const SUPPORTED",
            self.i18n,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(match, "MESSAGES dictionary should be extractable")
        return json.loads(match.group(1))

    def test_existing_pages_and_four_new_pages_are_present(self) -> None:
        expected = [
            "dashboard",
            "project-overview",
            "stage-board",
            "scope",
            "policy",
            "asset-graph",
            "coverage",
            "coverage-tasks",
            "evidence",
            "evidence-detail",
            "artifact",
            "artifact-upload",
            "finding",
            "retests",
            "report",
            "report-download",
            "agent-run",
        ]
        index = BeautifulSoup(self.index, "html.parser")
        views = {
            element["id"].removeprefix("view-") for element in index.select(".app-view")
        }
        nav = [element["data-view"] for element in index.select(".nav-link")]
        self.assertEqual(views, set(expected))
        self.assertEqual(nav, expected)

    def test_new_api_contracts_are_encoded_and_project_ids_are_escaped(self) -> None:
        expected = (
            "/api/projects/${encodeURIComponent(projectId)}/policy",
            "/api/projects/${encodeURIComponent(projectId)}/retests",
            "/api/projects/${encodeURIComponent(projectId)}/reports/download",
            "/api/projects/${encodeURIComponent(projectId)}/artifacts",
        )
        for path in expected:
            with self.subTest(path=path):
                self.assertIn(path, self.app)

    def test_policy_page_uses_explicit_safe_fields_and_never_dumps_policy(self) -> None:
        required_fields = (
            "network_mode",
            "sandbox_mode",
            "policy.scope",
            "policy.allowlist",
            "policy.budget",
            "safety_boundaries",
        )
        for field in required_fields:
            with self.subTest(field=field):
                self.assertIn(field, self.app)
        self.assertNotIn("JSON.stringify(policy", self.app)
        for forbidden in ("api_key", "apiKey", "auth_env", "secret"):
            with self.subTest(field=forbidden):
                self.assertNotIn(forbidden, self.app)
        self.assertIn('id="view-policy"', self.index)
        self.assertIn('id="refresh-policy"', self.index)

    def test_retest_page_requires_real_finding_and_complete_result(self) -> None:
        self.assertIn("findingIdentity(finding) === findingId", self.app)
        self.assertIn("d.retestFindingRequired", self.app)
        self.assertIn("finding_id: findingId", self.app)
        self.assertIn('result_summary: formValue(form, "result_summary")', self.app)
        self.assertIn("raw_output: form.elements.raw_output.value", self.app)
        for verdict in ("remediated", "still-vulnerable", "not-verified"):
            with self.subTest(verdict=verdict):
                self.assertIn(f'value="{verdict}"', self.index)
        self.assertIn('id="retest-form"', self.index)
        self.assertIn('id="retest-table-body"', self.index)

    def test_high_risk_approval_is_enforced_for_new_forms(self) -> None:
        self.assertIn('qs("#artifact-upload-stage").value', self.app)
        self.assertIn('qs("#retest-stage").value', self.app)
        self.assertIn("uploadInput.required = uploadRequired", self.app)
        self.assertIn("retestInput.required = retestRequired", self.app)
        self.assertIn("d.highRiskApprovalRequired", self.app)
        for element_id in (
            "artifact-upload-approval-field",
            "retest-approval-field",
        ):
            with self.subTest(element_id=element_id):
                self.assertIn(f'id="{element_id}"', self.index)

    def test_artifact_upload_reads_local_file_as_base64_and_keeps_text_mode(
        self,
    ) -> None:
        self.assertIn("new FileReader()", self.app)
        self.assertIn("reader.readAsDataURL(file)", self.app)
        self.assertIn("content_base64: contentBase64", self.app)
        self.assertIn("content,\n", self.app)
        self.assertIn('id="artifact-upload-mode"', self.index)
        self.assertIn('value="file"', self.index)
        self.assertIn('value="text"', self.index)
        self.assertIn("MAX_UPLOAD_BYTES", self.app)
        self.assertNotIn("file.path", self.app)
        self.assertNotIn("webkitRelativePath", self.app)

    def test_report_download_uses_browser_download_and_not_filesystem_apis(
        self,
    ) -> None:
        self.assertIn("URL.createObjectURL(blob)", self.app)
        self.assertIn("link.download = reportDownloadFilename(response)", self.app)
        self.assertIn("link.click()", self.app)
        self.assertIn("URL.revokeObjectURL(objectUrl)", self.app)
        for forbidden in (
            "showSaveFilePicker",
            "FileSystemWritableFileStream",
            "createWritable",
            "writeText(",
        ):
            with self.subTest(api=forbidden):
                self.assertNotIn(forbidden, self.app + self.index)
        self.assertIn('id="view-report-download"', self.index)

    def test_download_filename_is_sanitized_from_content_disposition(self) -> None:
        self.assertIn("Content-Disposition", self.app)
        self.assertIn("safeDownloadFilename", self.app)
        self.assertIn('replace(/[^A-Za-z0-9._-]/g, "-")', self.app)
        self.assertIn("split(/[\\\\/]/).pop()", self.app)

    def test_all_new_static_copy_is_bilingual(self) -> None:
        messages = self.messages()
        index = BeautifulSoup(self.index, "html.parser")
        keys = set()
        for attribute in (
            "data-i18n",
            "data-i18n-placeholder",
            "data-i18n-aria-label",
            "data-i18n-title",
        ):
            for element in index.find_all(attrs={attribute: True}):
                keys.add(element[attribute])
        self.assertEqual(keys, keys & set(messages["zh-CN"]))
        self.assertEqual(keys, keys & set(messages["en-US"]))
        self.assertEqual(set(messages["zh-CN"]), set(messages["en-US"]))
        for key in (
            "s.policy",
            "s.artifact-upload",
            "s.remediation-retest",
            "s.report-download",
            "d.retestFindingRequired",
            "d.fileTooLarge",
            "d.downloadStarted",
        ):
            with self.subTest(key=key):
                self.assertIn(key, messages["zh-CN"])
                self.assertIn(key, messages["en-US"])

    def test_new_frontend_keeps_local_security_and_privacy_boundaries(self) -> None:
        combined = self.index + self.app + self.i18n
        for forbidden in (
            "localStorage",
            "sessionStorage",
            "document.cookie",
            "eval(",
            "new Function(",
            'src="http',
            'href="http',
        ):
            with self.subTest(token=forbidden):
                self.assertNotIn(forbidden, combined)
        self.assertIn('credentials: "same-origin"', self.app)
        self.assertIn("MAX_UPLOAD_BYTES = 2 * 1024 * 1024", self.app)


if __name__ == "__main__":
    unittest.main()
