"""Static acceptance checks for the v0.5.4-alpha Web UI frontend."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from bs4 import BeautifulSoup


WEB_STATIC = Path(__file__).resolve().parents[1] / "src" / "kali_claw" / "web_static"


class WebV054FrontendTests(unittest.TestCase):
    """Verify batch upload and complete report download without a live backend."""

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

    def test_existing_pages_are_preserved(self) -> None:
        expected = [
            "dashboard",
            "project-overview",
            "stage-board",
            "scope",
            "asset-graph",
            "coverage",
            "coverage-tasks",
            "policy",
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

    def test_batch_upload_contract_is_encoded(self) -> None:
        expected = "/api/projects/${encodeURIComponent(projectId)}/artifacts/batch"
        self.assertIn(expected, self.app)
        self.assertIn("const API_ARTIFACT_BATCH", self.app)
        self.assertEqual(
            len(
                re.findall(r"API_ARTIFACT_BATCH\(state\.selectedProjectId\)", self.app)
            ),
            1,
        )

    def test_file_input_supports_multiple_files_and_sequential_reads(self) -> None:
        index = BeautifulSoup(self.index, "html.parser")
        file_input = index.find("input", attrs={"id": "artifact-upload-file"})
        self.assertIsNotNone(file_input)
        self.assertIsNotNone(file_input.get("multiple"))
        self.assertIn("showSelectedFiles(event.currentTarget.files)", self.app)
        self.assertIn("new FileReader()", self.app)
        self.assertIn("reader.readAsDataURL(file)", self.app)
        self.assertIn("await readFileAsBase64(file);", self.app)
        self.assertIn(
            "for (let index = 0; index < uploadFiles.length; index += 1)", self.app
        )

    def test_batch_payload_contains_one_item_per_file(self) -> None:
        required = (
            "filename: file.name",
            "destination: destinations[index]",
            "content_base64: contentBase64",
            "const artifacts = [];",
            "artifacts.push({",
            "payload = {\n          stage,\n          artifacts,\n          human_approval: approval || undefined,\n        };",
        )
        for fragment in required:
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.app)
        self.assertIn("selectedBatchDestinations()", self.app)
        self.assertIn("new Set(destinations).size !== destinations.length", self.app)

    def test_batch_results_show_file_level_path_hash_and_evidence(self) -> None:
        index = BeautifulSoup(self.index, "html.parser")
        result_table = index.find(
            "tbody", attrs={"id": "artifact-upload-result-table-body"}
        )
        file_table = index.find(
            "tbody", attrs={"id": "artifact-upload-file-table-body"}
        )
        self.assertIsNotNone(result_table)
        self.assertIsNotNone(file_table)
        for fragment in (
            "renderBatchResults(batchResults)",
            "normalizeBatchResults(response)",
            "result.filename",
            "result.artifactPath",
            "result.sha256",
            "result.evidenceId",
            "d.batchUploadSummary",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.app)
        self.assertIn("safeProjectPath(record?.artifact_path", self.app)
        self.assertIn(r"/^(?:[A-Za-z]:)?[\\/]/", self.app)
        self.assertIn('typeof record.success === "boolean"', self.app)
        self.assertIn('record.status === "failed"', self.app)
        self.assertIn('id="artifact-upload-result-table-body"', self.index)
        self.assertIn("updateArtifactUploadMode(false)", self.app)

    def test_report_listing_and_download_contracts_are_encoded(self) -> None:
        expected = (
            "/api/projects/${encodeURIComponent(projectId)}/reports",
            "/api/projects/${encodeURIComponent(projectId)}/reports/download",
            "/api/projects/${encodeURIComponent(projectId)}/reports/${encodeURIComponent(filename)}",
        )
        for path in expected:
            with self.subTest(path=path):
                self.assertIn(path, self.app)
        self.assertIn("const API_REPORTS", self.app)
        self.assertIn("const API_REPORTS_DOWNLOAD", self.app)
        self.assertIn("const API_REPORT_FILE", self.app)
        self.assertIn(
            "normalizeReportFiles(await apiFetch(API_REPORTS(state.selectedProjectId)))",
            self.app,
        )
        self.assertIn(r"rawFilename.split(/[\\/]/).pop()", self.app)
        self.assertIn("downloadReportFile(report.filename)", self.app)
        self.assertNotIn("const API_REPORT_DOWNLOAD", self.app)

    def test_report_download_page_lists_files_and_offers_zip(self) -> None:
        index = BeautifulSoup(self.index, "html.parser")
        table = index.find("tbody", attrs={"id": "report-list-table-body"})
        refresh = index.find("button", attrs={"id": "refresh-reports"})
        archive = index.find("button", attrs={"id": "download-report"})
        self.assertIsNotNone(table)
        self.assertIsNotNone(refresh)
        self.assertIsNotNone(archive)
        self.assertIn(
            'loadReports().catch((error) => message("error", error.message))', self.app
        )
        self.assertIn("renderReports()", self.app)
        self.assertIn("URL.createObjectURL(blob)", self.app)
        self.assertIn("link.click()", self.app)
        self.assertIn("URL.revokeObjectURL(objectUrl)", self.app)

    def test_report_filenames_are_sanitized_before_requests(self) -> None:
        self.assertIn('safeDownloadFilename(filename, "")', self.app)
        self.assertIn(
            "API_REPORT_FILE(state.selectedProjectId, safeFilename)", self.app
        )
        self.assertIn("link.download = safeFilename", self.app)
        self.assertIn('replace(/[^A-Za-z0-9._-]/g, "-")', self.app)

    def test_all_new_copy_is_bilingual_and_dictionaries_have_parity(self) -> None:
        messages = self.messages()
        self.assertEqual(set(messages), {"zh-CN", "en-US"})
        self.assertEqual(set(messages["zh-CN"]), set(messages["en-US"]))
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
        required = (
            "s.select-local-files",
            "s.upload-artifact-batch",
            "s.artifact-path",
            "s.refresh-report-list",
            "s.download-report-zip",
            "s.no-report-files",
            "d.filesSelected",
            "d.someFilesInvalid",
            "d.batchUploadSummary",
            "d.invalidReportFilename",
        )
        for key in required:
            with self.subTest(key=key):
                self.assertIn(key, messages["zh-CN"])
                self.assertIn(key, messages["en-US"])

    def test_frontend_keeps_local_security_and_privacy_boundaries(self) -> None:
        combined = self.index + self.app + self.i18n
        forbidden = (
            "localStorage",
            "sessionStorage",
            "document.cookie",
            "showSaveFilePicker",
            "FileSystemWritableFileStream",
            "createWritable",
            "writeText(",
            "file.path",
            "webkitRelativePath",
            "/Users/",
            "/private/tmp",
        )
        for token in forbidden:
            with self.subTest(token=token):
                self.assertNotIn(token, combined)
        self.assertIn('credentials: "same-origin"', self.app)
        self.assertIn("MAX_UPLOAD_BYTES = 2 * 1024 * 1024", self.app)
        self.assertIn("file.size > MAX_UPLOAD_BYTES", self.app)


if __name__ == "__main__":
    unittest.main()
