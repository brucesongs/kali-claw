"""Static acceptance checks for the v0.5.7-alpha Web UI frontend."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from bs4 import BeautifulSoup


WEB_STATIC = Path(__file__).resolve().parents[1] / "src" / "kali_claw" / "web_static"


class WebV055FrontendTests(unittest.TestCase):
    """Verify asset graph, coverage, and untrusted evidence detail contracts."""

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

    def test_seventeen_pages_preserve_the_existing_workflow(self) -> None:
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

    def test_asset_graph_page_shows_nodes_edges_coverage_and_anchor_stats(self) -> None:
        index = BeautifulSoup(self.index, "html.parser")
        for element_id in (
            "asset-node-table-body",
            "asset-edge-table-body",
            "metric-asset-nodes",
            "metric-asset-edges",
            "metric-asset-coverage",
            "metric-asset-out-of-scope-anchors",
            "refresh-asset-graph",
        ):
            self.assertIsNotNone(index.find(attrs={"id": element_id}), element_id)
        for fragment in (
            "const API_ASSET_GRAPH",
            "/api/projects/${encodeURIComponent(projectId)}/assets/graph",
            "normalizeAssetGraph(await apiFetch(API_ASSET_GRAPH(state.selectedProjectId)))",
            "renderAssetGraph()",
            "coverage.anchoredOutOfScopeAssetIds.length",
            "node.parentId",
            "graph.edges.length",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.app)

    def test_coverage_page_shows_uncovered_endpoints_and_dimension_coverage(
        self,
    ) -> None:
        index = BeautifulSoup(self.index, "html.parser")
        for element_id in (
            "coverage-untested-table-body",
            "coverage-dimension-table-body",
            "coverage-suggestions",
            "metric-coverage-percent",
            "metric-coverage-denominator",
            "metric-coverage-numerator",
            "metric-coverage-untested",
            "refresh-coverage",
        ):
            self.assertIsNotNone(index.find(attrs={"id": element_id}), element_id)
        for fragment in (
            "const API_COVERAGE",
            "/api/projects/${encodeURIComponent(projectId)}/assets/coverage",
            "normalizeAssetCoverage(await apiFetch(API_COVERAGE(state.selectedProjectId)))",
            "coverage.untestedEndpoints",
            "assetType",
            "anchored.length / inScope.length",
            "const anchored = inScope.filter((node) => node.anchors.length > 0);",
            "d.coverageSuggestionTestEndpoint",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.app)

    def test_evidence_detail_uses_a_framed_untrusted_output_element(self) -> None:
        index = BeautifulSoup(self.index, "html.parser")
        output = index.find("pre", attrs={"id": "evidence-detail-output"})
        nonce = index.find("code", attrs={"id": "evidence-detail-nonce"})
        form = index.find("form", attrs={"id": "evidence-detail-form"})
        self.assertIsNotNone(output)
        self.assertIsNotNone(nonce)
        self.assertIsNotNone(form)
        self.assertIn("untrusted-output", output.get("class", []))
        expected_path = (
            "/api/projects/${encodeURIComponent(projectId)}/evidence/"
            "${encodeURIComponent(evidenceId)}"
        )
        self.assertIn(expected_path, self.app)
        self.assertIn("const API_EVIDENCE_DETAIL", self.app)
        self.assertIn(
            "normalizeEvidenceDetail(\n        await apiFetch(API_EVIDENCE_DETAIL(state.selectedProjectId, identifier)),\n      )",
            self.app,
        )
        self.assertIn("output.textContent = detail.framedOutput", self.app)
        self.assertIn("nonce.textContent = detail.boundaryNonce", self.app)
        self.assertIn('detail.integrity === "verified"', self.app)
        for forbidden in (
            "innerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function(",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.app)

    def test_asset_anchor_form_binds_asset_to_evidence_or_finding(self) -> None:
        index = BeautifulSoup(self.index, "html.parser")
        form = index.find("form", attrs={"id": "asset-anchor-form"})
        self.assertIsNotNone(form)
        names = {element.get("name") for element in form.find_all(["input", "select"])}
        record_input = index.find("input", attrs={"id": "asset-anchor-record-id"})
        self.assertEqual(record_input.get("list"), "asset-anchor-record-options")
        self.assertIsNotNone(
            index.find("datalist", attrs={"id": "asset-anchor-record-options"})
        )
        self.assertIn("asset_id", names)
        self.assertIn("record_type", names)
        self.assertIn("record_id", names)
        self.assertIn("note", names)
        expected_path = "/api/projects/${encodeURIComponent(projectId)}/assets/anchor"
        self.assertIn(expected_path, self.app)
        self.assertIn("const API_ASSET_ANCHORS", self.app)
        for fragment in (
            "asset_id: assetId",
            "record_type: recordType",
            "record_id: recordId",
            'if (recordType === "evidence") payload.evidence_id = recordId;',
            "else payload.finding_id = recordId;",
            "populateAssetAnchorRecordIds()",
            "await Promise.all([loadAssetGraph(), loadCoverage()])",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.app)

    def test_new_copy_is_bilingual_and_uses_no_browser_storage(self) -> None:
        messages = self.messages()
        self.assertEqual(set(messages), {"zh-CN", "en-US"})
        self.assertEqual(set(messages["zh-CN"]), set(messages["en-US"]))
        required_keys = {
            "s.asset-graph",
            "s.coverage",
            "s.evidence-detail",
            "s.untrusted-raw-output",
            "d.noAssetGraph",
            "d.coverageSuggestionTestEndpoint",
            "d.evidenceDetailNotLoaded",
            "d.assetAnchorCreated",
        }
        self.assertTrue(required_keys <= set(messages["zh-CN"]))
        self.assertTrue(required_keys <= set(messages["en-US"]))
        index = BeautifulSoup(self.index, "html.parser")
        static_keys = set()
        for element in index.find_all(attrs={"data-i18n": True}):
            static_keys.add(element["data-i18n"])
        for element in index.find_all(attrs={"data-i18n-placeholder": True}):
            static_keys.add(element["data-i18n-placeholder"])
        self.assertEqual(static_keys, static_keys & set(messages["zh-CN"]))
        self.assertEqual(static_keys, static_keys & set(messages["en-US"]))
        combined = self.index + self.i18n + self.app
        for forbidden in (
            "localStorage",
            "sessionStorage",
            "document.cookie",
            "showOpenFilePicker",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, combined)


if __name__ == "__main__":
    unittest.main()
