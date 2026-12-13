"""Static tests for the v0.5.2-alpha Web UI frontend."""

from __future__ import annotations

import unittest
from pathlib import Path
from bs4 import BeautifulSoup


ROOT = Path(__file__).resolve().parents[1]
WEB_STATIC = ROOT / "src" / "kali_claw" / "web_static"


class WebFrontendStaticTests(unittest.TestCase):
    def setUp(self) -> None:
        self.index = (WEB_STATIC / "index.html").read_text(encoding="utf-8")
        self.app = (WEB_STATIC / "app.js").read_text(encoding="utf-8")
        self.i18n = (WEB_STATIC / "i18n.js").read_text(encoding="utf-8")
        self.markdown = (WEB_STATIC / "markdown.js").read_text(encoding="utf-8")
        self.styles = (WEB_STATIC / "styles.css").read_text(encoding="utf-8")

    def test_required_static_files_exist(self) -> None:
        for name in ("index.html", "styles.css", "app.js", "i18n.js", "markdown.js"):
            with self.subTest(name=name):
                self.assertTrue((WEB_STATIC / name).is_file())

    def test_index_has_required_pages_and_local_assets(self) -> None:
        required_pages = (
            "s.dashboard",
            "s.project-overview",
            "s.stage-board",
            "s.scope",
            "s.evidence",
            "s.artifact",
            "s.finding",
            "s.report",
            "s.agent-run",
        )
        for page in required_pages:
            with self.subTest(page=page):
                self.assertIn(f'data-i18n="{page}"', self.index)
        self.assertIn('href="/static/styles.css"', self.index)
        self.assertIn('src="/static/markdown.js"', self.index)
        self.assertIn('src="/static/i18n.js"', self.index)
        self.assertIn('src="/static/app.js"', self.index)
        self.assertNotIn('src="http', self.index)
        self.assertNotIn('href="http', self.index)

    def test_frontend_uses_native_html_css_javascript(self) -> None:
        for forbidden in ("react", "reactdom", "vite", "npm", "node_modules"):
            with self.subTest(token=forbidden):
                self.assertNotIn(forbidden, self.index.lower())
        self.assertIn("<script", self.index)
        self.assertNotIn("onclick=", self.index.lower())

    def test_api_contract_paths_and_csrf_header_are_present(self) -> None:
        expected = (
            '"/api/projects"',
            '"/api/session"',
            "/api/projects/${encodeURIComponent(projectId)}",
            "/api/projects/${encodeURIComponent(projectId)}/status",
            "/api/projects/${encodeURIComponent(projectId)}/scope-check",
            "/api/projects/${encodeURIComponent(projectId)}/evidence",
            "/api/projects/${encodeURIComponent(projectId)}/artifacts",
            "/api/projects/${encodeURIComponent(projectId)}/findings",
            "/api/projects/${encodeURIComponent(projectId)}/report",
            "/api/projects/${encodeURIComponent(projectId)}/runs",
            "/api/jobs/${encodeURIComponent(jobId)}",
            '"X-CSRF-Token"',
        )
        for path in expected:
            with self.subTest(path=path):
                self.assertIn(path, self.app)

    def test_post_requests_use_same_origin_and_csrf(self) -> None:
        self.assertIn('credentials: "same-origin"', self.app)
        self.assertIn("await refreshSession()", self.app)
        self.assertIn('headers["X-CSRF-Token"] = state.csrfToken', self.app)

    def test_high_risk_stages_require_approval(self) -> None:
        self.assertIn('new Set(["exploitation", "post-exploitation"])', self.app)
        self.assertIn("artifactInput.required = artifactRequired", self.app)
        self.assertIn("runInput.required = runRequired", self.app)
        self.assertIn('t("d.highRiskApprovalRequired")', self.app)
        self.assertIn('data-i18n="s.human-approval-reference"', self.index)

    def test_markdown_is_escaped_before_rendering(self) -> None:
        self.assertIn("function escapeHtml(", self.markdown)
        self.assertIn("var escaped = escapeHtml(markdown)", self.markdown)
        self.assertIn("var generated = markdownToHtml(escaped)", self.markdown)
        self.assertIn(
            "replaceChildren(...documentFragment.body.childNodes)", self.markdown
        )
        self.assertNotIn("innerHTML", self.markdown)
        self.assertNotIn("document.write", self.markdown)

    def test_frontend_avoids_sensitive_storage_and_dynamic_code(self) -> None:
        combined = self.index + self.app + self.i18n + self.markdown
        for forbidden in ("localStorage", "sessionStorage", "eval(", "new Function("):
            with self.subTest(token=forbidden):
                self.assertNotIn(forbidden, combined)

    def test_version_and_responsive_layout_are_declared(self) -> None:
        self.assertIn('data-i18n="s.kali-claw-v0-5-2-alpha"', self.index)
        self.assertIn("v0.5.2-alpha", self.i18n)
        self.assertIn("color-scheme: dark", self.styles)
        self.assertIn("@media (max-width: 900px)", self.styles)
        self.assertIn("@media (prefers-reduced-motion: reduce)", self.styles)

    def test_csp_and_referrer_policy_are_present(self) -> None:
        index = BeautifulSoup(self.index, "html.parser")
        referrer = index.find("meta", attrs={"name": "referrer"})
        self.assertIsNotNone(referrer)
        self.assertEqual(referrer.get("content"), "no-referrer")
        self.assertIsNotNone(
            index.find("meta", attrs={"http-equiv": "Content-Security-Policy"})
        )
        self.assertIn("script-src 'self'", self.index)
        self.assertIn("connect-src 'self'", self.index)


if __name__ == "__main__":
    unittest.main()
