import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
HTML = ROOT / "src" / "kali_claw" / "web_static" / "index.html"
APP = ROOT / "src" / "kali_claw" / "web_static" / "app.js"
CSS = ROOT / "src" / "kali_claw" / "web_static" / "styles.css"


class WebV057FrontendTests(unittest.TestCase):
    """Static checks for the v0.5.7-alpha humanized Web UI."""

    @classmethod
    def setUpClass(cls):
        cls.html = HTML.read_text(encoding="utf-8")
        cls.app = APP.read_text(encoding="utf-8")
        cls.css = CSS.read_text(encoding="utf-8")

    def test_sidebar_navigation_is_grouped(self):
        self.assertIn('class="app-nav"', self.html)
        self.assertIn('class="nav-group"', self.html)
        self.assertIn('class="nav-group-title"', self.html)
        self.assertIn('data-i18n="s.nav-overview"', self.html)
        self.assertIn('data-i18n="s.nav-scope"', self.html)
        self.assertIn('data-i18n="s.nav-assets"', self.html)
        self.assertIn('data-i18n="s.nav-evidence"', self.html)
        self.assertIn('data-i18n="s.nav-report"', self.html)
        self.assertIn('data-i18n="s.nav-execution"', self.html)

    def test_authorization_document_field_is_removed(self):
        self.assertNotIn('name="authorization_content"', self.html)
        self.assertNotIn("s.authorization-document-content", self.html)
        self.assertNotIn("s.paste-the-signed-authorization-document-text", self.html)
        self.assertIn(
            "s.local-authorization-will-be-generated-automatically", self.html
        )

    def test_project_creation_generates_local_authorization_record(self):
        self.assertIn("const authorizationContent", self.app)
        self.assertIn('"Local authorization record"', self.app)
        self.assertIn("authorization_content: authorizationContent", self.app)
        self.assertNotIn("form.elements.authorization_content.value", self.app)

    def test_security_palette_and_sidebar_layout_are_applied(self):
        self.assertIn("--accent: #34d399", self.css)
        self.assertIn("--info: #38bdf8", self.css)
        self.assertIn("--warning: #fbbf24", self.css)
        self.assertIn("grid-template-columns: 286px minmax(0, 1fr)", self.css)
        self.assertIn("flex-direction: column", self.css)
        self.assertIn(".nav-group", self.css)
        self.assertIn(".nav-group-title", self.css)

    def test_ui_remains_local_and_text_safe(self):
        self.assertIn('src="/static/app.js"', self.html)
        self.assertIn('src="/static/i18n.js"', self.html)
        self.assertNotIn("localStorage", self.app)
        self.assertNotIn("sessionStorage", self.app)


if __name__ == "__main__":
    unittest.main()
