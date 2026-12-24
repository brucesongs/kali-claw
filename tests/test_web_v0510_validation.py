import ast
import importlib.util
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verify_web_v0510.py"


class WebV0510ValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = importlib.util.spec_from_file_location(
            "verify_web_v0510", SCRIPT
        )
        cls.module = importlib.util.module_from_spec(cls.spec)
        sys.modules[cls.spec.name] = cls.module
        cls.spec.loader.exec_module(cls.module)

    def test_version_constants_track_current_release(self):
        self.assertEqual(self.module.EXPECTED_PACKAGE_VERSION, "0.5.12a1")
        self.assertEqual(self.module.EXPECTED_DISPLAY_VERSION, "v0.5.12-alpha")

    def test_script_is_loopback_only_and_does_not_sleep(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertEqual(self.module.HOST, "127.0.0.1")
        self.assertNotIn("sleep(", source)
        self.assertNotIn("0.0.0.0", source)
        self.assertNotIn("requests.", source)
        self.assertNotIn("urllib.request", source)

    def test_acceptance_fails_closed_when_any_check_fails(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertIn("return 0 if passed == total else 1", source)
        self.assertIn(
            "Web v0.5.12-alpha authorization renewal acceptance: ", source
        )

    def test_script_uses_standard_library_and_project_web_server(self):
        tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".", 1)[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".", 1)[0])
        allowed = {
            "__future__",
            "getpass",
            "json",
            "sys",
            "tempfile",
            "dataclasses",
            "datetime",
            "http",
            "html",
            "pathlib",
            "typing",
            "kali_claw",
        }
        self.assertTrue(imported.issubset(allowed), imported - allowed)

    def test_required_check_names_exist(self):
        source = SCRIPT.read_text(encoding="utf-8")
        required_names = {
            "package version",
            "web display version",
            "loopback health and version",
            "frontend exposes local static resources",
            "frontend does not use browser storage",
            "frontend exposes authorization renewal controls",
            "frontend renewal does not require pasted authorization text",
            "frontend calls backend renewal and audit export",
            "frontend renders report boundary from backend state",
            "bilingual authorization renewal copy has parity",
            "authorized project can be created",
            "active authorization remains valid",
            "authorization renewal request is pending approval",
            "authorization renewal response is privacy-safe",
            "authorization renewal approval succeeds",
            "renewed authorization is active",
            "authorization audit export requires a session",
            "authorization audit export is hash-chain valid",
            "authorization audit export preserves renewal event",
            "authorization audit export is privacy-safe",
            "expired authorization blocks target interaction",
            "expired authorization keeps report boundary explicit",
        }
        for name in required_names:
            self.assertIn(f'"{name}"', source)

    def test_verifier_does_not_use_browser_storage(self):
        app = (ROOT / "src" / "kali_claw" / "web_static" / "app.js").read_text(
            encoding="utf-8"
        )
        for forbidden in ("localStorage", "sessionStorage", "document.cookie"):
            self.assertNotIn(forbidden, app)


if __name__ == "__main__":
    unittest.main()
