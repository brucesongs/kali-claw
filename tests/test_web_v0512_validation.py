import ast
import importlib.util
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verify_web_v0512.py"


class WebV0512ValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = importlib.util.spec_from_file_location(
            "verify_web_v0512", SCRIPT
        )
        cls.module = importlib.util.module_from_spec(cls.spec)
        sys.modules[cls.spec.name] = cls.module
        cls.spec.loader.exec_module(cls.module)

    def test_version_constants_are_v0512(self):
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
            "Web v0.5.12-alpha approval identity, offline verification, and read-only delivery acceptance: ",
            source,
        )

    def test_script_uses_standard_library_and_project_modules(self):
        tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".", 1)[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".", 1)[0])
        allowed = {
            "__future__",
            "contextlib",
            "getpass",
            "io",
            "json",
            "sys",
            "tempfile",
            "zipfile",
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
            "frontend does not use browser storage or client-side authorization time",
            "frontend exposes approval identity and read-only delivery controls",
            "frontend calls backend identity and delivery APIs",
            "frontend disables approval until backend identity is valid",
            "bilingual approval identity and delivery copy has parity",
            "authorized project can be created",
            "approval identity is bound to the effective local system user",
            "approval identity exposes non-secret key metadata only",
            "wrong approval identity is rejected without changing authorization",
            "effective local user approval is bound into the renewal record",
            "signed authorization audit export is available",
            "JSON audit export verifies offline",
            "Markdown audit envelope verifies offline",
            "CLI offline audit verification succeeds",
            "tampered audit export fails closed offline",
            "valid authorization generates an existing report",
            "expired authorization enters report read-only delivery mode",
            "read-only delivery package summary is backend-derived",
            "CLI exports a read-only delivery package",
            "delivery package contains manifest, audit, evidence index, and reports",
            "delivery package excludes the signing key and raw tool outputs",
            "CLI verifies the read-only delivery package offline",
            "delivery verification validates manifest, audit, and report hashes",
            "read-only delivery package is privacy-safe",
            "tampered read-only delivery package fails closed",
        }
        for name in required_names:
            self.assertIn(f'"{name}"', source)

    def test_verifier_does_not_use_browser_storage(self):
        app = (ROOT / "src" / "kali_claw" / "web_static" / "app.js").read_text(
            encoding="utf-8"
        )
        for forbidden in (
            "localStorage",
            "sessionStorage",
            "document.cookie",
            "Date.now",
            "new Date().getTime",
            "performance.now",
        ):
            self.assertNotIn(forbidden, app)


if __name__ == "__main__":
    unittest.main()
