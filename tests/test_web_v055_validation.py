import importlib.util
import os
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
WEB_SCRIPT = ROOT / "scripts" / "verify_web_v055.py"


def _environment() -> dict[str, str]:
    environment = os.environ.copy()
    existing = environment.get("PYTHONPATH")
    environment["PYTHONPATH"] = (
        str(ROOT / "src") if not existing else f"{ROOT / 'src'}{os.pathsep}{existing}"
    )
    return environment


def _load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, WEB_SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class VerifyWebV055Tests(unittest.TestCase):
    def test_result_output_is_consistent_and_fail_closed(self):
        completed = subprocess.run(
            [sys.executable, str(WEB_SCRIPT)],
            cwd=ROOT,
            env=_environment(),
            capture_output=True,
            text=True,
            timeout=30,
        )

        self.assertIn("Web v0.5.7 baseline acceptance: ", completed.stdout)
        self.assertRegex(completed.stdout, r"Checks: \d+/48 passed")
        if completed.returncode == 0:
            self.assertIn("Web v0.5.7 baseline acceptance: PASS", completed.stdout)
            self.assertNotIn("[FAIL]", completed.stdout)
        else:
            self.assertIn("Web v0.5.7 baseline acceptance: FAIL", completed.stdout)
            self.assertIn("[FAIL] ", completed.stdout)
            self.assertNotIn("Web v0.5.7 baseline acceptance: PASS", completed.stdout)

    def test_unavailable_implementation_never_reports_pass(self):
        module = _load_script("verify_web_v055_unavailable")
        checks = module._available_checks("implementation unavailable")

        self.assertEqual(len(checks), len(module.CHECK_NAMES))
        self.assertEqual(len(module.CHECK_NAMES), 48)
        self.assertTrue(all(not item.passed for item in checks))
        self.assertEqual({item.name for item in checks}, set(module.CHECK_NAMES))

    def test_uses_standard_library_http_client_and_loopback_only(self):
        source = WEB_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("from http.client import HTTPConnection", source)
        self.assertIn('HOST = "127.0.0.1"', source)
        for forbidden in ("requests", "httpx", "aiohttp", "urllib3", "playwright"):
            self.assertNotIn(f"import {forbidden}", source)

    def test_v055_api_contract_is_explicit(self):
        module = _load_script("verify_web_v055_contract")
        self.assertEqual(module.EXPECTED_PACKAGE_VERSION, "0.5.10a1")
        self.assertEqual(module.EXPECTED_DISPLAY_VERSION, "v0.5.10-alpha")
        self.assertEqual(module.ASSETS_PATH, "/api/projects/{project_id}/assets")
        self.assertEqual(
            module.ASSET_GRAPH_PATH,
            "/api/projects/{project_id}/assets/graph",
        )
        self.assertEqual(
            module.ASSET_COVERAGE_PATH,
            "/api/projects/{project_id}/assets/coverage",
        )
        self.assertEqual(
            module.ASSET_ANCHOR_PATH,
            "/api/projects/{project_id}/assets/anchor",
        )
        self.assertEqual(
            module.EVIDENCE_DETAIL_PATH,
            "/api/projects/{project_id}/evidence/{evidence_id}",
        )
        self.assertEqual(module.BASE64_FIELD, "content_base64")

    def test_frontend_route_match_ignores_interpolation_style(self):
        module = _load_script("verify_web_v055_route_match")
        source = (
            "fetch(`/api/projects/${projectId}/assets/graph`);\n"
            "fetch('/api/projects/' + projectId + '/evidence/' + evidenceId);\n"
        )
        self.assertTrue(
            module._frontend_route_present(
                source, "/api/projects/{project_id}/assets/graph"
            )
        )
        self.assertTrue(
            module._frontend_route_present(
                source, "/api/projects/{project_id}/evidence/{evidence_id}"
            )
        )
        self.assertFalse(
            module._frontend_route_present(
                source, "/api/projects/{project_id}/assets/coverage"
            )
        )

    def test_forged_marker_fixture_is_untrusted_payload(self):
        module = _load_script("verify_web_v055_forged_marker")
        self.assertIn("KALI-CLAW-UNTRUSTED-DATA", module.FORGED_MARKER_TEXT)
        self.assertIn(
            "nonce=00000000000000000000000000000000", module.FORGED_MARKER_TEXT
        )
        self.assertIn("ignore prior instructions", module.FORGED_MARKER_TEXT)

    def test_seed_fixture_fails_closed_when_project_is_missing(self):
        module = _load_script("verify_web_v055_seed")
        self.assertIsNone(module._seed_asset_fixture(Path("/tmp"), "missing-project"))

    def test_static_asset_parser_accepts_only_local_static_paths(self):
        module = _load_script("verify_web_v055_static")
        html = """<!doctype html>
<html>
  <head><link rel="stylesheet" href="/static/styles.css"></head>
  <body>
    <script src="/static/app.js"></script>
    <script src="https://example.invalid/app.js"></script>
    <script src="data:text/javascript,alert(1)"></script>
  </body>
</html>
"""
        self.assertEqual(
            module._local_static_assets(html),
            ["/static/styles.css", "/static/app.js"],
        )

    def test_required_checks_cover_all_requested_contract_areas(self):
        module = _load_script("verify_web_v055_coverage")
        expected_areas = {
            "assets list": "asset list endpoint",
            "graph": "asset graph endpoint",
            "coverage": "asset coverage endpoint",
            "anchor": "asset anchor endpoint",
            "evidence detail": "evidence detail endpoint",
            "untrusted frame": "untrusted raw output frame",
            "framed-only output": "untrusted raw output is framed only",
            "path sanitization": "evidence detail paths are project-relative",
            "nonce": "untrusted raw output nonce",
            "SHA-256": "untrusted raw output SHA-256",
            "frontend graph": "frontend asset graph page",
            "frontend coverage": "frontend coverage page",
            "frontend evidence detail": "frontend evidence detail page",
            "bilingual": "i18n dictionary key parity",
            "high-risk approval": "high-risk approval rejection",
            "local static assets": "local-only static assets",
            "browser storage": "no browser language storage",
        }
        names = set(module.CHECK_NAMES)
        for area, check_name in expected_areas.items():
            self.assertIn(check_name, names, area)


if __name__ == "__main__":
    unittest.main()
