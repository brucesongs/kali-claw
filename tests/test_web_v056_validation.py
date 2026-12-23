import importlib.util
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verify_web_v056.py"


def _load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class WebV056ValidationTests(unittest.TestCase):
    """Validate the v0.5.6 acceptance harness itself."""

    def test_v056_contract_is_explicit(self):
        module = _load_script("verify_web_v056_contract")
        self.assertEqual(module.EXPECTED_PACKAGE_VERSION, "0.5.11a1")
        self.assertEqual(module.EXPECTED_DISPLAY_VERSION, "v0.5.11-alpha")
        self.assertEqual(
            module.COVERAGE_TASKS_PATH,
            "/api/projects/{project_id}/coverage/tasks",
        )
        self.assertEqual(
            module.COVERAGE_TASK_STATUS_PATH,
            "/api/projects/{project_id}/coverage/tasks/status",
        )
        self.assertEqual(
            module.EVIDENCE_DETAIL_PATH,
            "/api/projects/{project_id}/evidence/{evidence_id}",
        )

    def test_available_checks_fail_closed_for_every_contract(self):
        module = _load_script("verify_web_v056_fail_closed")
        reason = "implementation unavailable"
        checks = module._available_checks(reason)
        self.assertEqual(len(checks), len(module.CHECK_NAMES))
        self.assertEqual(len(module.CHECK_NAMES), 39)
        self.assertTrue(all(not item.passed for item in checks))
        self.assertEqual({item.name for item in checks}, set(module.CHECK_NAMES))
        self.assertTrue(all(item.actual == reason for item in checks))

    def test_uses_standard_library_http_client_and_loopback_only(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertIn("from http.client import HTTPConnection", source)
        self.assertIn('HOST = "127.0.0.1"', source)
        for forbidden in ("requests", "httpx", "aiohttp", "urllib3", "playwright"):
            self.assertNotIn(f"import {forbidden}", source)

    def test_required_checks_cover_all_requested_contract_areas(self):
        module = _load_script("verify_web_v056_coverage")
        expected_areas = {
            "task create": "coverage task create endpoint",
            "task list": "coverage task list endpoint",
            "task status": "coverage task status endpoint",
            "uncovered endpoint": "uncovered endpoint model",
            "evidence unknown": "evidence unknown ID failure",
            "evidence tampered": "evidence tampered output failure",
            "frontend page": "frontend coverage tasks page",
            "frontend failure": "frontend evidence failure view",
            "bilingual": "i18n dictionary key parity",
            "local static": "local-only static assets",
            "browser storage": "no browser language storage",
        }
        names = set(module.CHECK_NAMES)
        for area, check_name in expected_areas.items():
            self.assertIn(check_name, names, area)

    def test_frontend_route_match_ignores_interpolation_style(self):
        module = _load_script("verify_web_v056_route_match")
        source = (
            "fetch(`/api/projects/${projectId}/coverage/tasks`);\n"
            "fetch('/api/projects/' + projectId + '/evidence/' + evidenceId);\n"
        )
        self.assertTrue(
            module._frontend_route_present(
                source, "/api/projects/{project_id}/coverage/tasks"
            )
        )
        self.assertTrue(
            module._frontend_route_present(
                source, "/api/projects/{project_id}/evidence/{evidence_id}"
            )
        )
        self.assertFalse(
            module._frontend_route_present(
                source, "/api/projects/{project_id}/coverage/tasks/status"
            )
        )

    def test_static_asset_parser_accepts_only_local_static_paths(self):
        module = _load_script("verify_web_v056_static")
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

    def test_result_summary_reports_counts_and_reasons(self):
        module = _load_script("verify_web_v056_summary")
        checks = [
            module._check("passing", True, "expected", "actual"),
            module._check("failing", False, "expected reason", "actual reason"),
        ]
        expected = "\n".join(
            (
                "[PASS] passing",
                "[FAIL] failing",
                "  expected: expected reason",
                "  actual:   actual reason",
                "Checks: 1/2 passed",
                "Web v0.5.11-alpha acceptance: FAIL",
            )
        )
        import contextlib
        import io

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            exit_code = module._print_results(checks)
        self.assertEqual(exit_code, 1)
        self.assertEqual(output.getvalue().strip(), expected)


if __name__ == "__main__":
    unittest.main()
