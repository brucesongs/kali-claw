import base64
import importlib.util
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
WEB_SCRIPT = ROOT / "scripts" / "verify_web_v054.py"
FAKE_MODEL_SCRIPT = ROOT / "scripts" / "verify_fake_model_full_stage.py"


def _environment() -> dict[str, str]:
    import os

    environment = os.environ.copy()
    existing = environment.get("PYTHONPATH")
    environment["PYTHONPATH"] = (
        str(ROOT / "src") if not existing else f"{ROOT / 'src'}{os.pathsep}{existing}"
    )
    return environment


def _load_script(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class VerifyWebV054Tests(unittest.TestCase):
    def test_result_output_is_consistent_and_fail_closed(self):
        completed = subprocess.run(
            [sys.executable, str(WEB_SCRIPT)],
            cwd=ROOT,
            env=_environment(),
            capture_output=True,
            text=True,
            timeout=30,
        )

        self.assertIn("Web v0.5.4 acceptance: ", completed.stdout)
        self.assertRegex(completed.stdout, r"Checks: \d+/39 passed")
        if completed.returncode == 0:
            self.assertIn("Web v0.5.4 acceptance: PASS", completed.stdout)
            self.assertNotIn("[FAIL]", completed.stdout)
        else:
            self.assertIn("Web v0.5.4 acceptance: FAIL", completed.stdout)
            self.assertIn("[FAIL] ", completed.stdout)
            self.assertNotIn("Web v0.5.4 acceptance: PASS", completed.stdout)

    def test_unavailable_implementation_never_reports_pass(self):
        module = _load_script(WEB_SCRIPT, "verify_web_v054")
        checks = module._available_checks("implementation unavailable")

        self.assertEqual(len(checks), len(module.CHECK_NAMES))
        self.assertEqual(len(module.CHECK_NAMES), 39)
        self.assertTrue(all(not item.passed for item in checks))
        self.assertEqual({item.name for item in checks}, set(module.CHECK_NAMES))

    def test_uses_standard_library_http_client_and_loopback_only(self):
        source = WEB_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("from http.client import HTTPConnection", source)
        self.assertIn('HOST = "127.0.0.1"', source)
        for forbidden in ("requests", "httpx", "aiohttp", "urllib3", "playwright"):
            self.assertNotIn(f"import {forbidden}", source)

    def test_v054_api_contract_is_explicit(self):
        module = _load_script(WEB_SCRIPT, "verify_web_v054_contract")
        self.assertEqual(module.EXPECTED_PACKAGE_VERSION, "0.5.4a1")
        self.assertEqual(module.EXPECTED_DISPLAY_VERSION, "v0.5.4-alpha")
        self.assertEqual(
            module.BATCH_ARTIFACTS_PATH,
            "/api/projects/{project_id}/artifacts/batch",
        )
        self.assertEqual(module.REPORTS_PATH, "/api/projects/{project_id}/reports")
        self.assertEqual(
            module.REPORT_DOWNLOAD_PATH,
            "/api/projects/{project_id}/reports/{report_id}/download",
        )
        self.assertEqual(
            module.REPORT_ZIP_PATH,
            "/api/projects/{project_id}/reports/{report_id}/zip",
        )
        self.assertEqual(module.BASE64_FIELD, "content_base64")

    def test_batch_payload_decodes_to_expected_artifacts(self):
        module = _load_script(WEB_SCRIPT, "verify_web_v054_payload")
        payload = module._batch_payload(
            "recon",
            ["recon/recon-report.md", "assets/asset-inventory.json"],
        )

        self.assertEqual(payload["stage"], "recon")
        self.assertEqual(len(payload["artifacts"]), 2)
        for artifact in payload["artifacts"]:
            decoded = base64.b64decode(
                artifact[module.BASE64_FIELD], validate=True
            ).decode("utf-8")
            self.assertIn("v0.5.4 acceptance", decoded)
            self.assertIn(artifact["destination"], decoded)

    def test_static_asset_parser_accepts_only_local_static_paths(self):
        module = _load_script(WEB_SCRIPT, "verify_web_v054_static")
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


class VerifyFakeModelFullStageTests(unittest.TestCase):
    def test_full_stage_acceptance_fail_closed_when_contract_is_missing(self):
        completed = subprocess.run(
            [sys.executable, str(FAKE_MODEL_SCRIPT)],
            cwd=ROOT,
            env=_environment(),
            capture_output=True,
            text=True,
            timeout=60,
        )

        self.assertIn("Fake model full-stage acceptance: ", completed.stdout)
        self.assertRegex(completed.stdout, r"Checks: \d+/55 passed")
        if completed.returncode == 0:
            self.assertIn("Fake model full-stage acceptance: PASS", completed.stdout)
            self.assertNotIn("[FAIL]", completed.stdout)
        else:
            self.assertIn("Fake model full-stage acceptance: FAIL", completed.stdout)
            self.assertIn("[FAIL] ", completed.stdout)
            self.assertNotIn("Fake model full-stage acceptance: PASS", completed.stdout)

    def test_expected_stage_progression_is_fixed(self):
        module = _load_script(
            FAKE_MODEL_SCRIPT, "verify_fake_model_full_stage_contract"
        )
        self.assertEqual(
            module.EXPECTED_STAGES,
            (
                "project-scope",
                "recon",
                "asset-mapping",
                "threat-model",
                "vuln-analysis",
                "vuln-verification",
                "exploitation",
                "post-exploitation",
                "evidence-reporting",
                "remediation-retest",
            ),
        )
        self.assertEqual(len(module.CHECK_NAMES), 55)
        self.assertEqual(len(set(module.CHECK_NAMES)), 55)

    def test_fake_model_request_advances_tool_result_count(self):
        module = _load_script(FAKE_MODEL_SCRIPT, "verify_fake_model_full_stage_request")
        request = module._request("stage prompt", 2)
        content = request["messages"][0]["content"]

        self.assertEqual(request["model"], "fake-model")
        self.assertEqual(len(content), 3)
        self.assertEqual(content[0]["type"], "tool_result")
        self.assertEqual(content[1]["type"], "tool_result")
        self.assertEqual(content[2], {"type": "text", "text": "stage prompt"})

    def test_script_uses_no_external_dependency_or_shell_string(self):
        source = FAKE_MODEL_SCRIPT.read_text(encoding="utf-8")
        for forbidden in (
            "import requests",
            "import httpx",
            "import aiohttp",
            "from anthropic",
            "shell=True",
        ):
            self.assertNotIn(forbidden, source)
        self.assertIn("subprocess.run(", source)
        self.assertIn("shlex.split(", source)


if __name__ == "__main__":
    unittest.main()
