import base64
import importlib.util
import os
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
WEB_SCRIPT = ROOT / "scripts" / "verify_web_v053.py"
FAKE_MODEL_SCRIPT = ROOT / "scripts" / "verify_fake_model_multistage.py"


def _environment() -> dict[str, str]:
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


class VerifyWebV053Tests(unittest.TestCase):
    def test_result_output_is_consistent_and_fail_closed(self):
        completed = subprocess.run(
            [sys.executable, str(WEB_SCRIPT)],
            cwd=ROOT,
            env=_environment(),
            capture_output=True,
            text=True,
            timeout=30,
        )

        self.assertIn("Web v0.5.3 acceptance: ", completed.stdout)
        self.assertRegex(completed.stdout, r"Checks: \d+/50 passed")
        if completed.returncode == 0:
            self.assertIn("Web v0.5.3 acceptance: PASS", completed.stdout)
            self.assertNotIn("[FAIL]", completed.stdout)
        else:
            self.assertIn("Web v0.5.3 acceptance: FAIL", completed.stdout)
            self.assertIn("[FAIL] ", completed.stdout)
            self.assertNotIn("Web v0.5.3 acceptance: PASS", completed.stdout)

    def test_unavailable_implementation_never_reports_pass(self):
        module = _load_script(WEB_SCRIPT, "verify_web_v053")
        checks = module._available_checks("implementation unavailable")

        self.assertEqual(len(checks), len(module.CHECK_NAMES))
        self.assertEqual(len(module.CHECK_NAMES), 50)
        self.assertTrue(all(not item.passed for item in checks))
        self.assertEqual({item.name for item in checks}, set(module.CHECK_NAMES))

    def test_uses_standard_library_http_client_and_loopback_only(self):
        source = WEB_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("from http.client import HTTPConnection", source)
        self.assertIn('HOST = "127.0.0.1"', source)
        for forbidden in ("requests", "httpx", "aiohttp", "urllib3", "playwright"):
            self.assertNotIn(f"import {forbidden}", source)

    def test_v053_api_contract_is_explicit(self):
        module = _load_script(WEB_SCRIPT, "verify_web_v053_contract")
        self.assertEqual(module.EXPECTED_PACKAGE_VERSION, "0.5.3a1")
        self.assertEqual(module.EXPECTED_DISPLAY_VERSION, "v0.5.3-alpha")
        self.assertEqual(module.POLICY_PATH, "/api/projects/{project_id}/policy")
        self.assertEqual(module.RETESTS_PATH, "/api/projects/{project_id}/retests")
        self.assertEqual(
            module.REPORT_DOWNLOAD_PATH,
            "/api/projects/{project_id}/report/download",
        )
        self.assertEqual(module.BASE64_FIELD, "content_base64")
        self.assertEqual(module.RETEST_RAW_OUTPUT_FIELD, "raw_output_base64")

    def test_base64_artifact_payload_decodes_to_expected_stage(self):
        module = _load_script(WEB_SCRIPT, "verify_web_v053_payload")
        payload = module._base64_artifact("recon/recon-report.md")
        decoded = base64.b64decode(payload["content_base64"], validate=True).decode(
            "utf-8"
        )

        self.assertEqual(payload["stage"], "recon")
        self.assertEqual(payload["destination"], "recon/recon-report.md")
        self.assertIn("v0.5.3 acceptance artifact", decoded)

    def test_static_asset_parser_accepts_only_local_static_paths(self):
        module = _load_script(WEB_SCRIPT, "verify_web_v053_static")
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


class VerifyFakeModelMultistageTests(unittest.TestCase):
    def test_offline_multistage_acceptance_passes(self):
        completed = subprocess.run(
            [sys.executable, str(FAKE_MODEL_SCRIPT)],
            cwd=ROOT,
            env=_environment(),
            capture_output=True,
            text=True,
            timeout=60,
        )

        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("Checks: 22/22 passed", completed.stdout)
        self.assertIn("Fake model multi-stage acceptance: PASS", completed.stdout)
        self.assertNotIn("[FAIL]", completed.stdout)
        self.assertIn("[PASS] state advances after recon", completed.stdout)
        self.assertIn("[PASS] state advances after asset mapping", completed.stdout)
        self.assertIn("[PASS] state advances after threat model", completed.stdout)

    def test_expected_stage_progression_is_fixed(self):
        module = _load_script(
            FAKE_MODEL_SCRIPT, "verify_fake_model_multistage_contract"
        )
        self.assertEqual(
            module.EXPECTED_STAGES, ("recon", "asset-mapping", "threat-model")
        )
        self.assertEqual(len(module.CHECK_NAMES), 22)

    def test_fake_model_request_advances_tool_result_count(self):
        module = _load_script(FAKE_MODEL_SCRIPT, "verify_fake_model_request")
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
