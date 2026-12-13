import importlib.util
import os
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verify_web_ui.py"


def _load_script_module():
    spec = importlib.util.spec_from_file_location("verify_web_ui", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class VerifyWebUiTests(unittest.TestCase):
    def test_result_output_is_consistent_and_fail_closed(self):
        environment = os.environ.copy()
        existing = environment.get("PYTHONPATH")
        environment["PYTHONPATH"] = (
            str(ROOT / "src")
            if not existing
            else f"{ROOT / 'src'}{os.pathsep}{existing}"
        )
        completed = subprocess.run(
            [sys.executable, str(SCRIPT)],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            timeout=30,
        )

        self.assertIn("Web UI acceptance: ", completed.stdout)
        self.assertRegex(completed.stdout, r"Checks: \d+/\d+ passed", completed.stdout)
        if completed.returncode == 0:
            self.assertIn("Web UI acceptance: PASS", completed.stdout)
            self.assertNotIn("[FAIL]", completed.stdout)
        else:
            self.assertIn("Web UI acceptance: FAIL", completed.stdout)
            self.assertIn("[FAIL] ", completed.stdout)
            self.assertNotIn("Web UI acceptance: PASS", completed.stdout)

    def test_uses_standard_library_http_client_and_loopback_only(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertIn("from http.client import HTTPConnection", source)
        self.assertIn('HOST = "127.0.0.1"', source)
        for forbidden in ("requests", "httpx", "aiohttp", "urllib3", "playwright"):
            self.assertNotIn(f"import {forbidden}", source)

    def test_static_asset_parser_accepts_only_local_static_paths(self):
        module = _load_script_module()
        html = """<!doctype html>
<html>
  <head>
    <link rel="stylesheet" href="/static/styles.css">
    <link rel="alternate" href="/remote.css">
  </head>
  <body>
    <script src="/static/app.js"></script>
    <script src="https://example.invalid/app.js"></script>
    <script src="data:text/javascript,alert(1)"></script>
  </body>
</html>
"""
        self.assertEqual(
            module.local_static_asset_candidates(html),
            ["/static/styles.css", "/static/app.js"],
        )

    def test_high_risk_missing_approval_is_an_explicit_check(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertIn('"high-risk approval rejection"', source)
        self.assertIn("missing approval rejected without stage advance", source)


if __name__ == "__main__":
    unittest.main()
