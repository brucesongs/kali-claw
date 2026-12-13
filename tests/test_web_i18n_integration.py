import importlib.util
import os
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "verify_web_i18n.py"


def _load_script_module():
    spec = importlib.util.spec_from_file_location("verify_web_i18n", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class VerifyWebI18nTests(unittest.TestCase):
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

        self.assertIn("Web i18n acceptance: ", completed.stdout)
        self.assertRegex(completed.stdout, r"Checks: \d+/\d+ passed")
        if completed.returncode == 0:
            self.assertIn("Web i18n acceptance: PASS", completed.stdout)
            self.assertNotIn("[FAIL]", completed.stdout)
        else:
            self.assertIn("Web i18n acceptance: FAIL", completed.stdout)
            self.assertIn("[FAIL] ", completed.stdout)
            self.assertNotIn("Web i18n acceptance: PASS", completed.stdout)

    def test_uses_standard_library_http_client_and_loopback_only(self):
        source = SCRIPT.read_text(encoding="utf-8")
        self.assertIn("from http.client import HTTPConnection", source)
        self.assertIn('HOST = "127.0.0.1"', source)
        for forbidden in ("requests", "httpx", "aiohttp", "urllib3", "playwright"):
            self.assertNotIn(f"import {forbidden}", source)

    def test_unavailable_implementation_never_reports_pass(self):
        module = _load_script_module()
        checks = module._available_checks("implementation unavailable")
        self.assertEqual(len(checks), len(module.CHECK_NAMES))
        self.assertTrue(checks)
        self.assertTrue(all(not item.passed for item in checks))

    def test_dictionary_contract_parses_and_detects_missing_keys(self):
        module = _load_script_module()
        source = """
window.KALI_CLAW_I18N = {
  "zh-CN": {"page": {"dashboard": {"title": "仪表盘"}}},
  "en-US": {"page": {"dashboard": {"title": "Dashboard"}}}
};
"""
        dictionary = module.parse_i18n_dictionary(source)
        flattened = {
            language: module.flatten_dictionary(dictionary[language])
            for language in module.SUPPORTED_LANGUAGES
        }
        self.assertEqual(
            flattened["zh-CN"],
            {"page.dashboard.title": "仪表盘"},
        )
        missing = module.ALL_REQUIRED_KEYS - set(flattened["zh-CN"])
        self.assertIn("page.dashboard.description", missing)
        with self.assertRaises(ValueError):
            module.parse_i18n_dictionary("window.KALI_CLAW_I18N =")

    def test_html_parser_detects_hardcoded_text_and_placeholders(self):
        module = _load_script_module()
        html = """
<html lang="zh-CN">
  <body>
    <button data-language-toggle data-i18n="language.switch">切换</button>
    <label><span data-i18n="form.name">项目名称</span></label>
    <label><span>Hardcoded label</span></label>
    <input placeholder="Hardcoded placeholder">
    <input placeholder="安全占位符" data-i18n-placeholder="form.name.placeholder">
  </body>
</html>
"""
        parser = module.parse_i18n_html(html)
        self.assertEqual(parser.html_lang, "zh-CN")
        self.assertIn("language.switch", parser.i18n_keys)
        self.assertIn("form.name.placeholder", parser.placeholder_keys)
        self.assertEqual(
            parser.untranslated_text,
            ["<html/body/label/span> Hardcoded label"],
        )
        self.assertEqual(
            parser.untranslated_placeholders,
            ["Hardcoded placeholder"],
        )

    def test_hardcoded_dynamic_literals_are_detected(self):
        module = _load_script_module()
        source = """
element.textContent = "Hardcoded message";
empty.textContent = "";
dash.textContent = "—";
status.textContent = statusValue;
"""
        self.assertEqual(
            module.hardcoded_dynamic_text_literals(source),
            ["Hardcoded message"],
        )

    def test_language_query_parser_accepts_both_quote_styles(self):
        module = _load_script_module()
        self.assertTrue(module.reads_language_query('params.get("lang")'))
        self.assertTrue(module.reads_language_query("params.get('lang')"))
        self.assertFalse(module.reads_language_query("params.get('project')"))

    def test_static_assets_are_local_only(self):
        module = _load_script_module()
        html = """
<html>
  <head>
    <link rel="stylesheet" href="/static/styles.css">
    <link rel="alternate" href="https://example.invalid/remote.css">
  </head>
  <body>
    <script src="/static/i18n.js"></script>
    <script src="https://example.invalid/app.js"></script>
    <script src="data:text/javascript,alert(1)"></script>
  </body>
</html>
"""
        self.assertEqual(
            module.local_static_asset_candidates(html),
            ["/static/styles.css", "/static/i18n.js"],
        )

    def test_required_acceptance_contract_is_explicit(self):
        module = _load_script_module()
        source = SCRIPT.read_text(encoding="utf-8")

        self.assertEqual(len(module.PAGE_KEYS), 9)
        self.assertEqual(
            set(module.PAGE_KEYS),
            {
                "dashboard",
                "project-overview",
                "stage-board",
                "scope",
                "evidence",
                "artifact",
                "finding",
                "report",
                "agent-run",
            },
        )
        for required_name in (
            "language persistence after refresh",
            "unknown error retains original message",
            "high-risk approval prompt bilingual",
            "high-risk artifact approval label",
            "high-risk agent-run approval label",
            "no missing i18n keys",
            "no hardcoded visible text",
            "no hardcoded placeholders",
            "no hardcoded dynamic text",
            "no browser language storage",
        ):
            with self.subTest(check=required_name):
                self.assertIn(f'"{required_name}"', source)
        self.assertIn("error.humanApprovalRequired", source)
        self.assertIn("window.KALI_CLAW_I18N", source)
        self.assertIn("data-i18n-placeholder", source)
        self.assertIn("localStorage", source)
        self.assertIn("sessionStorage", source)


if __name__ == "__main__":
    unittest.main()
