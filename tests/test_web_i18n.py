"""Static and behavior tests for the Web UI bilingual frontend."""

from __future__ import annotations

import json
import re
import subprocess
import unittest
from pathlib import Path

from bs4 import BeautifulSoup


ROOT = Path(__file__).resolve().parents[1]
WEB_STATIC = ROOT / "src" / "kali_claw" / "web_static"


class WebI18nTests(unittest.TestCase):
    def setUp(self) -> None:
        self.index_path = WEB_STATIC / "index.html"
        self.index = self.index_path.read_text(encoding="utf-8")
        self.app = (WEB_STATIC / "app.js").read_text(encoding="utf-8")
        self.i18n = (WEB_STATIC / "i18n.js").read_text(encoding="utf-8")

    def messages(self) -> dict[str, dict[str, str]]:
        match = re.search(
            r"const MESSAGES = (\{.*?\});\n  const SUPPORTED_LANGUAGES",
            self.i18n,
            re.DOTALL,
        )
        self.assertIsNotNone(match, "MESSAGES dictionary should be extractable")
        return json.loads(match.group(1))

    def test_bilingual_dictionaries_are_complete(self) -> None:
        messages = self.messages()
        self.assertEqual(set(messages), {"zh-CN", "en-US"})
        self.assertEqual(set(messages["zh-CN"]), set(messages["en-US"]))
        self.assertGreater(len(messages["zh-CN"]), 150)
        for language, dictionary in messages.items():
            empty = [
                key
                for key, value in dictionary.items()
                if not isinstance(value, str) or not value
            ]
            self.assertEqual(empty, [], language)

    def test_all_static_keys_are_present_in_both_dictionaries(self) -> None:
        messages = self.messages()
        index = BeautifulSoup(self.index, "html.parser")
        keys = set()
        for element in index.find_all(attrs={"data-i18n": True}):
            keys.add(element["data-i18n"])
        for element in index.find_all(attrs={"data-i18n-placeholder": True}):
            keys.add(element["data-i18n-placeholder"])
        for element in index.find_all(attrs={"data-i18n-aria-label": True}):
            keys.add(element["data-i18n-aria-label"])
        title = index.find("title", attrs={"data-i18n-title": True})
        if title:
            keys.add(title["data-i18n-title"])
        self.assertGreater(len(keys), 100)
        self.assertEqual(keys, keys & set(messages["zh-CN"]))
        self.assertEqual(keys, keys & set(messages["en-US"]))

    def test_language_switch_uses_url_without_browser_storage(self) -> None:
        index = BeautifulSoup(self.index, "html.parser")
        buttons = index.select("[data-language]")
        self.assertEqual(
            [button["data-language"] for button in buttons], ["zh-CN", "en-US"]
        )
        self.assertIn('url.searchParams.set("lang", language)', self.i18n)
        self.assertIn("history.replaceState", self.i18n)
        self.assertIn("URLSearchParams(window.location.search)", self.i18n)
        self.assertIn("navigator.languages", self.i18n)
        self.assertIn('const DEFAULT_LANGUAGE = "zh-CN"', self.i18n)
        combined = self.index + self.i18n + self.app
        for forbidden in ("localStorage", "sessionStorage", "document.cookie"):
            with self.subTest(token=forbidden):
                self.assertNotIn(forbidden, combined)

    def test_index_has_no_hardcoded_visible_copy(self) -> None:
        index = BeautifulSoup(self.index, "html.parser")
        for script in index.find_all("script"):
            script.decompose()
        for node in index.body.find_all(string=True):
            with self.subTest(node=node.strip()[:50] or "whitespace"):
                self.assertEqual(node.strip(), "")
        self.assertFalse(index.find_all(attrs={"placeholder": True}))
        self.assertFalse(index.find_all(attrs={"aria-label": True}))
        title = index.find("title")
        self.assertIsNotNone(title)
        self.assertEqual(title.get_text(strip=True), "")
        self.assertIsNotNone(title.get("data-i18n-title"))

    def test_dynamic_frontend_copy_uses_translation_function(self) -> None:
        self.assertIn("const t = i18n.t.bind(i18n)", self.app)
        self.assertIn("const backendError = i18n.backendError.bind(i18n)", self.app)
        direct_text_patterns = (
            r'\.textContent\s*=\s*["\'][A-Za-z]',
            r'message\(\s*"(?:success|error)"\s*,\s*["\'][A-Za-z]',
            r'setPill\([^,]+,\s*["\'][A-Za-z]',
        )
        for pattern in direct_text_patterns:
            with self.subTest(pattern=pattern):
                self.assertIsNone(re.search(pattern, self.app))

    def test_backend_error_translation_preserves_unknown_messages(self) -> None:
        prefix = """
const window = {
  location: { search: "?lang=zh-CN", href: "http://127.0.0.1:8765/" },
  navigator: { languages: ["en-US"], language: "en-US" },
  history: { replaceState() {} },
};
const document = {
  querySelectorAll() { return []; },
  querySelector() { return null; },
  documentElement: {},
  dispatchEvent() {},
  title: "",
};
class CustomEvent {
  constructor(type, options) { this.type = type; this.options = options; }
}
"""
        suffix = """
const api = window.KaliClawI18n;
process.stdout.write(JSON.stringify({
  language: api.language,
  known: api.backendError("project not found: P-0001"),
  unknown: api.backendError("totally unknown backend failure"),
}));
"""
        completed = subprocess.run(
            ["node", "-e", prefix + self.i18n + suffix],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        result = json.loads(completed.stdout)
        self.assertEqual(result["language"], "zh-CN")
        self.assertEqual(result["known"], "项目不存在：P-0001")
        self.assertEqual(result["unknown"], "totally unknown backend failure")


if __name__ == "__main__":
    unittest.main()
