import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
HTML = ROOT / "src" / "kali_claw" / "web_static" / "index.html"
APP = ROOT / "src" / "kali_claw" / "web_static" / "app.js"
I18N = ROOT / "src" / "kali_claw" / "web_static" / "i18n.js"


def _messages(source: str) -> dict:
    marker = "const MESSAGES ="
    start = source.find(marker)
    if start < 0:
        return {}
    start += len(marker)
    depth = 0
    end = -1
    in_string = False
    escaped = False
    for index in range(start, len(source)):
        character = source[index]
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                end = index + 1
                break
    if end < 0:
        return {}
    try:
        return json.loads(source[start:end])
    except json.JSONDecodeError:
        return {}


class WebV056FrontendTests(unittest.TestCase):
    """Static frontend contract for v0.5.6 coverage tasks and failures."""

    @classmethod
    def setUpClass(cls):
        cls.html = HTML.read_text(encoding="utf-8")
        cls.app = APP.read_text(encoding="utf-8")
        cls.i18n = I18N.read_text(encoding="utf-8")
        cls.messages = _messages(cls.i18n)

    def test_coverage_tasks_page_exists(self):
        for marker in (
            'id="view-coverage-tasks"',
            'data-view="coverage-tasks"',
            'id="coverage-task-form"',
            'id="coverage-task-table-body"',
            'id="coverage-task-status-form"',
        ):
            if marker not in self.html:
                self.fail(f"missing HTML marker: {marker}")

    def test_evidence_failure_view_is_text_only(self):
        if 'id="evidence-failure-result"' not in self.html:
            self.fail("missing evidence failure result element")
        if "renderEvidenceFailure" not in self.app:
            self.fail("missing renderEvidenceFailure function")
        start = self.app.find("function renderEvidenceFailure")
        if start < 0:
            self.fail("renderEvidenceFailure function is missing")
        end = self.app.find("\n  function ", start + 1)
        function = self.app[start : end if end > 0 else len(self.app)]
        if ".textContent" not in function:
            self.fail("evidence failure function must use textContent")
        if "innerHTML" in function or "insertAdjacentHTML" in function:
            self.fail("evidence failure function must not inject HTML")

    def test_frontend_calls_v056_api_routes(self):
        for suffix in (
            "/coverage/tasks",
            "/coverage/tasks/status",
            "/assets/coverage",
            "/evidence/${encodeURIComponent(evidenceId)}",
        ):
            if suffix not in self.app:
                self.fail(f"frontend does not reference API route suffix: {suffix}")

    def test_v056_bilingual_keys_exist(self):
        languages = ("zh-CN", "en-US")
        keys = (
            "s.coverage-tasks",
            "s.create-coverage-task",
            "s.update-coverage-task-status",
            "s.evidence-failure",
            "d.coverageTaskCreated",
            "d.coverageTaskStatusUpdated",
            "d.evidenceNotFound",
            "d.evidenceIntegrityFailed",
        )
        for language in languages:
            self.assertIn(language, self.messages)
            for key in keys:
                if key not in self.messages.get(language, {}):
                    self.fail(f"missing i18n key {language}:{key}")

    def test_frontend_uses_local_static_assets_only(self):
        self.assertIn('src="/static/app.js"', self.html)
        self.assertIn('src="/static/i18n.js"', self.html)
        self.assertNotIn("https://", self.html)
        self.assertNotIn("http://", self.html)

    def test_frontend_uses_no_browser_storage(self):
        for forbidden in ("localStorage", "sessionStorage", "document.cookie"):
            self.assertNotIn(forbidden, self.app)
            self.assertNotIn(forbidden, self.i18n)


if __name__ == "__main__":
    unittest.main()
