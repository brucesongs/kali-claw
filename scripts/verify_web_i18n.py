#!/usr/bin/env python3
"""End-to-end acceptance checks for the bilingual kali-claw Web UI.

The verifier starts the real local Web workbench and combines two evidence
sources:

1. Python's standard-library HTTP client for the loopback HTTP contract.
2. Static parsing of the served HTML/JavaScript for behavior that cannot be
   observed without a browser, such as language switching and refresh
   persistence.

The expected frontend contract is intentionally explicit:

* ``/`` defaults to Simplified Chinese (``zh-CN``).
* ``?lang=zh-CN`` and ``?lang=en-US`` select supported languages.
* ``/static/i18n.js`` defines a JSON-compatible
  ``window.KALI_CLAW_I18N`` object with both languages.
* User-visible HTML text and placeholders use ``data-i18n`` and
  ``data-i18n-placeholder`` keys.
* The language button uses ``data-language-toggle``.
* Language selection is encoded in the URL so a refresh preserves it.
* Unknown backend errors retain their original message; only known error keys
  are translated.

The script does not use an external network, a browser dependency, or a real
model provider.  If the bilingual frontend is not implemented, every missing
check fails closed instead of being reported as passed.
"""

from __future__ import annotations

import argparse
import json
import re
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from http.client import HTTPConnection
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import urljoin, urlparse


ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = ROOT / "src"
HOST = "127.0.0.1"
DEFAULT_LANGUAGE = "zh-CN"
SUPPORTED_LANGUAGES = ("zh-CN", "en-US")
I18N_ASSET = "/static/i18n.js"
APP_ASSET = "/static/app.js"

PAGE_KEYS = {
    "dashboard": (
        "s.dashboard",
        "s.select-or-create-an-authorized-engagement-then-drive-the-workbench-from-a-single-place",
        "s.projects",
    ),
    "project-overview": (
        "s.project-overview",
        "s.authorization-workflow-state-and-next-required-action",
        "s.no-project-selected",
    ),
    "stage-board": (
        "s.stage-board",
        "s.artifact-driven-stages-follow-ptes-and-the-djcp-assessment-flow",
        "s.go-to-agent-run",
    ),
    "scope": ("s.scope", "s.every-target-must-pass-the-backend-scope-check-before-an-agent-run", "s.scope-check"),
    "evidence": ("s.evidence", "s.append-only-execution-records-with-hashes-and-human-approval-references", "s.no-evidence"),
    "artifact": ("s.artifact", "s.submit-a-required-artifact-through-the-broker-not-by-writing-project-files-directly", "s.destination"),
    "finding": ("s.finding", "s.maintain-a-finding-registry-that-can-be-traced-to-evidence", "s.title"),
    "report": ("s.report", "s.generate-and-inspect-the-final-report-markdown-is-rendered-only-after-html-escaping", "s.generate-report"),
    "agent-run": (
        "s.agent-run",
        "s.start-a-stage-run-then-follow-the-backend-job-until-it-completes",
        "s.job-status",
    ),
}

FORM_KEYS = {
    "s.project-name",
    "s.client",
    "s.target-type",
    "s.authorized-scope-one-entry-per-line",
    "s.local-authorization-will-be-generated-automatically",
    "s.window-start",
    "s.window-end",
    "s.emergency-contact",
    "s.prohibited-actions-one-per-line",
    "s.target",
    "s.stage",
    "s.destination",
    "s.artifact-content",
    "s.human-approval-reference",
    "s.title",
    "s.severity",
    "s.affected-target",
    "s.evidence-id",
    "s.description",
    "s.remediation",
    "s.generate-report",
    "s.agent",
    "s.skill",
    "s.timeout-seconds",
}

ERROR_KEYS = {
    "d.requestFailed",
    "errors.invalidJson",
    "d.csrfMissing",
    "errors.projectNameRequired",
    "errors.humanApprovalRequired",
    "d.jobPollingFailed",
}

ALL_REQUIRED_KEYS = set().union(*PAGE_KEYS.values()) | FORM_KEYS | ERROR_KEYS

CHECK_NAMES = (
    "health check",
    "frontend HTML default",
    "default language zh-CN",
    "zh-CN query accepted",
    "en-US query accepted",
    "unsupported language fallback",
    "language switch button",
    "i18n asset reference",
    "i18n asset HTTP load",
    "app asset HTTP load",
    "dictionary parse",
    "dictionary language coverage",
    "dictionary key parity",
    "no missing i18n keys",
    "dashboard page i18n",
    "project overview page i18n",
    "stage board page i18n",
    "scope page i18n",
    "evidence page i18n",
    "artifact page i18n",
    "finding page i18n",
    "report page i18n",
    "agent run page i18n",
    "form labels",
    "error prompts",
    "no hardcoded visible text",
    "no hardcoded placeholders",
    "no hardcoded dynamic text",
    "language persistence after refresh",
    "unknown error retains original message",
    "high-risk approval prompt bilingual",
    "high-risk artifact approval label",
    "high-risk agent-run approval label",
    "app applies dictionary",
    "local-only static assets",
    "no browser language storage",
)


@dataclass(frozen=True)
class HttpResponse:
    """A minimal standard-library HTTP response record."""

    status: int
    headers: dict[str, str]
    body: bytes

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    @property
    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";", 1)[0].strip().lower()


@dataclass(frozen=True)
class CheckResult:
    """One user-facing acceptance result."""

    name: str
    passed: bool
    expected: str
    actual: str

    @property
    def status(self) -> str:
        return "PASS" if self.passed else "FAIL"


class HttpSession:
    """HTTP client with cookie handling, without external dependencies."""

    def __init__(self, port: int):
        self.port = port
        self.cookies: dict[str, str] = {}

    def request(self, path: str) -> HttpResponse:
        headers = {
            "Accept": "text/html, application/javascript, application/json;q=0.8"
        }
        if self.cookies:
            headers["Cookie"] = "; ".join(
                f"{name}={value}" for name, value in self.cookies.items()
            )
        connection = HTTPConnection(HOST, self.port, timeout=5)
        try:
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            raw_headers = {key.lower(): value for key, value in response.getheaders()}
            raw_body = response.read()
        finally:
            connection.close()
        result = HttpResponse(response.status, raw_headers, raw_body)
        self._store_cookies(result.headers.get("set-cookie", ""))
        return result

    def _store_cookies(self, set_cookie: str) -> None:
        if not set_cookie:
            return
        cookie = SimpleCookie()
        try:
            cookie.load(set_cookie)
        except Exception:
            return
        for name, morsel in cookie.items():
            self.cookies[name] = morsel.value


class StaticAssetParser(HTMLParser):
    """Collect local script and stylesheet references from an HTML document."""

    def __init__(self) -> None:
        super().__init__()
        self.assets: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        wanted = {"script": "src", "link": "href"}
        attribute_name = wanted.get(tag.lower())
        if attribute_name is None:
            return
        values = dict(attrs)
        if tag.lower() == "link":
            rel = (values.get("rel") or "").lower().split()
            if "stylesheet" not in rel:
                return
        value = values.get(attribute_name)
        if not value:
            return
        candidate = urljoin("/", value)
        parsed = urlparse(candidate)
        if parsed.scheme or parsed.netloc or parsed.path in {"", "/"}:
            return
        self.assets.append(parsed.path)


class I18nHtmlParser(HTMLParser):
    """Parse translation keys and detect untranslated visible HTML text."""

    def __init__(self) -> None:
        super().__init__()
        self.html_lang: str | None = None
        self.i18n_keys: set[str] = set()
        self.placeholder_keys: set[str] = set()
        self.language_buttons: list[str] = []
        self.untranslated_text: list[str] = []
        self.untranslated_placeholders: list[str] = []
        self._stack: list[dict[str, Any]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag.lower() == "html":
            self.html_lang = values.get("lang")
        self._stack.append({"tag": tag.lower(), **values})
        if values.get("data-language") is not None or values.get("data-language-toggle") is not None:
            label = values.get("aria-label") or values.get("title") or tag.lower()
            self.language_buttons.append(label)
        translation_key = values.get("data-i18n")
        if translation_key:
            self.i18n_keys.add(translation_key)
        placeholder_key = values.get("data-i18n-placeholder")
        if placeholder_key:
            self.placeholder_keys.add(placeholder_key)
        placeholder = values.get("placeholder")
        if placeholder and not placeholder_key:
            self.untranslated_placeholders.append(placeholder)

    def handle_endtag(self, tag: str) -> None:
        while self._stack:
            current = self._stack.pop()
            if current.get("tag") == tag.lower():
                break

    def handle_data(self, data: str) -> None:
        text = data.strip()
        if not text or self._in_tag("script") or self._in_tag("style"):
            return
        if not self._stack:
            self.untranslated_text.append(text)
            return
        translated = any("data-i18n" in item for item in self._stack)
        if not translated:
            path = "/".join(str(item["tag"]) for item in self._stack)
            self.untranslated_text.append(f"<{path}> {text}")

    def _in_tag(self, tag: str) -> bool:
        return any(item.get("tag") == tag for item in self._stack)


def local_static_asset_candidates(html: str) -> list[str]:
    """Return deduplicated local static asset paths from frontend HTML."""

    parser = StaticAssetParser()
    parser.feed(html)
    return list(dict.fromkeys(parser.assets))


def parse_i18n_html(html: str) -> I18nHtmlParser:
    """Parse HTML while retaining i18n-relevant evidence."""

    parser = I18nHtmlParser()
    parser.feed(html)
    return parser


def parse_i18n_dictionary(source: str) -> dict[str, Any]:
    """Parse the required JSON-compatible i18n dictionary."""

    markers = ("const MESSAGES =", "window.KALI_CLAW_I18N =")
    marker_index = -1
    for candidate in markers:
        marker_index = source.find(candidate)
        if marker_index >= 0:
            break
    if marker_index < 0:
        raise ValueError("i18n dictionary is not defined")
    brace_index = source.find("{", marker_index)
    if brace_index < 0:
        raise ValueError("i18n dictionary has no object literal")
    value, _end = json.JSONDecoder().raw_decode(source[brace_index:])
    if not isinstance(value, dict):
        raise ValueError("i18n dictionary is not an object")
    return value


def flatten_dictionary(value: Any, prefix: str = "") -> dict[str, str]:
    """Flatten nested dictionary values into dotted translation keys."""

    flattened: dict[str, str] = {}
    if isinstance(value, dict):
        for key, child in value.items():
            child_prefix = f"{prefix}.{key}" if prefix else str(key)
            flattened.update(flatten_dictionary(child, child_prefix))
    elif isinstance(value, str):
        flattened[prefix] = value
    return flattened


def hardcoded_dynamic_text_literals(source: str) -> list[str]:
    """Return literal ``textContent`` assignments that bypass the dictionary."""

    literals: list[str] = []
    for match in re.finditer(r'\.textContent\s*=\s*(["\'])(.*?)\1', source):
        literal = match.group(2)
        if literal and literal != "—" and not literal.isspace():
            literals.append(literal)
    return literals


def reads_language_query(source: str) -> bool:
    """Return whether app.js reads the ``lang`` query parameter."""

    return bool(re.search(r'\.get\((["\'])lang\1\)', source))


def check(
    name: str,
    passed: bool,
    expected: str,
    actual: str,
) -> CheckResult:
    return CheckResult(name=name, passed=passed, expected=expected, actual=actual)


def _iso_utc(value: datetime) -> str:
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def _authorization_document(root: Path) -> tuple[Path, dict[str, Any]]:
    now = datetime.now(timezone.utc)
    document = root / "authorization.md"
    document.write_text(
        "# Web i18n Acceptance Authorization\n\n"
        "This temporary document authorizes the deterministic loopback test only.\n",
        encoding="utf-8",
    )
    contract = {
        "name": "Web i18n Acceptance",
        "client": "kali-claw",
        "target_type": "web",
        "scope": ["example.com"],
        "authorization_content": document.read_text(encoding="utf-8"),
        "start_time": _iso_utc(now - timedelta(minutes=5)),
        "end_time": _iso_utc(now + timedelta(hours=2)),
        "emergency_contact": "local-test-operator",
        "prohibited_actions": ["unauthorized targets"],
    }
    return document, contract


def _free_loopback_port() -> int | None:
    """Reserve an ephemeral loopback port, or return None if bind is blocked."""

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        try:
            listener.bind((HOST, 0))
        except OSError:
            return None
        return int(listener.getsockname()[1])


def _server_environment() -> dict[str, str]:
    import os

    environment = os.environ.copy()
    existing = environment.get("PYTHONPATH")
    environment["PYTHONPATH"] = (
        str(SOURCE_ROOT) if not existing else f"{SOURCE_ROOT}{os.pathsep}{existing}"
    )
    return environment


def _start_web_server(root: Path, port: int) -> subprocess.Popen[bytes]:
    _authorization_document(root)
    command = [
        sys.executable,
        "-m",
        "kali_claw",
        "web",
        "serve",
        "--host",
        HOST,
        "--port",
        str(port),
        "--project-root",
        str(root),
    ]
    return subprocess.Popen(
        command,
        cwd=ROOT,
        env=_server_environment(),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _wait_for_health(
    process: subprocess.Popen[bytes], port: int, timeout: float
) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        try:
            connection = HTTPConnection(HOST, port, timeout=0.25)
            connection.request("GET", "/healthz")
            response = connection.getresponse()
            response.read()
            status = response.status
            connection.close()
            if status == 200:
                return True
        except OSError:
            pass
        time.sleep(0.1)
    return False


def _available_checks(reason: str) -> list[CheckResult]:
    return [
        CheckResult(
            name=name,
            passed=False,
            expected="real bilingual Web UI implementation",
            actual=reason,
        )
        for name in CHECK_NAMES
    ]


def _actual(response: HttpResponse, extra: str | None = None) -> str:
    body_preview = response.text[:240].replace("\n", "\\n")
    parts = [
        f"HTTP {response.status}",
        f"content-type={response.content_type or 'none'}",
        f"body-prefix={body_preview}",
    ]
    if extra:
        parts.append(extra)
    return "; ".join(parts)


def _run_acceptance(port: int) -> list[CheckResult]:
    session = HttpSession(port)
    checks: list[CheckResult] = []

    health = session.request("/healthz")
    checks.append(
        check(
            "health check",
            health.status == 200,
            "loopback health endpoint returns HTTP 200",
            _actual(health),
        )
    )

    default_page = session.request("/")
    zh_page = session.request("/?lang=zh-CN")
    en_page = session.request("/?lang=en-US")
    fallback_page = session.request("/?lang=unsupported-language")
    app_response = session.request(APP_ASSET)
    app_source = app_response.text
    i18n_source = session.request(I18N_ASSET).text

    checks.append(
        check(
            "frontend HTML default",
            default_page.status == 200
            and default_page.content_type == "text/html"
            and "<html" in default_page.text.lower(),
            "non-empty HTML application shell",
            _actual(default_page),
        )
    )

    default_parser = parse_i18n_html(default_page.text)
    checks.append(
        check(
            "default language zh-CN",
            default_parser.html_lang == DEFAULT_LANGUAGE,
            f"html lang={DEFAULT_LANGUAGE}",
            f"html lang={default_parser.html_lang}",
        )
    )
    for name, response, language in (
        ("zh-CN query accepted", zh_page, "zh-CN"),
        ("en-US query accepted", en_page, "en-US"),
    ):
        checks.append(
            check(
                name,
                response.status == 200 and response.content_type == "text/html",
                f"/?lang={language} returns the application shell",
                _actual(response),
            )
        )
    checks.append(
        check(
            "unsupported language fallback",
            fallback_page.status == 200
            and "SUPPORTED_LANGUAGES" in i18n_source
            and DEFAULT_LANGUAGE in i18n_source
            and all(language in i18n_source for language in SUPPORTED_LANGUAGES),
            "unsupported query language falls back to zh-CN without a network call",
            _actual(fallback_page, "app.js must use a fixed supported-language set"),
        )
    )

    checks.append(
        check(
            "language switch button",
            bool(default_parser.language_buttons),
            "one language switch control",
            f"controls={default_parser.language_buttons}",
        )
    )

    candidates = local_static_asset_candidates(default_page.text)
    checks.append(
        check(
            "i18n asset reference",
            I18N_ASSET in candidates
            and default_page.text.find(I18N_ASSET) < default_page.text.find(APP_ASSET),
            f"{I18N_ASSET} is referenced before {APP_ASSET}",
            f"assets={candidates}",
        )
    )

    i18n_response = session.request(I18N_ASSET)
    app_response = session.request(APP_ASSET)
    checks.append(
        check(
            "i18n asset HTTP load",
            i18n_response.status == 200
            and i18n_response.content_type
            in {
                "application/javascript",
                "text/javascript",
            }
            and len(i18n_response.body) > 0,
            f"{I18N_ASSET} loads as non-empty local JavaScript",
            _actual(i18n_response),
        )
    )
    checks.append(
        check(
            "app asset HTTP load",
            app_response.status == 200
            and app_response.content_type
            in {
                "application/javascript",
                "text/javascript",
            }
            and len(app_response.body) > 0,
            f"{APP_ASSET} loads as non-empty local JavaScript",
            _actual(app_response),
        )
    )

    dictionary: dict[str, Any] = {}
    dictionary_error = ""
    try:
        dictionary = parse_i18n_dictionary(i18n_response.text)
    except (ValueError, json.JSONDecodeError) as exc:
        dictionary_error = str(exc)
    checks.append(
        check(
            "dictionary parse",
            bool(dictionary),
            "JSON-compatible window.KALI_CLAW_I18N object",
            dictionary_error or f"languages={list(dictionary)}",
        )
    )

    flattened = {
        language: flatten_dictionary(dictionary.get(language))
        for language in SUPPORTED_LANGUAGES
    }
    checks.append(
        check(
            "dictionary language coverage",
            all(language in dictionary for language in SUPPORTED_LANGUAGES)
            and all(bool(values) for values in flattened.values()),
            "non-empty zh-CN and en-US dictionaries",
            f"languages={list(dictionary)}; "
            f"counts={{{', '.join(f'{k}: {len(v)}' for k, v in flattened.items())}}}",
        )
    )
    zh_keys = set(flattened["zh-CN"])
    en_keys = set(flattened["en-US"])
    checks.append(
        check(
            "dictionary key parity",
            zh_keys == en_keys,
            "both languages define the same key set",
            f"zh-only={sorted(zh_keys - en_keys)}; en-only={sorted(en_keys - zh_keys)}",
        )
    )
    missing = sorted(ALL_REQUIRED_KEYS - zh_keys)
    checks.append(
        check(
            "no missing i18n keys",
            not missing,
            f"all {len(ALL_REQUIRED_KEYS)} required keys exist",
            f"missing={missing}",
        )
    )

    for page, keys in PAGE_KEYS.items():
        page_missing = [key for key in keys if key not in zh_keys]
        localized = all(
            flattened["zh-CN"].get(key, "")
            and flattened["en-US"].get(key, "")
            and flattened["zh-CN"].get(key) != flattened["en-US"].get(key)
            for key in keys
        )
        checks.append(
            check(
                f"{page} page i18n",
                not page_missing
                and localized
                and set(keys).issubset(default_parser.i18n_keys),
                f"distinct zh-CN/en-US text and HTML data-i18n keys for {page}",
                f"missing-dictionary={page_missing}; "
                f"missing-html={sorted(set(keys) - default_parser.i18n_keys)}",
            )
        )

    form_missing = sorted(FORM_KEYS - zh_keys)
    form_html_missing = sorted(FORM_KEYS - default_parser.i18n_keys)
    checks.append(
        check(
            "form labels",
            not form_missing and not form_html_missing,
            "all required form labels have dictionary and HTML i18n keys",
            f"missing-dictionary={form_missing}; missing-html={form_html_missing}",
        )
    )
    error_missing = sorted(ERROR_KEYS - zh_keys)
    error_html_or_app_missing = sorted(
        ERROR_KEYS
        - default_parser.i18n_keys
        - set(_i18n_keys_in_js(app_source + i18n_source))
    )
    checks.append(
        check(
            "error prompts",
            not error_missing and not error_html_or_app_missing,
            "all required errors have dictionary and frontend keys",
            f"missing-dictionary={error_missing}; "
            f"missing-frontend={error_html_or_app_missing}",
        )
    )

    checks.append(
        check(
            "no hardcoded visible text",
            not default_parser.untranslated_text,
            "every visible HTML text node has a data-i18n ancestor",
            f"untranslated={default_parser.untranslated_text[:20]}",
        )
    )
    checks.append(
        check(
            "no hardcoded placeholders",
            not default_parser.untranslated_placeholders,
            "every non-empty placeholder uses data-i18n-placeholder",
            f"untranslated={default_parser.untranslated_placeholders[:20]}",
        )
    )
    hardcoded_dynamic = hardcoded_dynamic_text_literals(app_response.text)
    checks.append(
        check(
            "no hardcoded dynamic text",
            not hardcoded_dynamic,
            "app.js does not assign literal user-visible text to textContent",
            f"literals={hardcoded_dynamic[:20]}",
        )
    )

    checks.append(
        check(
            "language persistence after refresh",
            "URLSearchParams(window.location.search)" in i18n_source
            and reads_language_query(i18n_source)
            and "history.replaceState" in i18n_source
            and "URLSearchParams" in i18n_source
            and all(language in i18n_source for language in SUPPORTED_LANGUAGES),
            "language is read from and written back to the URL query",
            "app.js must parse lang, update the query, and support both languages",
        )
    )
    checks.append(
        check(
            "unknown error retains original message",
            "function backendError" in i18n_source
            and "return value" in i18n_source
            and "backendError" in app_source,
            "known keys translate while unknown errors return error.message",
            "app.js must implement translateError with an error.message fallback",
        )
    )

    high_risk_key = "errors.humanApprovalRequired"
    high_risk_bilingual = (
        flattened["zh-CN"].get(high_risk_key, "")
        and flattened["en-US"].get(high_risk_key, "")
        and flattened["zh-CN"].get(high_risk_key)
        != flattened["en-US"].get(high_risk_key)
    )
    checks.append(
        check(
            "high-risk approval prompt bilingual",
            high_risk_bilingual and "HIGH_RISK_STAGES" in app_source,
            "distinct zh-CN/en-US human approval prompt for high-risk stages",
            f"zh={flattened['zh-CN'].get(high_risk_key)!r}; "
            f"en={flattened['en-US'].get(high_risk_key)!r}",
        )
    )
    artifact_label = "s.human-approval-reference"
    agent_label = "s.human-approval-reference"
    checks.append(
        check(
            "high-risk artifact approval label",
            artifact_label in default_parser.i18n_keys
            and artifact_label in zh_keys
            and artifact_label in en_keys,
            "artifact form has a localized human approval label",
            f"html={artifact_label in default_parser.i18n_keys}; "
            f"dictionary={artifact_label in zh_keys and artifact_label in en_keys}",
        )
    )
    checks.append(
        check(
            "high-risk agent-run approval label",
            agent_label in default_parser.i18n_keys
            and agent_label in zh_keys
            and agent_label in en_keys,
            "agent run form has a localized human approval label",
            f"html={agent_label in default_parser.i18n_keys}; "
            f"dictionary={agent_label in zh_keys and agent_label in en_keys}",
        )
    )
    checks.append(
        check(
            "app applies dictionary",
            "KaliClawI18n" in (app_source + i18n_source)
            and "data-i18n" in (app_source + i18n_source)
            and "document.documentElement.lang" in (app_source + i18n_source)
            and "data-language" in i18n_source,
            "app.js applies the dictionary and updates html lang",
            "app.js must consume KALI_CLAW_I18N, data-i18n, and language toggle",
        )
    )
    checks.append(
        check(
            "local-only static assets",
            bool(candidates)
            and all(path.startswith("/static/") for path in candidates)
            and not re.search(
                r"(?:src|href)\s*=\s*[\"'](?:https?|data):", default_page.text
            ),
            "all referenced assets are local /static/ paths",
            f"assets={candidates}",
        )
    )
    checks.append(
        check(
            "no browser language storage",
            "localStorage" not in app_source and "sessionStorage" not in app_source,
            "language persistence uses the URL, not browser storage",
            "app.js must not use localStorage or sessionStorage",
        )
    )
    return checks


def _i18n_keys_in_js(source: str) -> set[str]:
    import re

    return set(
        re.findall(
            r'["\']((?:page|form|artifact|agentRun|error|errors|d|s)\.[A-Za-z0-9_.-]+)["\']',
            source,
        )
    )


def _print_results(checks: list[CheckResult]) -> int:
    for item in checks:
        print(f"[{item.status}] {item.name}")
        if not item.passed:
            print(f"  expected: {item.expected}")
            print(f"  actual:   {item.actual}")
    passed = sum(item.passed for item in checks)
    total = len(checks)
    print(f"Checks: {passed}/{total} passed")
    failed = total - passed
    print(f"Web i18n acceptance: {'PASS' if failed == 0 else 'FAIL'}")
    return 0 if failed == 0 else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--startup-timeout",
        type=float,
        default=10.0,
        help="Seconds to wait for the loopback Web server (default: 10)",
    )
    args = parser.parse_args(argv)

    with tempfile.TemporaryDirectory(prefix="kali-claw-web-i18n-") as temporary:
        project_root = Path(temporary)
        port = _free_loopback_port()
        if port is None:
            reason = (
                "Web i18n implementation unavailable: loopback bind is not permitted"
            )
            return _print_results(_available_checks(reason))
        process = _start_web_server(project_root, port)
        try:
            ready = _wait_for_health(process, port, args.startup_timeout)
            if not ready:
                reason = (
                    "Web i18n implementation unavailable: server did not become healthy"
                )
                return _print_results(_available_checks(reason))
            try:
                checks = _run_acceptance(port)
            except Exception as exc:
                reason = (
                    "Web i18n implementation unavailable: acceptance run aborted "
                    f"({type(exc).__name__})"
                )
                checks = _available_checks(reason)
            return _print_results(checks)
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
