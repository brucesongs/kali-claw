#!/usr/bin/env python3
"""Fail-closed acceptance checks for kali-claw Web UI v0.5.12-alpha.

The verifier starts the real local workbench on loopback, seeds deterministic
project state through existing product paths, and exercises the v0.5.12-alpha
coverage-remediation and evidence-failure contract.  It uses only Python's
standard-library HTTP client and never contacts an external model or target.

Required v0.5.12-alpha contract:

* Version metadata is ``0.5.12a1`` / ``v0.5.12-alpha``.
* Coverage reports expose uncovered in-scope endpoints.
* ``POST /api/projects/{id}/coverage/tasks`` creates a task for one endpoint.
* ``GET /api/projects/{id}/coverage/tasks`` lists tasks.
* ``POST /api/projects/{id}/coverage/tasks/status`` updates task status.
* Unknown and tampered evidence reads fail closed without framed raw output.
* The frontend has a Coverage Tasks page and a text-only evidence failure view.
* New UI text exists in both ``zh-CN`` and ``en-US`` dictionaries.
* Static assets remain local and language state uses no browser storage.

Any unavailable implementation, endpoint, page, or bilingual string makes the
corresponding check fail.  The script never downgrades a failure to a warning.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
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


ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = ROOT / "src"
HOST = "127.0.0.1"
EXPECTED_PACKAGE_VERSION = "0.5.12a1"
EXPECTED_DISPLAY_VERSION = "v0.5.12-alpha"
COVERAGE_PATH = "/api/projects/{project_id}/assets/coverage"
COVERAGE_TASKS_PATH = "/api/projects/{project_id}/coverage/tasks"
COVERAGE_TASK_STATUS_PATH = "/api/projects/{project_id}/coverage/tasks/status"
EVIDENCE_DETAIL_PATH = "/api/projects/{project_id}/evidence/{evidence_id}"
SUPPORTED_LANGUAGES = ("zh-CN", "en-US")
BASE64_FIELD = "content_base64"

CHECK_NAMES = (
    "health and version",
    "package version",
    "session and CSRF",
    "project create",
    "coverage fixture seeded",
    "uncovered endpoint response",
    "uncovered endpoint model",
    "coverage task create endpoint",
    "coverage task create response",
    "coverage task list endpoint",
    "coverage task list response",
    "coverage task status endpoint",
    "coverage task status response",
    "coverage task status history",
    "coverage task rejects unknown asset",
    "coverage task rejects invalid status",
    "coverage task rejects duplicate endpoint",
    "evidence detail success path",
    "evidence unknown ID failure",
    "evidence tampered output failure",
    "evidence failure omits untrusted output",
    "evidence failure is sanitized",
    "evidence failure requires session",
    "frontend coverage tasks page",
    "frontend evidence failure view",
    "frontend task create API support",
    "frontend task list API support",
    "frontend task status API support",
    "frontend coverage API support",
    "frontend evidence API support",
    "frontend failure text only",
    "frontend default Chinese",
    "frontend English query",
    "i18n dictionary languages",
    "i18n dictionary key parity",
    "coverage task bilingual keys",
    "evidence failure bilingual keys",
    "local-only static assets",
    "no browser language storage",
)


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "")

    @property
    def json(self) -> Any:
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None


@dataclass(frozen=True)
class CheckResult:
    name: str
    passed: bool
    expected: str
    actual: str

    @property
    def status(self) -> str:
        return "PASS" if self.passed else "FAIL"


class HttpSession:
    def __init__(self, port: int) -> None:
        self.port = port
        self.cookies: dict[str, str] = {}
        self.csrf_token: str | None = None

    def request(
        self,
        path: str,
        method: str = "GET",
        payload: Any | None = None,
        headers: dict[str, str] | None = None,
    ) -> HttpResponse:
        request_headers = {"Accept": "application/json"}
        if headers:
            request_headers.update(headers)
        body: bytes | None = None
        if payload is not None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            request_headers["Content-Type"] = "application/json"
        if self.csrf_token and method != "GET":
            request_headers["X-CSRF-Token"] = self.csrf_token
        if self.cookies:
            request_headers["Cookie"] = "; ".join(
                f"{name}={value}" for name, value in self.cookies.items()
            )
        connection = HTTPConnection(HOST, self.port, timeout=8)
        try:
            connection.request(method, path, body=body, headers=request_headers)
            response = connection.getresponse()
            raw_headers = {key.lower(): value for key, value in response.getheaders()}
            raw_body = response.read()
        finally:
            connection.close()
        result = HttpResponse(response.status, raw_headers, raw_body)
        self._store_cookies(result.headers.get("set-cookie", ""))
        return result

    def establish(self) -> HttpResponse:
        response = self.request("/api/session")
        document = response.json
        if isinstance(document, dict):
            token = (
                document.get("csrf")
                or document.get("csrf_token")
                or document.get("csrfToken")
            )
            if isinstance(token, str) and token:
                self.csrf_token = token
        return response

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
    def __init__(self) -> None:
        super().__init__()
        self.assets: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        wanted = {"script": "src", "link": "href"}
        attribute_name = wanted.get(tag.lower())
        if attribute_name is None:
            return
        values = dict(attrs)
        value = values.get(attribute_name)
        if value and value.startswith("/static/"):
            self.assets.append(value)


def _available_checks(reason: str) -> list[CheckResult]:
    expected = f"real {EXPECTED_DISPLAY_VERSION} Web UI implementation"
    return [CheckResult(name, False, expected, reason) for name in CHECK_NAMES]


def _check(name: str, passed: bool, expected: str, actual: str) -> CheckResult:
    return CheckResult(name, bool(passed), expected, actual)


def _safe_json(response: HttpResponse) -> Any:
    return response.json


def _actual(response: HttpResponse, body: Any = None) -> str:
    parts = [
        f"HTTP {response.status}",
        f"content-type={response.content_type or 'none'}",
    ]
    if body is not None:
        parts.append(f"body={json.dumps(body, ensure_ascii=False, sort_keys=True)}")
    return "; ".join(parts)


def _free_loopback_port() -> int | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind((HOST, 0))
            return int(sock.getsockname()[1])
    except OSError:
        return None


def _start_web_server(project_root: Path, port: int) -> subprocess.Popen[bytes]:
    environment = dict(os.environ)
    existing = environment.get("PYTHONPATH")
    environment["PYTHONPATH"] = (
        str(SOURCE_ROOT) if not existing else f"{SOURCE_ROOT}{os.pathsep}{existing}"
    )
    return subprocess.Popen(
        [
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
            str(project_root),
        ],
        cwd=ROOT,
        env=environment,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _wait_for_health(
    process: subprocess.Popen[bytes], port: int, timeout_seconds: float
) -> HttpResponse | None:
    deadline = time.monotonic() + timeout_seconds
    last_response: HttpResponse | None = None
    while process.poll() is None and time.monotonic() < deadline:
        try:
            connection = HTTPConnection(HOST, port, timeout=1)
            try:
                connection.request(
                    "GET", "/healthz", headers={"Accept": "application/json"}
                )
                response = connection.getresponse()
                body = response.read()
                headers = {key.lower(): value for key, value in response.getheaders()}
                last_response = HttpResponse(response.status, headers, body)
            finally:
                connection.close()
            if last_response.status == 200:
                return last_response
        except OSError:
            pass
        time.sleep(0.1)
    return last_response


def _package_version() -> str:
    environment = dict(os.environ)
    existing = environment.get("PYTHONPATH")
    environment["PYTHONPATH"] = (
        str(SOURCE_ROOT) if not existing else f"{SOURCE_ROOT}{os.pathsep}{existing}"
    )
    completed = subprocess.run(
        [sys.executable, "-m", "kali_claw", "--version"],
        cwd=ROOT,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=10,
        check=False,
    )
    return completed.stdout.strip() if completed.returncode == 0 else ""


def _project_payload(name: str, output: str) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    return {
        "name": name,
        "client": "Local Acceptance",
        "target_type": "web",
        "scope": ["example.test"],
        "authorization_content": (
            "local deterministic authorization for v0.5.6 acceptance\n"
        ),
        "start_time": (now - timedelta(days=1)).isoformat(),
        "end_time": (now + timedelta(days=365)).isoformat(),
        "emergency_contact": "local operator",
        "prohibited_actions": [],
        "output": output,
    }


def _artifact_content(destination: str) -> bytes:
    if destination.endswith(".json"):
        return (
            json.dumps(
                {
                    "destination": destination,
                    "source": "v0.5.6 acceptance",
                    "limitations": ["deterministic test fixture"],
                },
                indent=2,
                sort_keys=True,
            )
            + "\n"
        ).encode("utf-8")
    return (
        f"# v0.5.6 acceptance artifact: {destination}\n\nLocal deterministic data.\n"
    ).encode("utf-8")


def _artifact_payload(stage: str, destination: str) -> dict[str, Any]:
    return {
        "stage": stage,
        "destination": destination,
        BASE64_FIELD: base64.b64encode(_artifact_content(destination)).decode("ascii"),
    }


def _submit_artifact(
    session: HttpSession, project_id: str, stage: str, destination: str
) -> tuple[HttpResponse, Any]:
    response = session.request(
        f"/api/projects/{project_id}/artifacts",
        method="POST",
        payload=_artifact_payload(stage, destination),
    )
    return response, _safe_json(response)


def _seed_asset_fixture(project_root: Path, output: str) -> dict[str, Any] | None:
    """Seed a deterministic, in-scope, uncovered endpoint through the product CLI."""

    project_path = project_root / output
    environment = dict(os.environ)
    existing = environment.get("PYTHONPATH")
    environment["PYTHONPATH"] = (
        str(SOURCE_ROOT) if not existing else f"{SOURCE_ROOT}{os.pathsep}{existing}"
    )
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "kali_claw",
            "asset",
            "add",
            "--project",
            str(project_path),
            "--observation",
            "https://example.test/login",
            "--source",
            "v056-web-acceptance",
            "--format",
            "json",
        ],
        cwd=ROOT,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=15,
        check=False,
    )
    if completed.returncode != 0:
        return None
    try:
        document = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return None
    return document if isinstance(document, dict) else None


def _parse_messages_dictionary(source: str) -> dict[str, dict[str, str]]:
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
        document = json.loads(source[start:end])
    except json.JSONDecodeError:
        return {}
    return document if isinstance(document, dict) else {}


def _local_static_assets(html: str) -> list[str]:
    parser = StaticAssetParser()
    try:
        parser.feed(html)
    except Exception:
        return []
    return parser.assets


def _frontend_route_present(app_source: str, path: str) -> bool:
    if "/api/projects/" not in app_source:
        return False
    suffix = path.partition("{project_id}")[2].split("{", 1)[0]
    return suffix in app_source


def _run_acceptance(port: int, project_root: Path) -> list[CheckResult]:
    checks: list[CheckResult] = []
    session = HttpSession(port)

    health = session.request("/healthz")
    health_body = _safe_json(health)
    checks.append(
        _check(
            "health and version",
            health.status == 200
            and isinstance(health_body, dict)
            and health_body.get("version") == EXPECTED_DISPLAY_VERSION,
            f"HTTP 200 and version={EXPECTED_DISPLAY_VERSION}",
            _actual(health, health_body),
        )
    )
    package_version = _package_version()
    checks.append(
        _check(
            "package version",
            package_version == f"kali-claw {EXPECTED_PACKAGE_VERSION}",
            f"CLI package version is kali-claw {EXPECTED_PACKAGE_VERSION}",
            f"actual={package_version or 'unavailable'}",
        )
    )

    session_response = session.establish()
    checks.append(
        _check(
            "session and CSRF",
            session_response.status == 200
            and bool(session.csrf_token)
            and bool(session.cookies),
            "session cookie and CSRF token are issued",
            _actual(session_response, _safe_json(session_response)),
        )
    )

    output = "projects/v056-web-acceptance"
    create_response = session.request(
        "/api/projects",
        method="POST",
        payload=_project_payload("v056 Web Acceptance", output),
    )
    create_body = _safe_json(create_response)
    project = create_body.get("project", {}) if isinstance(create_body, dict) else {}
    project_id = str(project.get("project_id", "")) if isinstance(project, dict) else ""
    checks.append(
        _check(
            "project create",
            create_response.status in {200, 201} and bool(project_id),
            "project is created and returns project_id",
            _actual(create_response, create_body),
        )
    )

    fixture = _seed_asset_fixture(project_root, output)
    checks.append(
        _check(
            "coverage fixture seeded",
            isinstance(fixture, dict)
            and fixture.get("asset_count", 0) >= 1
            and isinstance(fixture.get("created"), list)
            and bool(fixture.get("created")),
            "one deterministic in-scope endpoint exists",
            f"fixture={fixture}",
        )
    )

    coverage_response = session.request(COVERAGE_PATH.format(project_id=project_id))
    coverage_body = _safe_json(coverage_response)
    coverage = (
        coverage_body.get("coverage", {})
        if isinstance(coverage_body, dict)
        and isinstance(coverage_body.get("coverage"), dict)
        else {}
    )
    uncovered = coverage.get(
        "uncovered_endpoints", coverage.get("untested_endpoints", [])
    )
    if not isinstance(uncovered, list):
        uncovered = []
    first_uncovered = uncovered[0] if uncovered and isinstance(uncovered[0], dict) else {}
    asset_id = str(first_uncovered.get("asset_id", "")) if first_uncovered else ""
    endpoint_value = str(first_uncovered.get("value", "")) if first_uncovered else ""
    checks.append(
        _check(
            "uncovered endpoint response",
            coverage_response.status == 200 and isinstance(coverage_body, dict),
            "coverage response is a JSON object",
            _actual(coverage_response, coverage_body),
        )
    )
    checks.append(
        _check(
            "uncovered endpoint model",
            bool(asset_id)
            and bool(endpoint_value)
            and endpoint_value.startswith("https://example.test/")
            and coverage.get("denominator") == 1
            and coverage.get("numerator") == 0
            and coverage.get("coverage_percent") == 0.0,
            "one in-scope endpoint is explicitly uncovered",
            json.dumps(coverage, ensure_ascii=False, sort_keys=True),
        )
    )

    task_payload = {
        "asset_id": asset_id,
        "reason": "uncovered in-scope endpoint",
        "action": "run a scoped verification and bind evidence",
    }
    task_response = session.request(
        COVERAGE_TASKS_PATH.format(project_id=project_id),
        method="POST",
        payload=task_payload,
    )
    task_body = _safe_json(task_response)
    task = (
        task_body.get("task", {})
        if isinstance(task_body, dict) and isinstance(task_body.get("task"), dict)
        else {}
    )
    task_id = str(task.get("task_id", task.get("id", ""))) if task else ""
    checks.append(
        _check(
            "coverage task create endpoint",
            task_response.status in {200, 201},
            f"POST {COVERAGE_TASKS_PATH} is available",
            _actual(task_response, task_body),
        )
    )
    checks.append(
        _check(
            "coverage task create response",
            bool(task_id)
            and task.get("asset_id") == asset_id
            and task.get("status") == "open"
            and task.get("reason") == task_payload["reason"]
            and task.get("action") == task_payload["action"],
            "created task is open and echoes asset, reason, and action",
            _actual(task_response, task_body),
        )
    )

    list_response = session.request(COVERAGE_TASKS_PATH.format(project_id=project_id))
    list_body = _safe_json(list_response)
    tasks = (
        list_body.get("tasks", [])
        if isinstance(list_body, dict) and isinstance(list_body.get("tasks"), list)
        else []
    )
    listed_task = next(
        (
            item
            for item in tasks
            if isinstance(item, dict) and str(item.get("task_id", item.get("id", ""))) == task_id
        ),
        {},
    )
    checks.append(
        _check(
            "coverage task list endpoint",
            list_response.status == 200,
            f"GET {COVERAGE_TASKS_PATH} is available",
            _actual(list_response, list_body),
        )
    )
    checks.append(
        _check(
            "coverage task list response",
            bool(listed_task)
            and listed_task.get("status") == "open"
            and listed_task.get("asset_id") == asset_id,
            "task list contains the created open task",
            _actual(list_response, list_body),
        )
    )

    status_response = session.request(
        COVERAGE_TASK_STATUS_PATH.format(project_id=project_id),
        method="POST",
        payload={
            "task_id": task_id,
            "status": "in_progress",
            "note": "operator started the scoped remediation",
        },
    )
    status_body = _safe_json(status_response)
    updated_task = (
        status_body.get("task", status_body.get("coverage_task", {}))
        if isinstance(status_body, dict)
        else {}
    )
    checks.append(
        _check(
            "coverage task status endpoint",
            status_response.status in {200, 201},
            f"POST {COVERAGE_TASK_STATUS_PATH} is available",
            _actual(status_response, status_body),
        )
    )
    history = updated_task.get("history", status_body.get("history", []))
    checks.append(
        _check(
            "coverage task status response",
            isinstance(updated_task, dict)
            and updated_task.get("status") == "in_progress"
            and updated_task.get("task_id", updated_task.get("id")) == task_id,
            "task status is updated to in_progress",
            _actual(status_response, status_body),
        )
    )
    checks.append(
        _check(
            "coverage task status history",
            isinstance(history, list)
            and len(history) >= 2
            and all(isinstance(item, dict) for item in history)
            and any(item.get("status") == "open" for item in history)
            and any(item.get("status") == "in_progress" for item in history),
            "status update appends open and in_progress history entries",
            f"history={history}",
        )
    )

    unknown_asset_response = session.request(
        COVERAGE_TASKS_PATH.format(project_id=project_id),
        method="POST",
        payload={
            "asset_id": "endpoint:https://missing.example.test/",
            "reason": "must fail",
            "action": "must fail",
        },
    )
    checks.append(
        _check(
            "coverage task rejects unknown asset",
            unknown_asset_response.status in {400, 404, 422},
            "a task cannot be created for an unknown asset",
            _actual(unknown_asset_response, _safe_json(unknown_asset_response)),
        )
    )
    invalid_status_response = session.request(
        COVERAGE_TASK_STATUS_PATH.format(project_id=project_id),
        method="POST",
        payload={"task_id": task_id, "status": "deleted"},
    )
    checks.append(
        _check(
            "coverage task rejects invalid status",
            invalid_status_response.status in {400, 404, 422},
            "unsupported status transitions are rejected",
            _actual(invalid_status_response, _safe_json(invalid_status_response)),
        )
    )
    duplicate_response = session.request(
        COVERAGE_TASKS_PATH.format(project_id=project_id),
        method="POST",
        payload=task_payload,
    )
    duplicate_body = _safe_json(duplicate_response)
    duplicate_task = (
        duplicate_body.get("task", {})
        if isinstance(duplicate_body, dict) and isinstance(duplicate_body.get("task"), dict)
        else {}
    )
    checks.append(
        _check(
            "coverage task rejects duplicate endpoint",
            duplicate_response.status in {200, 201, 409, 422}
            and (
                duplicate_response.status in {409, 422}
                or (
                    str(duplicate_task.get("task_id", duplicate_task.get("id", ""))) == task_id
                    and duplicate_body.get("created") is False
                )
            ),
            "the same endpoint is not duplicated into a new task",
            _actual(duplicate_response, duplicate_body),
        )
    )

    first_artifact, first_body = _submit_artifact(
        session, project_id, "recon", "recon/recon-report.md"
    )
    artifact = first_body.get("artifact", {}) if isinstance(first_body, dict) else {}
    evidence_id = str(artifact.get("evidence_id", "")) if isinstance(artifact, dict) else ""
    evidence_path = EVIDENCE_DETAIL_PATH.format(
        project_id=project_id, evidence_id=evidence_id
    )
    evidence_response = session.request(evidence_path)
    evidence_body = _safe_json(evidence_response)
    checks.append(
        _check(
            "evidence detail success path",
            evidence_response.status == 200
            and isinstance(evidence_body, dict)
            and bool(evidence_body.get("framed_output"))
            and evidence_body.get("integrity") == "verified",
            "a valid evidence read still returns framed, verified output",
            _actual(evidence_response, evidence_body),
        )
    )

    unknown_evidence = session.request(
        EVIDENCE_DETAIL_PATH.format(project_id=project_id, evidence_id="EV-9999")
    )
    unknown_body = _safe_json(unknown_evidence)
    checks.append(
        _check(
            "evidence unknown ID failure",
            unknown_evidence.status == 404
            and isinstance(unknown_body, dict)
            and bool(unknown_body.get("error"))
            and "not found" in str(unknown_body.get("error", "")).lower(),
            "unknown evidence IDs return HTTP 404 with a clear error",
            _actual(unknown_evidence, unknown_body),
        )
    )

    raw_path = project_root / output / "recon" / "recon-report.md"
    if raw_path.is_file():
        raw_path.write_bytes(raw_path.read_bytes() + b"tampered\n")
    tampered = session.request(evidence_path)
    tampered_body = _safe_json(tampered)
    checks.append(
        _check(
            "evidence tampered output failure",
            tampered.status in {400, 409, 422}
            and isinstance(tampered_body, dict)
            and "hash mismatch" in str(tampered_body.get("error", "")).lower(),
            "a changed raw output is rejected with an integrity error",
            _actual(tampered, tampered_body),
        )
    )
    checks.append(
        _check(
            "evidence failure omits untrusted output",
            isinstance(tampered_body, dict)
            and not tampered_body.get("framed_output")
            and not tampered_body.get("raw_output")
            and not tampered_body.get("boundary_nonce"),
            "failure responses do not expose framed or raw output",
            _actual(tampered, tampered_body),
        )
    )
    failure_text = json.dumps(tampered_body, ensure_ascii=False)
    checks.append(
        _check(
            "evidence failure is sanitized",
            str(project_root) not in failure_text
            and str(SOURCE_ROOT) not in failure_text,
            "failure errors do not leak local absolute paths",
            _actual(tampered, tampered_body),
        )
    )

    unauthenticated = HttpSession(port)
    unauthenticated_failure = unauthenticated.request(evidence_path)
    checks.append(
        _check(
            "evidence failure requires session",
            unauthenticated_failure.status == 401,
            "evidence failure paths still require a local workbench session",
            _actual(unauthenticated_failure, _safe_json(unauthenticated_failure)),
        )
    )

    html_path = SOURCE_ROOT / "kali_claw" / "web_static" / "index.html"
    app_path = SOURCE_ROOT / "kali_claw" / "web_static" / "app.js"
    i18n_path = SOURCE_ROOT / "kali_claw" / "web_static" / "i18n.js"
    html_source = html_path.read_text(encoding="utf-8") if html_path.is_file() else ""
    app_source = app_path.read_text(encoding="utf-8") if app_path.is_file() else ""
    i18n_source = i18n_path.read_text(encoding="utf-8") if i18n_path.is_file() else ""

    root_response = session.request("/")
    app_response = session.request("/static/app.js")
    i18n_response = session.request("/static/i18n.js")
    default_language_present = (
        'const DEFAULT_LANGUAGE = "zh-CN"' in i18n_source
        or 'const DEFAULT_LANGUAGE = "zh-CN";' in i18n_source
    )
    language_query_logic = "URLSearchParams" in i18n_source and "lang" in i18n_source
    checks.append(
        _check(
            "frontend coverage tasks page",
            'id="view-coverage-tasks"' in html_source
            and 'data-view="coverage-tasks"' in html_source
            and 'id="coverage-task-form"' in html_source
            and 'id="coverage-task-table-body"' in html_source
            and 'id="coverage-task-status-form"' in html_source,
            "Coverage Tasks page has list, create, and status controls",
            f"html-marker={html_source.count('view-coverage-tasks')}",
        )
    )
    checks.append(
        _check(
            "frontend evidence failure view",
            'id="evidence-failure-result"' in html_source
            and "renderEvidenceFailure" in app_source,
            "evidence failures have a dedicated frontend view",
            f"html-marker={html_source.count('evidence-failure-result')}; "
            f"app-marker={app_source.count('renderEvidenceFailure')}",
        )
    )
    for name, path in (
        ("frontend task create API support", COVERAGE_TASKS_PATH),
        ("frontend task list API support", COVERAGE_TASKS_PATH),
        ("frontend task status API support", COVERAGE_TASK_STATUS_PATH),
        ("frontend coverage API support", COVERAGE_PATH),
        ("frontend evidence API support", EVIDENCE_DETAIL_PATH),
    ):
        checks.append(
            _check(
                name,
                _frontend_route_present(app_source, path),
                f"frontend references {path}",
                f"route-present={_frontend_route_present(app_source, path)}",
            )
        )

    failure_function = app_source[app_source.find("function renderEvidenceFailure") :]
    failure_function = failure_function[: failure_function.find("\n  function ", 1)]
    checks.append(
        _check(
            "frontend failure text only",
            bool(failure_function)
            and ".textContent" in failure_function
            and "innerHTML" not in failure_function
            and "insertAdjacentHTML" not in failure_function,
            "evidence failure rendering is text-only",
            f"function-present={bool(failure_function)}; text-content={'.textContent' in failure_function}",
        )
    )

    checks.append(
        _check(
            "frontend default Chinese",
            root_response.status == 200 and default_language_present,
            "root page is served and default language is zh-CN",
            f"http={root_response.status}; default={default_language_present}",
        )
    )
    english_response = session.request("/?lang=en-US")
    checks.append(
        _check(
            "frontend English query",
            english_response.status == 200 and language_query_logic,
            "English query is served and language query logic exists",
            f"http={english_response.status}; query-logic={language_query_logic}",
        )
    )

    dictionary = _parse_messages_dictionary(i18n_source)
    checks.append(
        _check(
            "i18n dictionary languages",
            all(language in dictionary for language in SUPPORTED_LANGUAGES),
            "both zh-CN and en-US dictionaries",
            f"languages={sorted(dictionary)}",
        )
    )
    parity = all(
        set(dictionary.get(language, {}))
        == set(dictionary.get(SUPPORTED_LANGUAGES[0], {}))
        for language in SUPPORTED_LANGUAGES
    )
    checks.append(
        _check(
            "i18n dictionary key parity",
            parity and all(dictionary.get(language) for language in SUPPORTED_LANGUAGES),
            "identical key sets in both languages",
            f"parity={parity}",
        )
    )
    coverage_keys = (
        "s.coverage-tasks",
        "s.create-coverage-task",
        "s.update-coverage-task-status",
        "d.coverageTaskCreated",
        "d.coverageTaskStatusUpdated",
    )
    evidence_keys = (
        "s.evidence-failure",
        "d.evidenceNotFound",
        "d.evidenceIntegrityFailed",
    )
    for name, keys in (
        ("coverage task", coverage_keys),
        ("evidence failure", evidence_keys),
    ):
        missing = {
            key
            for language in SUPPORTED_LANGUAGES
            for key in keys
            if key not in dictionary.get(language, {})
        }
        checks.append(
            _check(
                f"{name} bilingual keys",
                not missing,
                f"all {name} keys exist in both languages",
                f"missing={sorted(missing)}",
            )
        )

    assets = _local_static_assets(html_source)
    checks.append(
        _check(
            "local-only static assets",
            bool(assets)
            and app_response.status == 200
            and i18n_response.status == 200
            and all(asset.startswith("/static/") for asset in assets),
            "all static references are local /static paths",
            f"assets={assets}; app-HTTP={app_response.status}; i18n-HTTP={i18n_response.status}",
        )
    )
    forbidden_storage = ("localStorage", "sessionStorage", "document.cookie")
    checks.append(
        _check(
            "no browser language storage",
            not any(
                term in app_source or term in i18n_source for term in forbidden_storage
            ),
            "language state does not use browser storage",
            f"storage-terms={[term for term in forbidden_storage if term in app_source or term in i18n_source]}",
        )
    )
    return checks


def _print_results(checks: list[CheckResult]) -> int:
    for item in checks:
        print(f"[{item.status}] {item.name}")
        if not item.passed:
            print(f"  expected: {item.expected}")
            print(f"  actual:   {item.actual}")
    passed = sum(item.passed for item in checks)
    total = len(checks)
    print(f"Checks: {passed}/{total} passed")
    print(f"Web {EXPECTED_DISPLAY_VERSION} acceptance: {'PASS' if passed == total else 'FAIL'}")
    return 0 if passed == total else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--startup-timeout",
        type=float,
        default=10.0,
        help="Seconds to wait for the loopback Web server (default: 10)",
    )
    args = parser.parse_args(argv)

    with tempfile.TemporaryDirectory(prefix="kali-claw-web-v056-") as temporary:
        project_root = Path(temporary)
        port = _free_loopback_port()
        if port is None:
            reason = (
                f"{EXPECTED_DISPLAY_VERSION} implementation unavailable: "
                "loopback bind is not permitted"
            )
            return _print_results(_available_checks(reason))
        process = _start_web_server(project_root, port)
        try:
            health = _wait_for_health(process, port, args.startup_timeout)
            if health is None or health.status != 200:
                reason = (
                    f"{EXPECTED_DISPLAY_VERSION} implementation unavailable: "
                    "server did not become healthy"
                )
                return _print_results(_available_checks(reason))
            try:
                checks = _run_acceptance(port, project_root)
            except Exception as exc:
                reason = (
                    f"{EXPECTED_DISPLAY_VERSION} implementation unavailable: "
                    f"acceptance run aborted ({type(exc).__name__}: {exc})"
                )
                checks = _available_checks(reason)
            return _print_results(checks)
        finally:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)


if __name__ == "__main__":
    raise SystemExit(main())
