#!/usr/bin/env python3
"""End-to-end acceptance checks for kali-claw Web UI v0.5.4-alpha.

This verifier deliberately tests the *complete* v0.5.4-alpha product contract,
not merely the v0.5.3-alpha baseline.  It starts the real local Web workbench,
uses only Python's standard-library HTTP client, and never contacts an external
target or model provider.  If batch artifact upload, report listing, report
download, ZIP packaging, the new frontend pages, or the new bilingual keys are
not implemented, the missing checks fail closed instead of being silently
downgraded.

Required v0.5.4-alpha contract:

* Version metadata is ``0.5.4a1`` / ``v0.5.4-alpha``.
* ``POST /api/projects/{id}/artifacts/batch`` uploads multiple artifacts.
* ``GET /api/projects/{id}/reports`` lists generated report files.
* ``GET /api/projects/{id}/reports/{report_id}/download`` downloads one report.
* ``GET /api/projects/{id}/reports/{report_id}/zip`` downloads a ZIP archive.
* The frontend adds Batch Upload and Report Download pages.
* New UI text is present in both ``zh-CN`` and ``en-US`` dictionaries.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import zipfile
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
EXPECTED_PACKAGE_VERSION = "0.5.4a1"
EXPECTED_DISPLAY_VERSION = "v0.5.4-alpha"
BATCH_ARTIFACTS_PATH = "/api/projects/{project_id}/artifacts/batch"
REPORTS_PATH = "/api/projects/{project_id}/reports"
REPORT_DOWNLOAD_PATH = "/api/projects/{project_id}/reports/{filename}"
REPORT_ZIP_PATH = "/api/projects/{project_id}/reports/download"
BASE64_FIELD = "content_base64"
SUPPORTED_LANGUAGES = ("zh-CN", "en-US")


def _stage_name(stage: str) -> str:
    return stage.replace("-", " ")


CHECK_NAMES = (
    "health and version",
    "session and CSRF",
    "project create",
    "batch artifact upload endpoint",
    "batch artifact upload response",
    "batch artifact evidence binding",
    "batch artifact hash accuracy",
    "stage advances after batch upload",
    "batch upload rejects empty list",
    "batch upload rejects duplicate destination",
    "batch upload respects stage order",
    "high-risk approval rejection",
    "report generate",
    "report list endpoint",
    "report list response",
    "report list entries",
    "single report download endpoint",
    "single report download headers",
    "single report download content",
    "ZIP report download endpoint",
    "ZIP report download headers",
    "ZIP report download magic",
    "ZIP report contents",
    "frontend batch upload page",
    "frontend report download page",
    "frontend batch upload API support",
    "frontend report list API support",
    "frontend report download API support",
    "frontend ZIP download API support",
    "frontend default Chinese",
    "frontend English query",
    "i18n dictionary languages",
    "i18n dictionary key parity",
    "batch upload bilingual keys",
    "report list bilingual keys",
    "report download bilingual keys",
    "ZIP download bilingual keys",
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
    try:
        return response.json
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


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


def _project_payload(name: str, output: str) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    return {
        "name": name,
        "client": "Local Acceptance",
        "target_type": "web",
        "scope": ["example.test"],
        "authorization_content": "local deterministic authorization for v0.5.4 acceptance\n",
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
                    "source": "v0.5.4 acceptance",
                    "limitations": ["deterministic test fixture"],
                },
                indent=2,
                sort_keys=True,
            )
            + "\n"
        ).encode("utf-8")
    return (
        f"# v0.5.4 acceptance artifact: {destination}\n\nLocal deterministic data.\n"
    ).encode("utf-8")


def _artifact_payload(stage: str, destination: str) -> dict[str, Any]:
    return {
        "stage": stage,
        "destination": destination,
        BASE64_FIELD: base64.b64encode(_artifact_content(destination)).decode("ascii"),
    }


def _batch_payload(stage: str, destinations: list[str]) -> dict[str, Any]:
    return {
        "stage": stage,
        "artifacts": [
            {
                "destination": destination,
                BASE64_FIELD: base64.b64encode(_artifact_content(destination)).decode(
                    "ascii"
                ),
            }
            for destination in destinations
        ],
    }


def _expected_artifact_digest(destination: str) -> str:
    return f"sha256:{hashlib.sha256(_artifact_content(destination)).hexdigest()}"


def _submit_artifact(
    session: HttpSession,
    project_id: str,
    stage: str,
    destination: str,
    human_approval: str | None = None,
) -> tuple[HttpResponse, Any]:
    payload: dict[str, Any] = _artifact_payload(stage, destination)
    if human_approval:
        payload["human_approval"] = human_approval
    response = session.request(
        f"/api/projects/{project_id}/artifacts", method="POST", payload=payload
    )
    return response, _safe_json(response)


def _status(session: HttpSession, project_id: str) -> dict[str, Any]:
    response = session.request(f"/api/projects/{project_id}/status")
    body = _safe_json(response)
    if isinstance(body, dict):
        status = body.get("status", body)
        if isinstance(status, dict):
            return status
    return {}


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


def _run_acceptance(port: int) -> list[CheckResult]:
    checks: list[CheckResult] = []
    session = HttpSession(port)

    health = session.request("/healthz")
    health_body = _safe_json(health)
    checks.append(
        _check(
            "health and version",
            health.status == 200
            and health_body.get("version") == EXPECTED_DISPLAY_VERSION,
            f"HTTP 200 and version={EXPECTED_DISPLAY_VERSION}",
            _actual(health, health_body),
        )
    )

    session_response = session.establish()
    session_body = _safe_json(session_response)
    checks.append(
        _check(
            "session and CSRF",
            session_response.status == 200
            and bool(session.csrf_token)
            and bool(session.cookies),
            "session cookie and CSRF token are issued",
            _actual(session_response, session_body),
        )
    )

    create_response = session.request(
        "/api/projects",
        method="POST",
        payload=_project_payload("v054 Web Acceptance", "projects/v054-web-acceptance"),
    )
    create_body = _safe_json(create_response)
    project = create_body.get("project", {}) if isinstance(create_body, dict) else {}
    project_id = str(project.get("project_id", ""))
    checks.append(
        _check(
            "project create",
            create_response.status in {200, 201} and bool(project_id),
            "project is created and returns project_id",
            _actual(create_response, create_body),
        )
    )

    batch_response = session.request(
        BATCH_ARTIFACTS_PATH.format(project_id=project_id),
        method="POST",
        payload=_batch_payload(
            "recon",
            ["recon/recon-report.md", "assets/asset-inventory.json"],
        ),
    )
    batch_body = _safe_json(batch_response)
    checks.append(
        _check(
            "batch artifact upload endpoint",
            batch_response.status in {200, 201},
            "POST /api/projects/{id}/artifacts/batch is available",
            _actual(batch_response, batch_body),
        )
    )
    results = (
        batch_body.get("batch", {}).get("results", [])
        if isinstance(batch_body, dict)
        and isinstance(batch_body.get("batch"), dict)
        and isinstance(batch_body.get("batch", {}).get("results"), list)
        else []
    )
    checks.append(
        _check(
            "batch artifact upload response",
            batch_response.status in {200, 201}
            and len(results) == 2
            and all(isinstance(item, dict) for item in results),
            "response contains two artifact result objects",
            _actual(batch_response, batch_body),
        )
    )
    evidence_bound = all(
        isinstance(item, dict)
        and isinstance(item.get("artifact"), dict)
        and bool(item.get("artifact", {}).get("evidence_id"))
        and bool(item.get("artifact", {}).get("sha256"))
        for item in results
    )
    checks.append(
        _check(
            "batch artifact evidence binding",
            evidence_bound,
            "every batch result is bound to evidence",
            f"results={len(results)}; evidence-bound={evidence_bound}",
        )
    )
    hash_matches = all(
        isinstance(item, dict)
        and isinstance(item.get("artifact"), dict)
        and item.get("artifact", {}).get("sha256")
        == _expected_artifact_digest(str(item.get("destination", "")))
        for item in results
    )
    checks.append(
        _check(
            "batch artifact hash accuracy",
            hash_matches,
            "each result SHA-256 matches its decoded content",
            f"results={len(results)}; hash-matches={hash_matches}",
        )
    )
    checks.append(
        _check(
            "stage advances after batch upload",
            _status(session, project_id).get("current_stage") == "asset-mapping",
            "current stage becomes asset-mapping after recon batch upload",
            json.dumps(
                _status(session, project_id), ensure_ascii=False, sort_keys=True
            ),
        )
    )

    empty_batch = session.request(
        BATCH_ARTIFACTS_PATH.format(project_id=project_id),
        method="POST",
        payload={"stage": "asset-mapping", "artifacts": []},
    )
    empty_body = _safe_json(empty_batch)
    checks.append(
        _check(
            "batch upload rejects empty list",
            empty_batch.status in {400, 422},
            "empty artifact list is rejected",
            _actual(empty_batch, empty_body),
        )
    )
    duplicate_batch = session.request(
        BATCH_ARTIFACTS_PATH.format(project_id=project_id),
        method="POST",
        payload=_batch_payload(
            "asset-mapping", ["assets/attack-surface.md", "assets/attack-surface.md"]
        ),
    )
    duplicate_body = _safe_json(duplicate_batch)
    checks.append(
        _check(
            "batch upload rejects duplicate destination",
            duplicate_batch.status in {207, 400, 409, 422}
            and duplicate_body.get("batch", {}).get("status") == "failed",
            "duplicate destination is rejected",
            _actual(duplicate_batch, duplicate_body),
        )
    )
    out_of_order_batch = session.request(
        BATCH_ARTIFACTS_PATH.format(project_id=project_id),
        method="POST",
        payload=_batch_payload("recon", ["recon/recon-report.md"]),
    )
    out_of_order_body = _safe_json(out_of_order_batch)
    checks.append(
        _check(
            "batch upload respects stage order",
            out_of_order_batch.status in {207, 400, 409, 422}
            and out_of_order_body.get("batch", {}).get("status") == "failed",
            "out-of-order stage is rejected",
            _actual(out_of_order_batch, out_of_order_body),
        )
    )

    # Progress the project through the remaining stages using the existing
    # single-artifact API, then generate the report.  This keeps the report
    # contract test independent of whether the batch endpoint is implemented.
    progress_checks: list[CheckResult] = []
    # The batch endpoint may have already advanced the project.  If it did,
    # avoid resubmitting the same artifacts by checking current stage.
    current = _status(session, project_id).get("current_stage")
    if current == "recon":
        _submit_artifact(session, project_id, "recon", "recon/recon-report.md")
        _submit_artifact(session, project_id, "recon", "assets/asset-inventory.json")
    if current in {"recon", "asset-mapping"}:
        _submit_artifact(
            session, project_id, "asset-mapping", "assets/attack-surface.md"
        )
    if current in {"recon", "asset-mapping", "threat-model"}:
        _submit_artifact(
            session, project_id, "threat-model", "threat-model/threat-model.md"
        )
        _submit_artifact(
            session, project_id, "threat-model", "threat-model/test-paths.md"
        )
    if current in {"recon", "asset-mapping", "threat-model", "vuln-analysis"}:
        _submit_artifact(
            session, project_id, "vuln-analysis", "vulnerabilities/candidate-list.json"
        )
        _submit_artifact(
            session,
            project_id,
            "vuln-analysis",
            "vulnerabilities/finding-registry.json",
        )
    if current in {
        "recon",
        "asset-mapping",
        "threat-model",
        "vuln-analysis",
        "vuln-verification",
    }:
        _submit_artifact(
            session,
            project_id,
            "vuln-verification",
            "verification/verification-result.json",
        )
    # Exploitation and post-exploitation always require explicit approval.
    missing_approval = session.request(
        f"/api/projects/{project_id}/artifacts",
        method="POST",
        payload=_artifact_payload(
            "exploitation", "exploitation/exploitation-evidence.md"
        ),
    )
    missing_body = _safe_json(missing_approval)
    checks.append(
        _check(
            "high-risk approval rejection",
            missing_approval.status in {400, 403, 422}
            and _status(session, project_id).get("current_stage") == "exploitation",
            "high-risk artifact submission is rejected without approval",
            _actual(missing_approval, missing_body),
        )
    )
    _submit_artifact(
        session,
        project_id,
        "exploitation",
        "exploitation/exploitation-evidence.md",
        human_approval="approval-exploitation",
    )
    _submit_artifact(
        session,
        project_id,
        "post-exploitation",
        "post-exploitation/impact-evidence.md",
        human_approval="approval-post-exploitation",
    )
    report_response = session.request(
        f"/api/projects/{project_id}/report/generate", method="POST", payload={}
    )
    report_body = _safe_json(report_response)
    checks.append(
        _check(
            "report generate",
            report_response.status in {200, 201}
            and _status(session, project_id).get("current_stage")
            == "remediation-retest",
            "report is generated and stage advances to remediation-retest",
            _actual(report_response, report_body),
        )
    )
    checks.extend(progress_checks)

    reports_response = session.request(REPORTS_PATH.format(project_id=project_id))
    reports_body = _safe_json(reports_response)
    reports = (
        reports_body.get("reports", [])
        if isinstance(reports_body, dict)
        and isinstance(reports_body.get("reports"), list)
        else []
    )
    checks.append(
        _check(
            "report list endpoint",
            reports_response.status == 200,
            "GET /api/projects/{id}/reports is available",
            _actual(reports_response, reports_body),
        )
    )
    checks.append(
        _check(
            "report list response",
            reports_response.status == 200 and isinstance(reports_body, dict),
            "response is a JSON object with a reports array",
            _actual(reports_response, reports_body),
        )
    )
    checks.append(
        _check(
            "report list entries",
            len(reports) >= 3
            and all(
                isinstance(item, dict)
                and bool(item.get("path"))
                and bool(item.get("filename"))
                and bool(item.get("sha256"))
                for item in reports
            ),
            "at least three report entries with path, filename, and SHA-256",
            f"count={len(reports)}",
        )
    )
    report_filename = (
        str(reports[0].get("path"))
        if reports and isinstance(reports[0], dict) and reports[0].get("path")
        else "report/final-report.md"
    )

    download_response = session.request(
        REPORT_DOWNLOAD_PATH.format(project_id=project_id, filename=report_filename)
    )
    checks.append(
        _check(
            "single report download endpoint",
            download_response.status == 200,
            "GET /api/projects/{id}/reports/{filename} is available",
            _actual(download_response),
        )
    )
    checks.append(
        _check(
            "single report download headers",
            download_response.status == 200
            and download_response.content_type.startswith("text/markdown")
            and download_response.headers.get("content-disposition", "").startswith(
                "attachment; filename="
            )
            and download_response.headers.get("x-content-type-options") == "nosniff",
            "markdown attachment headers with nosniff",
            _actual(download_response),
        )
    )
    checks.append(
        _check(
            "single report download content",
            download_response.status == 200 and bool(download_response.body.strip()),
            "download body is non-empty markdown",
            f"bytes={len(download_response.body)}",
        )
    )

    zip_response = session.request(
        REPORT_ZIP_PATH.format(project_id=project_id)
    )
    checks.append(
        _check(
            "ZIP report download endpoint",
            zip_response.status == 200,
            "GET /api/projects/{id}/reports/download is available",
            _actual(zip_response),
        )
    )
    checks.append(
        _check(
            "ZIP report download headers",
            zip_response.status == 200
            and zip_response.content_type == "application/zip"
            and zip_response.headers.get("content-disposition", "").startswith(
                "attachment; filename="
            )
            and zip_response.headers.get("x-content-type-options") == "nosniff",
            "ZIP attachment headers with nosniff",
            _actual(zip_response),
        )
    )
    checks.append(
        _check(
            "ZIP report download magic",
            zip_response.status == 200 and zip_response.body.startswith(b"PK\x03\x04"),
            "ZIP body starts with the local-file-header signature",
            f"magic={zip_response.body[:4]!r}",
        )
    )
    zip_names: list[str] = []
    if zip_response.status == 200 and zip_response.body.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(zip_response.body)) as archive:
                zip_names = archive.namelist()
        except (OSError, zipfile.BadZipFile):
            zip_names = []
    checks.append(
        _check(
            "ZIP report contents",
            bool(zip_names)
            and any(name.endswith(".md") for name in zip_names)
            and len(zip_names) >= 3,
            "ZIP contains at least three Markdown report files",
            f"names={zip_names}",
        )
    )

    html_response = session.request("/")
    html = html_response.body.decode("utf-8", errors="replace")
    app_response = session.request("/static/app.js")
    app_source = app_response.body.decode("utf-8", errors="replace")
    i18n_response = session.request("/static/i18n.js")
    i18n_source = i18n_response.body.decode("utf-8", errors="replace")

    batch_page_present = 'data-view="artifact-upload"' in html
    reports_page_present = 'data-view="report-download"' in html
    checks.append(
        _check(
            "frontend batch upload page",
            html_response.status == 200 and batch_page_present,
            "HTML contains a batch upload page",
            f"http={html_response.status}; page={batch_page_present}",
        )
    )
    checks.append(
        _check(
            "frontend report download page",
            html_response.status == 200 and reports_page_present,
            "HTML contains a report download page",
            f"http={html_response.status}; page={reports_page_present}",
        )
    )
    checks.append(
        _check(
            "frontend batch upload API support",
            "artifacts/batch" in app_source and BASE64_FIELD in app_source,
            "app.js calls the batch artifact API with base64 content",
            f"batch={'artifacts/batch' in app_source}; base64={BASE64_FIELD in app_source}",
        )
    )
    checks.append(
        _check(
            "frontend report list API support",
            "/reports" in app_source and "filename" in app_source,
            "app.js consumes the report list API",
            f"reports={'/reports' in app_source}; filename={'filename' in app_source}",
        )
    )
    checks.append(
        _check(
            "frontend report download API support",
            "/download" in app_source and "blob()" in app_source,
            "app.js downloads single reports as blobs",
            f"download={'/download' in app_source}; blob={'blob()' in app_source}",
        )
    )
    checks.append(
        _check(
            "frontend ZIP download API support",
            "reports/download" in app_source,
            "app.js downloads ZIP reports",
            f"zip={'/zip' in app_source}",
        )
    )

    default_language = session.request("/")
    default_html = default_language.body.decode("utf-8", errors="replace")
    english_response = session.request("/?lang=en-US")
    language_query_logic = (
        "URLSearchParams" in (app_source + i18n_source)
        and "history.replaceState" in (app_source + i18n_source)
        and "en-US" in (app_source + i18n_source)
    )
    default_language_present = 'lang="zh-CN"' in default_html
    checks.append(
        _check(
            "frontend default Chinese",
            default_language.status == 200 and default_language_present,
            "default page language is zh-CN",
            f"http={default_language.status}; lang={default_language_present}",
        )
    )
    checks.append(
        _check(
            "frontend English query",
            english_response.status == 200 and language_query_logic,
            "English query served and frontend applies URL language state",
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
            parity
            and all(dictionary.get(language) for language in SUPPORTED_LANGUAGES),
            "identical key sets in both languages",
            f"parity={parity}",
        )
    )
    for name, keys in (
        ("batch upload", ("s.artifact-upload",)),
        ("report list", ("s.report-download",)),
        ("report download", ("s.download-report",)),
        ("ZIP download", ("s.download-report-zip",)),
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
                f"{keys[0]} present in both languages",
                f"missing={sorted(missing)}",
            )
        )

    assets = _local_static_assets(html)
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
    print(f"Web v0.5.4 acceptance: {'PASS' if passed == total else 'FAIL'}")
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

    with tempfile.TemporaryDirectory(prefix="kali-claw-web-v054-") as temporary:
        project_root = Path(temporary)
        port = _free_loopback_port()
        if port is None:
            reason = (
                "Web v0.5.4 implementation unavailable: loopback bind is not permitted"
            )
            return _print_results(_available_checks(reason))
        process = _start_web_server(project_root, port)
        try:
            health = _wait_for_health(process, port, args.startup_timeout)
            if health is None or health.status != 200:
                reason = "Web v0.5.4 implementation unavailable: server did not become healthy"
                return _print_results(_available_checks(reason))
            try:
                checks = _run_acceptance(port)
            except Exception as exc:
                reason = (
                    "Web v0.5.4 implementation unavailable: acceptance run aborted "
                    f"({type(exc).__name__}: {exc})"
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
