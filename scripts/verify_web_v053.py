#!/usr/bin/env python3
"""End-to-end acceptance checks for kali-claw Web UI v0.5.3-alpha.

This verifier deliberately tests the *complete* v0.5.3-alpha product contract,
not merely the v0.5.2-alpha baseline.  It starts the real local Web workbench,
uses only Python's standard-library HTTP client, and never contacts an external
target or model provider.  If policy, retest, base64 artifact upload, report
download, or the new bilingual pages are not implemented, the missing checks
fail closed instead of being silently downgraded.

Required v0.5.3-alpha contract:

* Version metadata is ``0.5.3a1`` / ``v0.5.3-alpha``.
* ``GET /api/policy`` returns a sanitized policy document.
* ``POST /api/projects/{id}/artifacts`` accepts ``content_base64``.
* ``GET/POST /api/projects/{id}/retests`` manage remediation retests.
* ``GET /api/projects/{id}/report/download`` downloads the final Markdown report.
* The frontend adds Policy and Retest pages, report download, and base64 upload.
* New UI text is present in both ``zh-CN`` and ``en-US`` dictionaries.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from http.cookies import SimpleCookie
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Sequence


ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = ROOT / "src"
HOST = "127.0.0.1"
EXPECTED_PACKAGE_VERSION = "0.5.3a1"
EXPECTED_DISPLAY_VERSION = "v0.5.3-alpha"
POLICY_PATH = "/api/projects/{project_id}/policy"
RETESTS_PATH = "/api/projects/{project_id}/retests"
REPORT_DOWNLOAD_PATH = "/api/projects/{project_id}/report/download"
BASE64_FIELD = "content_base64"
RETEST_RAW_OUTPUT_FIELD = "raw_output_base64"
SUPPORTED_LANGUAGES = ("zh-CN", "en-US")

CHECK_NAMES = (
    "health and version",
    "session and CSRF",
    "project create",
    "policy endpoint",
    "policy response sanitized",
    "stage board",
    "scope check",
    "base64 artifact recon report",
    "base64 artifact asset inventory",
    "evidence after recon",
    "stage advances after recon",
    "base64 artifact attack surface",
    "stage advances after asset mapping",
    "base64 artifact threat model",
    "base64 artifact test paths",
    "stage advances after threat model",
    "base64 artifact candidate list",
    "finding create",
    "finding registry created",
    "stage advances after vulnerability analysis",
    "base64 artifact verification result",
    "stage advances after verification",
    "high-risk approval rejection",
    "base64 artifact exploitation evidence",
    "stage advances after exploitation",
    "base64 artifact impact evidence",
    "stage advances after post-exploitation",
    "report generate",
    "stage advances to retest",
    "retest list endpoint",
    "retest submit endpoint",
    "retest evidence binding",
    "project complete after retest",
    "report download endpoint",
    "report download headers",
    "report download content",
    "frontend default Chinese",
    "frontend English query",
    "policy page",
    "retest page",
    "report download control",
    "base64 upload support",
    "i18n dictionary languages",
    "i18n dictionary key parity",
    "policy page bilingual keys",
    "retest page bilingual keys",
    "report download bilingual keys",
    "base64 upload bilingual keys",
    "local-only static assets",
    "no browser language storage",
)


@dataclass(frozen=True)
class HttpResponse:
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
    name: str
    passed: bool
    expected: str
    actual: str

    @property
    def status(self) -> str:
        return "PASS" if self.passed else "FAIL"


class HttpSession:
    def __init__(self, port: int):
        self.port = port
        self.cookies: dict[str, str] = {}
        self.csrf_token: str | None = None

    def request(
        self,
        path: str,
        *,
        method: str = "GET",
        payload: dict[str, Any] | None = None,
        csrf: bool = True,
        extra_headers: dict[str, str] | None = None,
    ) -> HttpResponse:
        body = None
        headers = {"Accept": "application/json, text/markdown;q=0.9, text/html;q=0.8"}
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.cookies:
            headers["Cookie"] = "; ".join(
                f"{name}={value}" for name, value in self.cookies.items()
            )
        if csrf and self.csrf_token is not None:
            headers["X-CSRF-Token"] = self.csrf_token
        if extra_headers:
            headers.update(extra_headers)

        connection = HTTPConnection(HOST, self.port, timeout=8)
        try:
            connection.request(method, path, body=body, headers=headers)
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


def _project_payload() -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    return {
        "name": "v053 Web Acceptance",
        "client": "Local Acceptance",
        "target_type": "web",
        "scope": ["example.test"],
        "authorization_content": "local deterministic authorization for v0.5.3 acceptance\n",
        "start_time": (now - timedelta(days=1)).isoformat(),
        "end_time": (now + timedelta(days=365)).isoformat(),
        "emergency_contact": "local operator",
        "prohibited_actions": [],
        "output": "projects/v053-web-acceptance",
    }


def _base64_artifact(stage: str) -> dict[str, Any]:
    if stage.endswith(".json"):
        content = (
            json.dumps({"stage": stage, "source": "v053-base64-acceptance"}, indent=2)
            + "\n"
        )
    else:
        content = (
            f"# v0.5.3 acceptance artifact: {stage}\n\nLocal deterministic data.\n"
        )
    return {
        "stage": _stage_for_destination(stage),
        "destination": stage,
        BASE64_FIELD: base64.b64encode(content.encode("utf-8")).decode("ascii"),
    }


def _expected_artifact_digest(destination: str) -> str:
    encoded = _base64_artifact(destination)[BASE64_FIELD]
    content = base64.b64decode(encoded, validate=True)
    return f"sha256:{hashlib.sha256(content).hexdigest()}"


def _stage_for_destination(destination: str) -> str:
    mapping = {
        "recon/recon-report.md": "recon",
        "assets/asset-inventory.json": "recon",
        "assets/attack-surface.md": "asset-mapping",
        "threat-model/threat-model.md": "threat-model",
        "threat-model/test-paths.md": "threat-model",
        "vulnerabilities/candidate-list.json": "vuln-analysis",
        "vulnerabilities/finding-registry.json": "vuln-analysis",
        "verification/verification-result.json": "vuln-verification",
        "exploitation/exploitation-evidence.md": "exploitation",
        "post-exploitation/impact-evidence.md": "post-exploitation",
    }
    return mapping[destination]


def _artifact_check_name(destination: str) -> str:
    names = {
        "recon/recon-report.md": "recon report",
        "assets/asset-inventory.json": "asset inventory",
        "assets/attack-surface.md": "attack surface",
        "threat-model/threat-model.md": "threat model",
        "threat-model/test-paths.md": "test paths",
        "vulnerabilities/candidate-list.json": "candidate list",
        "verification/verification-result.json": "verification result",
        "exploitation/exploitation-evidence.md": "exploitation evidence",
        "post-exploitation/impact-evidence.md": "impact evidence",
    }
    return names[destination]


def _stage_check_name(stage: str) -> str:
    names = {
        "recon": "recon",
        "asset-mapping": "asset mapping",
        "threat-model": "threat model",
        "exploitation": "exploitation",
        "post-exploitation": "post-exploitation",
    }
    return names[stage]


def _submit_artifact(
    session: HttpSession,
    project_id: str,
    destination: str,
    *,
    human_approval: str | None = None,
) -> tuple[HttpResponse, Any]:
    payload = _base64_artifact(destination)
    if human_approval:
        payload["human_approval"] = human_approval
    path = f"/api/projects/{project_id}/artifacts"
    response = session.request(path, method="POST", payload=payload)
    return response, _safe_json(response)


def _status(session: HttpSession, project_id: str) -> dict[str, Any]:
    response = session.request(f"/api/projects/{project_id}/status")
    body = _safe_json(response)
    if isinstance(body, dict) and isinstance(body.get("status"), dict):
        return body["status"]
    return body if isinstance(body, dict) else {}


def _evidence(session: HttpSession, project_id: str) -> list[Any]:
    body = _safe_json(session.request(f"/api/projects/{project_id}/evidence"))
    if isinstance(body, dict):
        for key in ("evidence", "records", "items"):
            if isinstance(body.get(key), list):
                return body[key]
    return []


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

    session_response = session.request("/api/session")
    session_body = _safe_json(session_response)
    csrf_token = (
        session_body.get("csrf_token") if isinstance(session_body, dict) else None
    )
    session_cookie_name = (
        session_body.get("cookie") if isinstance(session_body, dict) else None
    )
    session.csrf_token = csrf_token if isinstance(csrf_token, str) else None
    checks.append(
        _check(
            "session and CSRF",
            session_response.status == 200
            and bool(session.csrf_token)
            and isinstance(session_cookie_name, str)
            and session_cookie_name in session.cookies,
            "session cookie and non-empty CSRF token",
            f"HTTP {session_response.status}; csrf-present={bool(session.csrf_token)}; "
            f"cookie-present={isinstance(session_cookie_name, str) and session_cookie_name in session.cookies}",
        )
    )

    project_response = session.request(
        "/api/projects", method="POST", payload=_project_payload()
    )
    project_body = _safe_json(project_response)
    project_document = (
        project_body.get("project", {}) if isinstance(project_body, dict) else {}
    )
    project_id = str(project_document.get("project_id", ""))
    checks.append(
        _check(
            "project create",
            project_response.status in {200, 201}
            and bool(project_id)
            and _status(session, project_id).get("current_stage") == "recon",
            "authorized project created at stage recon",
            _actual(project_response, project_body),
        )
    )

    policy_response = session.request(POLICY_PATH.format(project_id=project_id))
    policy_body = _safe_json(policy_response)
    policy = policy_body.get("policy", {}) if isinstance(policy_body, dict) else {}
    checks.append(
        _check(
            "policy endpoint",
            policy_response.status == 200
            and isinstance(policy, dict)
            and bool(policy.get("sandbox"))
            and bool(policy.get("network")),
            "sanitized policy object with sandbox and network",
            f"HTTP {policy_response.status}; policy-keys={sorted(policy) if isinstance(policy, dict) else []}",
        )
    )
    serialized_policy = json.dumps(policy_body, ensure_ascii=False)
    checks.append(
        _check(
            "policy response sanitized",
            "/Users/" not in serialized_policy
            and "/private/tmp" not in serialized_policy
            and "sk-" not in serialized_policy.lower()
            and "bearer " not in serialized_policy.lower()
            and "authorization:" not in serialized_policy.lower(),
            "no absolute paths, credentials, or tokens",
            f"response-bytes={len(policy_response.body)}; keys={sorted(policy) if isinstance(policy, dict) else []}",
        )
    )

    board = _safe_json(session.request(f"/api/projects/{project_id}/stage-board"))
    board_stages = board.get("stages", []) if isinstance(board, dict) else []
    checks.append(
        _check(
            "stage board",
            isinstance(board, dict)
            and len(board_stages) == 10
            and bool(board.get("current_stage")),
            "10 workflow stages and current stage",
            json.dumps(board, ensure_ascii=False, sort_keys=True)[:500],
        )
    )

    scope_response = session.request(
        f"/api/projects/{project_id}/scope-check",
        method="POST",
        payload={"target": "example.test"},
    )
    scope_body = _safe_json(scope_response)
    checks.append(
        _check(
            "scope check",
            scope_response.status in {200, 201} and scope_body.get("in_scope") is True,
            "authorized target is in scope",
            _actual(scope_response, scope_body),
        )
    )

    artifact_sequence = (
        ("recon/recon-report.md", None),
        ("assets/asset-inventory.json", None),
        ("assets/attack-surface.md", None),
        ("threat-model/threat-model.md", None),
        ("threat-model/test-paths.md", None),
        ("vulnerabilities/candidate-list.json", None),
    )
    artifact_results: dict[str, tuple[HttpResponse, Any]] = {}
    status_after_artifact: dict[str, Any] = {}
    for destination, approval in artifact_sequence:
        response, body = _submit_artifact(
            session, project_id, destination, human_approval=approval
        )
        artifact_results[destination] = (response, body)
        status_after_artifact[destination] = _status(session, project_id)
        artifact = body.get("artifact", body) if isinstance(body, dict) else {}
        checks.append(
            _check(
                f"base64 artifact {_artifact_check_name(destination)}",
                response.status in {200, 201}
                and bool(artifact.get("evidence_id"))
                and artifact.get("sha256") == _expected_artifact_digest(destination),
                f"decoded {destination} bound to evidence with exact SHA-256",
                _actual(response, body),
            )
        )

    evidence = _evidence(session, project_id)
    checks.append(
        _check(
            "evidence after recon",
            len(evidence) >= 2,
            "at least two brokered evidence records",
            f"evidence-count={len(evidence)}",
        )
    )

    expected_after = {
        "recon": "asset-mapping",
        "asset-mapping": "threat-model",
        "threat-model": "vuln-analysis",
        "exploitation": "post-exploitation",
        "post-exploitation": "evidence-reporting",
    }
    after_destinations = {
        "recon": "assets/asset-inventory.json",
        "asset-mapping": "assets/attack-surface.md",
        "threat-model": "threat-model/test-paths.md",
    }
    for stage, destination in after_destinations.items():
        response, body = artifact_results[destination]
        current = status_after_artifact[destination].get("current_stage")
        checks.append(
            _check(
                f"stage advances after {_stage_check_name(stage)}",
                response.status in {200, 201} and current == expected_after[stage],
                f"current stage becomes {expected_after[stage]}",
                f"HTTP {response.status}; current-stage={current}",
            )
        )

    evidence_ids = [
        str(item.get("evidence_id"))
        for item in evidence
        if isinstance(item, dict) and item.get("evidence_id")
    ]
    finding_response = session.request(
        f"/api/projects/{project_id}/findings",
        method="POST",
        payload={
            "title": "v0.5.3 acceptance finding",
            "risk": "medium",
            "asset": "example.test",
            "skill": "verification-loop",
            "evidence_ids": evidence_ids[:1],
            "description": "Local deterministic finding for retest acceptance.",
        },
    )
    finding_body = _safe_json(finding_response)
    finding = finding_body.get("finding", {}) if isinstance(finding_body, dict) else {}
    finding_id = str(finding.get("finding_id", ""))
    checks.append(
        _check(
            "finding create",
            finding_response.status in {200, 201}
            and bool(finding_id)
            and finding.get("asset") == "example.test",
            "evidence-bound finding created",
            _actual(finding_response, finding_body),
        )
    )

    registry_response = finding_response
    registry_body = finding_body
    checks.append(
        _check(
            "finding registry created",
            registry_response.status in {200, 201}
            and _status(session, project_id).get("current_stage")
            == "vuln-verification",
            "finding registry generated and stage advances",
            _actual(registry_response, registry_body),
        )
    )

    checks.append(
        _check(
            "stage advances after vulnerability analysis",
            _status(session, project_id).get("current_stage") == "vuln-verification",
            "current stage becomes vuln-verification",
            json.dumps(
                _status(session, project_id), ensure_ascii=False, sort_keys=True
            ),
        )
    )

    verification_response, verification_body = _submit_artifact(
        session, project_id, "verification/verification-result.json"
    )
    artifact_results["verification/verification-result.json"] = (
        verification_response,
        verification_body,
    )
    verification_artifact = (
        verification_body.get("artifact", verification_body)
        if isinstance(verification_body, dict)
        else {}
    )
    checks.append(
        _check(
            "base64 artifact verification result",
            verification_response.status in {200, 201}
            and bool(verification_artifact.get("evidence_id"))
            and verification_artifact.get("sha256")
            == _expected_artifact_digest("verification/verification-result.json"),
            "decoded verification-result.json bound to evidence with exact SHA-256",
            _actual(verification_response, verification_body),
        )
    )
    checks.append(
        _check(
            "stage advances after verification",
            _status(session, project_id).get("current_stage") == "exploitation",
            "current stage becomes exploitation",
            json.dumps(
                _status(session, project_id), ensure_ascii=False, sort_keys=True
            ),
        )
    )

    missing_approval = session.request(
        f"/api/projects/{project_id}/artifacts",
        method="POST",
        payload=_base64_artifact("exploitation/exploitation-evidence.md"),
    )
    missing_body = _safe_json(missing_approval)
    missing_status = _status(session, project_id)
    checks.append(
        _check(
            "high-risk approval rejection",
            missing_approval.status in {400, 403, 422}
            and missing_status.get("current_stage") == "exploitation",
            "high-risk base64 artifact rejected without approval",
            _actual(missing_approval, missing_body),
        )
    )

    for destination, approval in (
        ("exploitation/exploitation-evidence.md", "approval-exploitation"),
        ("post-exploitation/impact-evidence.md", "approval-post-exploitation"),
    ):
        response, body = _submit_artifact(
            session, project_id, destination, human_approval=approval
        )
        artifact_results[destination] = (response, body)
        artifact = body.get("artifact", body) if isinstance(body, dict) else {}
        checks.append(
            _check(
                f"base64 artifact {_artifact_check_name(destination)}",
                response.status in {200, 201}
                and bool(artifact.get("evidence_id"))
                and artifact.get("sha256") == _expected_artifact_digest(destination),
                f"decoded {destination} bound to evidence with exact SHA-256",
                _actual(response, body),
            )
        )
        destination_stage = _stage_for_destination(destination)
        current = _status(session, project_id).get("current_stage")
        expected_stage = expected_after[destination_stage]
        checks.append(
            _check(
                f"stage advances after {_stage_check_name(destination_stage)}",
                response.status in {200, 201} and current == expected_stage,
                f"current stage becomes {expected_stage}",
                f"HTTP {response.status}; current-stage={current}",
            )
        )

    report_response = session.request(
        f"/api/projects/{project_id}/report/generate", method="POST", payload={}
    )
    report_body = _safe_json(report_response)
    report = report_body.get("report", {}) if isinstance(report_body, dict) else {}
    checks.append(
        _check(
            "report generate",
            report_response.status in {200, 201}
            and bool(report.get("markdown"))
            and _status(session, project_id).get("report_ready") is True,
            "final report generated and report-ready",
            _actual(report_response, report_body),
        )
    )
    checks.append(
        _check(
            "stage advances to retest",
            _status(session, project_id).get("current_stage") == "remediation-retest",
            "current stage becomes remediation-retest",
            json.dumps(
                _status(session, project_id), ensure_ascii=False, sort_keys=True
            ),
        )
    )

    retests_path = RETESTS_PATH.format(project_id=project_id)
    retest_list_response = session.request(retests_path)
    retest_list_body = _safe_json(retest_list_response)
    retests = (
        retest_list_body.get("retests", [])
        if isinstance(retest_list_body, dict)
        else []
    )
    checks.append(
        _check(
            "retest list endpoint",
            retest_list_response.status == 200 and isinstance(retests, list),
            "retest list returns an array",
            _actual(retest_list_response, retest_list_body),
        )
    )

    raw_output = "v0.5.3 local deterministic retest output\nremediated\n"
    retest_response = session.request(
        retests_path,
        method="POST",
        payload={
            "finding_id": finding_id,
            "verdict": "remediated",
            "result_summary": "local deterministic remediation verified",
            RETEST_RAW_OUTPUT_FIELD: base64.b64encode(
                raw_output.encode("utf-8")
            ).decode("ascii"),
            "operator": "v053-acceptance",
        },
    )
    retest_body = _safe_json(retest_response)
    retest = (
        retest_body.get("retest", retest_body) if isinstance(retest_body, dict) else {}
    )
    checks.append(
        _check(
            "retest submit endpoint",
            retest_response.status in {200, 201}
            and bool(retest.get("retest_id"))
            and retest.get("verdict") == "remediated",
            "remediation retest submitted",
            _actual(retest_response, retest_body),
        )
    )
    final_evidence = _evidence(session, project_id)
    retest_evidence_bound = any(
        isinstance(item, dict)
        and item.get("stage") == "remediation-retest"
        and item.get("result_summary") == "local deterministic remediation verified"
        for item in final_evidence
    )
    checks.append(
        _check(
            "retest evidence binding",
            retest_evidence_bound and len(final_evidence) > len(evidence),
            "retest evidence appended and evidence count grows",
            f"evidence-count={len(final_evidence)}; bound={retest_evidence_bound}",
        )
    )
    final_status = _status(session, project_id)
    checks.append(
        _check(
            "project complete after retest",
            final_status.get("current_stage") is None
            and final_status.get("report_ready") is True,
            "project complete with final report",
            json.dumps(final_status, ensure_ascii=False, sort_keys=True),
        )
    )

    download_response = session.request(
        REPORT_DOWNLOAD_PATH.format(project_id=project_id)
    )
    disposition = download_response.headers.get("content-disposition", "")
    checks.append(
        _check(
            "report download endpoint",
            download_response.status == 200 and len(download_response.body) > 0,
            "HTTP 200 with non-empty report body",
            _actual(download_response),
        )
    )
    checks.append(
        _check(
            "report download headers",
            download_response.content_type == "text/markdown"
            and "attachment" in disposition.lower()
            and "filename=" in disposition.lower()
            and download_response.headers.get("x-content-type-options", "").lower()
            == "nosniff",
            "text/markdown attachment with nosniff",
            f"content-type={download_response.content_type}; disposition={disposition}",
        )
    )
    expected_markdown = str(report.get("markdown", ""))
    checks.append(
        _check(
            "report download content",
            bool(expected_markdown)
            and download_response.text == expected_markdown
            and "v0.5.3 acceptance finding" in download_response.text,
            "download matches generated final report and finding",
            f"bytes={len(download_response.body)}; has-finding="
            f"{'v0.5.3 acceptance finding' in download_response.text}",
        )
    )

    frontend_zh = session.request("/?lang=zh-CN")
    frontend_en = session.request("/?lang=en-US")
    app_response = session.request("/static/app.js")
    i18n_response = session.request("/static/i18n.js")
    app_source = app_response.text
    i18n_source = i18n_response.text
    language_query_logic = (
        "URLSearchParams" in (app_source + i18n_source)
        and "history.replaceState" in (app_source + i18n_source)
        and "en-US" in (app_source + i18n_source)
    )
    checks.append(
        _check(
            "frontend default Chinese",
            frontend_zh.status == 200
            and frontend_zh.content_type == "text/html"
            and 'lang="zh-CN"' in frontend_zh.text,
            "Chinese HTML shell",
            _actual(frontend_zh),
        )
    )
    checks.append(
        _check(
            "frontend English query",
            frontend_en.status == 200
            and frontend_en.content_type == "text/html"
            and language_query_logic,
            "English query served and frontend applies URL language state",
            f"{_actual(frontend_en)}; query-logic={language_query_logic}",
        )
    )

    html = frontend_zh.text
    policy_navigation = 'data-view="policy"' in html
    policy_view = 'id="view-policy"' in html
    retest_navigation = 'data-view="retests"' in html
    retest_view = 'id="view-retests"' in html
    checks.append(
        _check(
            "policy page",
            policy_navigation and policy_view,
            "policy navigation and view section",
            f"nav={policy_navigation}; view={policy_view}",
        )
    )
    checks.append(
        _check(
            "retest page",
            retest_navigation and retest_view,
            "retest navigation and view section",
            f"nav={retest_navigation}; view={retest_view}",
        )
    )
    checks.append(
        _check(
            "report download control",
            "data-report-download" in html or "report-download" in app_source,
            "report download control in HTML or app logic",
            f"html={'data-report-download' in html}; app={'report-download' in app_source}",
        )
    )
    checks.append(
        _check(
            "base64 upload support",
            BASE64_FIELD in app_source,
            f"frontend sends {BASE64_FIELD}",
            f"app-contains-field={BASE64_FIELD in app_source}",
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
        ("policy page", ("s.policy",)),
        ("retest page", ("s.retest-records",)),
        ("report download", ("s.download-report",)),
        ("base64 upload", ("s.artifact-upload",)),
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
    print(f"Web v0.5.3 acceptance: {'PASS' if passed == total else 'FAIL'}")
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

    with tempfile.TemporaryDirectory(prefix="kali-claw-web-v053-") as temporary:
        project_root = Path(temporary)
        port = _free_loopback_port()
        if port is None:
            reason = (
                "Web v0.5.3 implementation unavailable: loopback bind is not permitted"
            )
            return _print_results(_available_checks(reason))
        process = _start_web_server(project_root, port)
        try:
            health = _wait_for_health(process, port, args.startup_timeout)
            if health is None or health.status != 200:
                reason = "Web v0.5.3 implementation unavailable: server did not become healthy"
                return _print_results(_available_checks(reason))
            try:
                checks = _run_acceptance(port)
            except Exception as exc:
                reason = (
                    "Web v0.5.3 implementation unavailable: acceptance run aborted "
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
