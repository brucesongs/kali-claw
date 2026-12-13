#!/usr/bin/env python3
"""End-to-end acceptance checks for the kali-claw Web UI workbench.

The script starts the real ``kali-claw web serve`` command in a temporary
project root and exercises the HTTP contract with Python's standard-library
HTTP client.  It does not use an external network, a real model provider, or a
browser dependency.  If the Web backend or frontend is not implemented, the
script must fail closed instead of reporting a fabricated pass.

Required API contract:

* ``GET /healthz`` -- JSON health check.
* ``GET /api/session`` -- returns a non-empty ``csrf_token`` and a session cookie.
* ``POST`` requests require ``X-CSRF-Token`` and the session cookie.
* ``POST /api/projects`` -- create a project from the authorization contract.
* ``GET /api/projects/{project_id}`` -- artifact-driven project status.
* ``GET /api/projects/{project_id}/stage-board`` -- stage and artifact board.
* ``POST /api/projects/{project_id}/scope/check`` -- target scope decision.
* ``POST /api/projects/{project_id}/runs`` -- manual or stub stage run.
* ``POST /api/projects/{project_id}/artifacts`` -- brokered artifact submission.
* ``GET /api/projects/{project_id}/evidence`` -- evidence index.
* ``POST /api/projects/{project_id}/findings`` -- evidence-bound finding.
* ``POST /api/projects/{project_id}/reports`` -- final report generation.
* ``GET /`` and one referenced local static asset -- frontend loading.
"""

from __future__ import annotations

import argparse
import json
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
from urllib.parse import urljoin, urlparse


ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = ROOT / "src"
HOST = "127.0.0.1"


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
    """HTTP client with explicit cookie and CSRF handling."""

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
        headers = {"Accept": "application/json, text/html;q=0.9"}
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

        connection = HTTPConnection(HOST, self.port, timeout=5)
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


def local_static_asset_candidates(html: str) -> list[str]:
    """Return deduplicated local static asset paths from frontend HTML."""

    parser = StaticAssetParser()
    parser.feed(html)
    return list(dict.fromkeys(parser.assets))


def check(
    name: str,
    passed: bool,
    expected: str,
    actual: str,
) -> CheckResult:
    return CheckResult(name=name, passed=passed, expected=expected, actual=actual)


def _wait_for_job(
    session: HttpSession, response: HttpResponse, timeout: float = 10.0
) -> dict[str, Any]:
    """Poll an accepted agent job until it reaches a terminal state."""

    body = _safe_json(response)
    job = body.get("job", body) if isinstance(body, dict) else {}
    if not isinstance(job, dict):
        return {}
    job_id = str(job.get("job_id", ""))
    if not job_id:
        return job
    deadline = time.monotonic() + timeout
    current: dict[str, Any] = job
    while time.monotonic() < deadline:
        record = session.request(f"/api/jobs/{job_id}")
        document = _safe_json(record)
        candidate = document.get("job", document) if isinstance(document, dict) else {}
        if not isinstance(candidate, dict):
            break
        current = candidate
        if current.get("status") in {"succeeded", "failed", "cancelled", "canceled"}:
            return current
        time.sleep(0.05)
    return current


def _iso_utc(value: datetime) -> str:
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def _authorization_document(root: Path) -> tuple[Path, dict[str, Any]]:
    now = datetime.now(timezone.utc)
    document = root / "authorization.md"
    document.write_text(
        "# Web UI Acceptance Authorization\n\n"
        "This temporary document authorizes the deterministic loopback test only.\n",
        encoding="utf-8",
    )
    contract = {
        "name": "Web UI Acceptance",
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
    names = (
        "health check",
        "session and CSRF",
        "CSRF missing rejection",
        "CSRF invalid rejection",
        "project create",
        "project status",
        "stage board API",
        "scope check allowed target",
        "scope check rejected target",
        "manual run",
        "artifact submit recon report",
        "artifact submit asset inventory",
        "evidence list",
        "stub run asset-mapping",
        "stub run threat-model",
        "stub run vuln-analysis",
        "stub run vuln-verification",
        "high-risk approval rejection",
        "approved exploitation run",
        "approved post-exploitation run",
        "finding add",
        "report generate",
        "frontend HTML",
        "static asset load",
    )
    return [
        CheckResult(
            name=name,
            passed=False,
            expected="real Web UI implementation",
            actual=reason,
        )
        for name in names
    ]


def _run_acceptance(port: int) -> list[CheckResult]:
    checks: list[CheckResult] = []
    session = HttpSession(port)

    response = session.request("/healthz")
    body = _safe_json(response)
    checks.append(
        check(
            "health check",
            response.status == 200
            and response.content_type == "application/json"
            and isinstance(body, dict)
            and body.get("status") == "ok",
            "200 JSON status=ok",
            _actual(response, body),
        )
    )

    response = session.request("/api/session")
    body = _safe_json(response)
    token = body.get("csrf_token") if isinstance(body, dict) else None
    set_cookie = response.headers.get("set-cookie", "")
    cookie_has_security_flags = (
        "httponly" in set_cookie.lower() and "samesite" in set_cookie.lower()
    )
    session.csrf_token = str(token) if token else None
    checks.append(
        check(
            "session and CSRF",
            response.status == 200
            and response.content_type == "application/json"
            and bool(token)
            and bool(session.cookies)
            and cookie_has_security_flags,
            "CSRF token, session cookie, HttpOnly, SameSite",
            _actual(response, body, set_cookie),
        )
    )

    missing = session.request("/api/projects", method="POST", payload={}, csrf=False)
    checks.append(
        check(
            "CSRF missing rejection",
            missing.status == 403,
            "HTTP 403",
            _actual(missing, _safe_json(missing)),
        )
    )
    invalid = session.request(
        "/api/projects",
        method="POST",
        payload={},
        extra_headers={"X-CSRF-Token": "invalid-csrf-token"},
    )
    checks.append(
        check(
            "CSRF invalid rejection",
            invalid.status == 403,
            "HTTP 403",
            _actual(invalid, _safe_json(invalid)),
        )
    )

    with tempfile.TemporaryDirectory(prefix="kali-claw-web-") as temporary:
        project_root = Path(temporary)
        authorization_file, contract = _authorization_document(project_root)
        created = session.request("/api/projects", method="POST", payload=contract)
        created_body = _safe_json(created)
        project = (
            created_body.get("project", created_body)
            if isinstance(created_body, dict)
            else {}
        )
        project_id = str(project.get("project_id") or project.get("id") or "")
        checks.append(
            check(
                "project create",
                created.status in {200, 201}
                and bool(project_id)
                and authorization_file.is_file(),
                "project ID from authorized project",
                _actual(created, created_body),
            )
        )

        if not project_id:
            reason = "project creation did not return a project ID"
            checks.extend(_available_checks(reason)[5:])
            return checks

        status_path = f"/api/projects/{project_id}"
        stage_path = f"{status_path}/stage-board"
        scope_path = f"{status_path}/scope/check"
        runs_path = f"{status_path}/runs"
        artifacts_path = f"{status_path}/artifacts"
        evidence_path = f"{status_path}/evidence"
        findings_path = f"{status_path}/findings"
        reports_path = f"{status_path}/reports"

        response = session.request(status_path)
        body = _safe_json(response)
        status_document = body.get("status", body) if isinstance(body, dict) else {}
        checks.append(
            check(
                "project status",
                response.status == 200
                and status_document.get("current_stage") == "recon"
                and status_document.get("authorization_status") == "valid",
                "initial recon stage and valid authorization",
                _actual(response, status_document),
            )
        )

        response = session.request(stage_path)
        body = _safe_json(response)
        board = body.get("board", body) if isinstance(body, dict) else {}
        stages = (
            board.get("stages", body.get("stages")) if isinstance(board, dict) else None
        )
        checks.append(
            check(
                "stage board API",
                response.status == 200
                and response.content_type == "application/json"
                and isinstance(stages, list)
                and len(stages)
                >= len(
                    {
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
                    }
                )
                and all(isinstance(item, dict) for item in stages),
                "all ten workflow stages with artifact requirements",
                _actual(response, body),
            )
        )

        allowed = session.request(
            scope_path, method="POST", payload={"target": "example.com"}
        )
        allowed_body = _safe_json(allowed)
        checks.append(
            check(
                "scope check allowed target",
                allowed.status == 200
                and isinstance(allowed_body, dict)
                and allowed_body.get("in_scope") is True,
                "example.com in scope",
                _actual(allowed, allowed_body),
            )
        )
        rejected = session.request(
            scope_path, method="POST", payload={"target": "outside.example.net"}
        )
        rejected_body = _safe_json(rejected)
        checks.append(
            check(
                "scope check rejected target",
                rejected.status == 200
                and isinstance(rejected_body, dict)
                and rejected_body.get("in_scope") is False,
                "outside.example.net out of scope",
                _actual(rejected, rejected_body),
            )
        )

        manual = session.request(
            runs_path,
            method="POST",
            payload={"stage": "recon", "agent": "manual", "target": "example.com"},
        )
        manual_job = _wait_for_job(session, manual)
        manual_run = (
            manual_job.get("result", manual_job)
            if isinstance(manual_job, dict)
            else {}
        )
        checks.append(
            check(
                "manual run",
                manual.status in {200, 201, 202}
                and manual_run.get("agent") == "manual"
                and manual_run.get("status") == "pending-human-action",
                "manual task without artifact completion",
                _actual(manual, manual_job),
            )
        )

        artifact_payloads = (
            (
                "artifact submit recon report",
                {
                    "stage": "recon",
                    "destination": "recon/recon-report.md",
                    "content": "# Recon Report\n\nDeterministic Web UI acceptance artifact.\n",
                },
            ),
            (
                "artifact submit asset inventory",
                {
                    "stage": "recon",
                    "destination": "assets/asset-inventory.json",
                    "content": '{\n  "assets": []\n}\n',
                },
            ),
        )
        evidence_ids: list[str] = []
        for name, payload in artifact_payloads:
            response = session.request(artifacts_path, method="POST", payload=payload)
            body = _safe_json(response)
            artifact = body.get("artifact", body) if isinstance(body, dict) else {}
            evidence_id = str(artifact.get("evidence_id", ""))
            if evidence_id:
                evidence_ids.append(evidence_id)
            checks.append(
                check(
                    name,
                    response.status in {200, 201}
                    and bool(evidence_id)
                    and str(artifact.get("sha256", "")).startswith("sha256:")
                    and isinstance(artifact.get("size_bytes"), int)
                    and artifact.get("size_bytes", 0) > 0,
                    "brokered artifact bound to evidence with hash and size",
                    _actual(response, body),
                )
            )

        response = session.request(evidence_path)
        body = _safe_json(response)
        evidence_value = body.get("evidence", body) if isinstance(body, dict) else body
        if isinstance(evidence_value, dict):
            records = evidence_value.get("records", [])
        elif isinstance(evidence_value, list):
            records = evidence_value
        else:
            records = []
        checks.append(
            check(
                "evidence list",
                response.status == 200
                and isinstance(records, list)
                and len(records) >= 2
                and all(
                    isinstance(item, dict) and item.get("evidence_id")
                    for item in records
                ),
                "at least two brokered evidence records",
                _actual(response, body),
            )
        )
        if not evidence_ids and isinstance(records, list):
            evidence_ids = [
                str(item.get("evidence_id"))
                for item in records
                if isinstance(item, dict) and item.get("evidence_id")
            ][:1]

        for stage in (
            "asset-mapping",
            "threat-model",
            "vuln-analysis",
            "vuln-verification",
        ):
            response = session.request(
                runs_path,
                method="POST",
                payload={"stage": stage, "agent": "stub", "target": "example.com"},
            )
            job = _wait_for_job(session, response)
            run = job.get("result", job) if isinstance(job, dict) else {}
            checks.append(
                check(
                    f"stub run {stage}",
                    response.status in {200, 201, 202}
                    and run.get("agent") == "stub"
                    and run.get("status") == "success"
                    and run.get("stage_complete") is True,
                    f"deterministic stub completion for {stage}",
                    _actual(response, job),
                )
            )

        denied = session.request(
            runs_path,
            method="POST",
            payload={"stage": "exploitation", "agent": "stub", "target": "example.com"},
        )
        denied_body = _safe_json(denied)
        status_after_denial = _safe_json(session.request(status_path))
        status_document = (
            status_after_denial.get("status", status_after_denial)
            if isinstance(status_after_denial, dict)
            else {}
        )
        checks.append(
            check(
                "high-risk approval rejection",
                denied.status in {400, 403, 422}
                and status_document.get("current_stage") == "exploitation",
                "missing approval rejected without stage advance",
                f"{_actual(denied, denied_body)}; current-stage="
                f"{status_document.get('current_stage')}",
            )
        )

        for stage in ("exploitation", "post-exploitation"):
            response = session.request(
                runs_path,
                method="POST",
                payload={
                    "stage": stage,
                    "agent": "stub",
                    "target": "example.com",
                    "human_approval": "web-ui-acceptance-approval",
                },
            )
            job = _wait_for_job(session, response)
            run = job.get("result", job) if isinstance(job, dict) else {}
            checks.append(
                check(
                    f"approved {stage} run",
                    response.status in {200, 201, 202}
                    and run.get("status") == "success"
                    and run.get("stage_complete") is True,
                    f"approved deterministic completion for {stage}",
                    _actual(response, job),
                )
            )

        finding_payload = {
            "title": "Web UI evidence-bound finding",
            "risk": "low",
            "asset": "example.com",
            "skill": "recon",
            "evidence_ids": evidence_ids[:1],
            "description": "Deterministic acceptance finding bound to brokered evidence.",
        }
        response = session.request(
            findings_path, method="POST", payload=finding_payload
        )
        body = _safe_json(response)
        finding = body.get("finding", body) if isinstance(body, dict) else {}
        checks.append(
            check(
                "finding add",
                response.status in {200, 201}
                and bool(finding.get("finding_id"))
                and finding.get("evidence_ids") == evidence_ids[:1],
                "finding bound to brokered evidence",
                _actual(response, body),
            )
        )

        response = session.request(reports_path, method="POST", payload={})
        body = _safe_json(response)
        report = body.get("report", body) if isinstance(body, dict) else {}
        final_status = _safe_json(session.request(status_path))
        final_status_document = (
            final_status.get("status", final_status)
            if isinstance(final_status, dict)
            else {}
        )
        checks.append(
            check(
                "report generate",
                response.status in {200, 201}
                and bool(report.get("report_path") or report.get("path"))
                and final_status_document.get("report_ready") is True,
                "final report generated and project status reports ready",
                f"{_actual(response, body)}; report-ready="
                f"{final_status_document.get('report_ready')}",
            )
        )

        frontend = session.request("/")
        checks.append(
            check(
                "frontend HTML",
                frontend.status == 200
                and frontend.content_type == "text/html"
                and "<html" in frontend.text.lower(),
                "non-empty HTML application shell",
                _actual(frontend),
            )
        )
        candidates = local_static_asset_candidates(frontend.text)
        static_response = (
            session.request(candidates[0]) if candidates else HttpResponse(404, {}, b"")
        )
        checks.append(
            check(
                "static asset load",
                bool(candidates)
                and static_response.status == 200
                and static_response.content_type != "text/html"
                and len(static_response.body) > 0,
                "one referenced local static asset",
                _actual(static_response, candidates=candidates),
            )
        )

    return checks


def _safe_json(response: HttpResponse) -> Any:
    try:
        return response.json
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


def _actual(
    response: HttpResponse,
    body: Any = None,
    set_cookie: str | None = None,
    candidates: Sequence[str] | None = None,
) -> str:
    parts = [
        f"HTTP {response.status}",
        f"content-type={response.content_type or 'none'}",
    ]
    if body is not None:
        parts.append(f"body={json.dumps(body, ensure_ascii=False, sort_keys=True)}")
    if set_cookie:
        parts.append(f"set-cookie={set_cookie}")
    if candidates is not None:
        parts.append(f"static-candidates={list(candidates)}")
    return "; ".join(parts)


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
    print(f"Web UI acceptance: {'PASS' if failed == 0 else 'FAIL'}")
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

    with tempfile.TemporaryDirectory(prefix="kali-claw-web-ui-") as temporary:
        project_root = Path(temporary)
        port = _free_loopback_port()
        if port is None:
            reason = "Web UI implementation unavailable: loopback bind is not permitted"
            return _print_results(_available_checks(reason))
        process = _start_web_server(project_root, port)
        try:
            ready = _wait_for_health(process, port, args.startup_timeout)
            if not ready:
                reason = (
                    "Web UI implementation unavailable: server did not become healthy"
                )
                return _print_results(_available_checks(reason))
            try:
                checks = _run_acceptance(port)
            except Exception as exc:
                reason = (
                    "Web UI implementation unavailable: acceptance run aborted "
                    f"({type(exc).__name__})"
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
