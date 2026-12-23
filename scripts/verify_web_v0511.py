#!/usr/bin/env python3
"""Fail-closed acceptance checks for kali-claw v0.5.11-alpha.

The checks cover the three product closures in this release: pending renewal
approval, signed authorization audit export, and read-only report delivery when
authorization is inactive. The script binds only to loopback, uses the standard
library HTTP client, and does not contact a model or an external target.
"""

from __future__ import annotations

import json
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from kali_claw.authorization_renewal import (
    approve_authorization_renewal,
    request_authorization_renewal,
)
from kali_claw.report import generate_report
from kali_claw.stage_runner import run_stage
from kali_claw.web import WebServer


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
EXPECTED_PACKAGE_VERSION = "0.5.11a1"
EXPECTED_DISPLAY_VERSION = "v0.5.11-alpha"
HOST = "127.0.0.1"


@dataclass(frozen=True)
class Response:
    status: int
    headers: dict[str, str]
    body: bytes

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
    detail: str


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
    ) -> Response:
        headers = {"Accept": "application/json"}
        body: bytes | None = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.csrf_token and method != "GET":
            headers["X-CSRF-Token"] = self.csrf_token
            headers["Origin"] = f"http://{HOST}:{self.port}"
        if self.cookies:
            headers["Cookie"] = "; ".join(
                f"{name}={value}" for name, value in self.cookies.items()
            )
        connection = HTTPConnection(HOST, self.port, timeout=10)
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            raw_headers = {key.lower(): value for key, value in response.getheaders()}
            raw_body = response.read()
        finally:
            connection.close()
        result = Response(response.status, raw_headers, raw_body)
        self._store_cookie(raw_headers.get("set-cookie", ""))
        return result

    def establish(self) -> None:
        response = self.request("/api/session")
        document = response.json
        if isinstance(document, dict):
            token = document.get("csrf_token")
            if isinstance(token, str) and token:
                self.csrf_token = token

    def _store_cookie(self, set_cookie: str) -> None:
        if not set_cookie:
            return
        first = set_cookie.split(",", 1)[0]
        name, separator, value = first.partition("=")
        if separator and "=" in value:
            self.cookies[name.strip()] = value.split(";", 1)[0].strip()


class StaticAssetParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.assets: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        wanted = {"script": "src", "link": "href"}
        attribute = wanted.get(tag.lower())
        if attribute is None:
            return
        values = dict(attrs)
        value = values.get(attribute)
        if value and value.startswith("/static/"):
            self.assets.append(value)


def _check(name: str, passed: bool, detail: str) -> CheckResult:
    return CheckResult(name=name, passed=bool(passed), detail=detail)


def _iso(value: datetime) -> str:
    return value.isoformat()


def _project_payload(name: str, start: datetime, end: datetime) -> dict[str, Any]:
    return {
        "name": name,
        "client": "Acceptance Client",
        "target_type": "web",
        "scope": ["example.com"],
        "authorization_content": "local acceptance authorization\n",
        "start_time": _iso(start),
        "end_time": _iso(end),
        "emergency_contact": "Duty desk",
        "prohibited_actions": ["destructive testing"],
        "output": f"projects/{name.lower().replace(' ', '-')}",
    }


def _create_project(session: HttpSession, payload: dict[str, Any]) -> Response:
    return session.request("/api/projects", "POST", payload)


def _status(session: HttpSession, project_id: str) -> dict[str, Any] | None:
    response = session.request(f"/api/projects/{project_id}/status")
    document = response.json
    if isinstance(document, dict):
        return document.get("status")
    return None


def _project_path(root: Path, created: Response) -> Path | None:
    document = created.json
    project = document.get("project") if isinstance(document, dict) else None
    relative = project.get("path") if isinstance(project, dict) else None
    if not isinstance(relative, str) or not relative:
        return None
    return root / relative


def _static_checks(session: HttpSession) -> list[CheckResult]:
    results: list[CheckResult] = []
    index_response = session.request("/")
    index = index_response.body.decode("utf-8", errors="replace")
    parser = StaticAssetParser()
    parser.feed(index)
    results.append(
        _check(
            "frontend exposes local static resources",
            index_response.status == 200
            and {"/static/styles.css", "/static/app.js", "/static/i18n.js"}.issubset(
                set(parser.assets)
            ),
            f"assets={parser.assets}",
        )
    )
    results.append(
        _check(
            "frontend uses a local-only content security policy",
            "default-src 'self'" in index,
            "CSP default-src 'self' must be present",
        )
    )
    results.append(
        _check(
            "frontend does not reference external origins",
            "https://" not in index and "http://" not in index,
            "index must not load remote assets",
        )
    )
    for asset in parser.assets:
        response = session.request(asset)
        results.append(
            _check(
                f"local static resource loads: {asset}",
                response.status == 200 and len(response.body) > 0,
                f"status={response.status}",
            )
        )
    app = (ROOT / "src" / "kali_claw" / "web_static" / "app.js").read_text(
        encoding="utf-8"
    )
    results.append(
        _check(
            "frontend does not use browser storage",
            all(
                token not in app
                for token in ("localStorage", "sessionStorage", "document.cookie")
            ),
            "browser storage is forbidden",
        )
    )
    return results


def _frontend_contract_checks() -> list[CheckResult]:
    index = (ROOT / "src" / "kali_claw" / "web_static" / "index.html").read_text(
        encoding="utf-8"
    )
    app = (ROOT / "src" / "kali_claw" / "web_static" / "app.js").read_text(
        encoding="utf-8"
    )
    i18n = (ROOT / "src" / "kali_claw" / "web_static" / "i18n.js").read_text(
        encoding="utf-8"
    )
    required_index_ids = {
        "authorization-renewal-form",
        "authorization-renewal-approval-form",
        "authorization-renewal-approved-by",
        "authorization-renewal-approval-note",
        "authorization-renewal-request-table-body",
        "authorization-renewal-approval-result",
        "authorization-audit-hash-chain-status",
        "authorization-audit-signature-status",
        "authorization-audit-signature-algorithm",
        "authorization-audit-signed-at",
        "authorization-audit-event-count",
        "authorization-audit-checklist",
        "report-readonly-banner",
    }
    required_i18n_keys = {
        "s.pending-authorization-renewals",
        "s.approval-reviewer",
        "s.approval-note",
        "s.approve",
        "s.reject",
        "s.report-readonly-mode",
        "s.report-readonly-detail",
        "s.authorization-audit-export-status",
        "s.hash-chain",
        "s.signature-status",
        "s.signature-algorithm",
        "s.signed-at",
        "s.verification-checklist",
        "d.authorizationAuditEventRenewalRequested",
        "d.authorizationAuditEventRenewalApproved",
        "d.authorizationAuditEventRenewalRejected",
        "d.authorizationRenewalReviewerRequired",
        "d.authorizationAuditSignatureValid",
        "d.authorizationAuditSignatureInvalid",
        "d.authorizationAuditSignatureUnknown",
    }
    return [
        _check(
            "frontend exposes renewal approval and signed export controls",
            all(f'id="{identifier}"' in index for identifier in required_index_ids),
            "approval, export, and read-only controls must exist",
        ),
        _check(
            "frontend calls backend renewal request and decision APIs",
            "API_AUTHORIZATION_RENEW" in app
            and "API_AUTHORIZATION_RENEWAL_REQUESTS" in app
            and "API_AUTHORIZATION_RENEWAL_DECISION" in app,
            "renewal workflow must use backend APIs",
        ),
        _check(
            "frontend renders report read-only state from the backend",
            "authorization_report_boundary" in app
            and "boundary?.report_read_only === true" in app
            and 'lifecycle.status === "expired"' not in app,
            "the backend boundary must drive the UI",
        ),
        _check(
            "frontend verifies signed audit export before download",
            "normalizeAuthorizationAuditExport" in app
            and "signatureValid === false" in app
            and "verification_checklist" in app,
            "invalid hash chain or signature must block download",
        ),
        _check(
            "bilingual renewal approval and signed export copy has parity",
            all(i18n.count(f'"{key}":') == 2 for key in required_i18n_keys),
            "every required key must exist in Chinese and English",
        ),
    ]


def _renewal_approval_checks(
    session: HttpSession, root: Path
) -> tuple[list[CheckResult], str | None]:
    results: list[CheckResult] = []
    now = datetime.now(timezone.utc)
    created = _create_project(
        session,
        _project_payload(
            "Renewal Approval",
            now - timedelta(minutes=5),
            now + timedelta(days=1),
        ),
    )
    document = created.json
    project_id = (
        document.get("project", {}).get("project_id")
        if isinstance(document, dict)
        else None
    )
    results.append(
        _check(
            "authorized project can be created",
            created.status == 201 and bool(project_id),
            f"status={created.status}",
        )
    )
    if not project_id:
        return results, None

    path = _project_path(root, created)
    if path is None:
        results.append(_check("project path is available", False, "missing project.path"))
        return results, project_id
    before = json.loads((path / "project.json").read_text(encoding="utf-8"))

    request = session.request(
        f"/api/projects/{project_id}/authorization/renew",
        "POST",
        {
            "authorization_content": "pending acceptance renewal\n",
            "start_time": _iso(now - timedelta(minutes=1)),
            "end_time": _iso(now + timedelta(days=2)),
        },
    )
    request_document = request.json
    renewal_request = (
        request_document.get("renewal_request")
        if isinstance(request_document, dict)
        else None
    )
    results.append(
        _check(
            "renewal request is pending and does not activate authorization",
            request.status == 202
            and bool(renewal_request)
            and renewal_request.get("status") == "pending",
            f"status={request.status}",
        )
    )
    pending_project = json.loads((path / "project.json").read_text(encoding="utf-8"))
    results.append(
        _check(
            "pending renewal preserves active authorization",
            pending_project["authorization"]["sha256"]
            == before["authorization"]["sha256"]
            and pending_project["authorization"]["end_time"]
            == before["authorization"]["end_time"],
            "authorization hash and end_time must remain unchanged",
        )
    )

    rejection = session.request(
        f"/api/projects/{project_id}/authorization/renew/reject",
        "POST",
        {
            "request_id": renewal_request.get("request_id"),
            "rejected_by": "Acceptance reviewer",
            "rejection_reason": "Rejected by acceptance review",
        },
    )
    rejection_document = rejection.json
    rejected_renewal = (
        rejection_document.get("renewal")
        if isinstance(rejection_document, dict)
        else None
    )
    rejected_project = json.loads((path / "project.json").read_text(encoding="utf-8"))
    results.append(
        _check(
            "renewal rejection keeps authorization unchanged",
            rejection.status == 200
            and bool(rejected_renewal)
            and rejected_renewal.get("status") == "rejected"
            and rejected_project["authorization"]["sha256"]
            == before["authorization"]["sha256"],
            f"status={rejection.status}",
        )
    )

    second_request = session.request(
        f"/api/projects/{project_id}/authorization/renew",
        "POST",
        {
            "authorization_content": "approved acceptance renewal\n",
            "start_time": _iso(now - timedelta(minutes=1)),
            "end_time": _iso(now + timedelta(days=3)),
        },
    )
    second_document = second_request.json
    second_request_record = (
        second_document.get("renewal_request")
        if isinstance(second_document, dict)
        else None
    )
    approval = session.request(
        f"/api/projects/{project_id}/authorization/renew/approve",
        "POST",
        {
            "request_id": second_request_record.get("request_id"),
            "approved_by": "Acceptance duty manager",
            "approval_note": "Approved after human review",
        },
    )
    approval_document = approval.json
    approved_renewal = (
        approval_document.get("renewal")
        if isinstance(approval_document, dict)
        else None
    )
    approved_project = json.loads((path / "project.json").read_text(encoding="utf-8"))
    results.append(
        _check(
            "explicit human approval activates renewal",
            approval.status == 200
            and bool(approved_renewal)
            and approved_renewal.get("status") == "approved"
            and approved_project["authorization"]["sha256"]
            != before["authorization"]["sha256"],
            f"status={approval.status}",
        )
    )
    results.append(
        _check(
            "renewal workflow response is privacy-safe",
            str(root) not in approval.body.decode("utf-8", errors="replace")
            and "approved acceptance renewal" not in approval.body.decode(
                "utf-8", errors="replace"
            ),
            "renewal must not expose local paths or authorization text",
        )
    )
    return results, project_id


def _audit_export_checks(
    session: HttpSession, root: Path, project_id: str
) -> list[CheckResult]:
    results: list[CheckResult] = []
    unauthenticated = HTTPConnection(HOST, session.port, timeout=10)
    try:
        unauthenticated.request(
            "GET", f"/api/projects/{project_id}/authorization/audit/export"
        )
        response = unauthenticated.getresponse()
        body = response.read()
        unauthorized_status = response.status
    finally:
        unauthenticated.close()
    results.append(
        _check(
            "signed authorization audit export requires a session",
            unauthorized_status == 401,
            f"status={unauthorized_status}, body={body.decode('utf-8', errors='replace')}",
        )
    )

    export = session.request(
        f"/api/projects/{project_id}/authorization/audit/export"
    )
    export_document = export.json
    exported = (
        export_document.get("audit_export")
        if isinstance(export_document, dict)
        else None
    )
    results.append(
        _check(
            "authorization audit export is hash-chain valid",
            export.status == 200
            and bool(exported and exported.get("hash_chain_valid")),
            f"status={export.status}",
        )
    )
    signature = exported.get("signature") if isinstance(exported, dict) else None
    results.append(
        _check(
            "authorization audit export is signed",
            bool(signature)
            and signature.get("algorithm") == "hmac-sha256"
            and exported.get("signature_valid") is True
            and bool(exported.get("verification_checklist")),
            "algorithm, validity, and checklist are required",
        )
    )
    events = [record.get("event") for record in exported.get("records", [])]
    results.append(
        _check(
            "authorization audit preserves request and decision events",
            "authorization-renewal-requested" in events
            and "authorization-renewal-rejected" in events
            and "authorization-renewal-approved" in events,
            f"events={events}",
        )
    )
    results.append(
        _check(
            "authorization audit export is privacy-safe",
            str(root) not in export.body.decode("utf-8", errors="replace")
            and "approved acceptance renewal" not in export.body.decode(
                "utf-8", errors="replace"
            ),
            "audit export must not expose paths or authorization text",
        )
    )
    return results


def _report_readonly_checks(session: HttpSession, root: Path) -> list[CheckResult]:
    results: list[CheckResult] = []
    now = datetime.now(timezone.utc)
    created = _create_project(
        session,
        _project_payload(
            "Readonly Boundary",
            now - timedelta(minutes=5),
            now + timedelta(days=1),
        ),
    )
    document = created.json
    project_id = (
        document.get("project", {}).get("project_id")
        if isinstance(document, dict)
        else None
    )
    path = _project_path(root, created)
    if not project_id or path is None:
        results.append(
            _check("read-only project can be created", False, f"status={created.status}")
        )
        return results

    for stage in (
        "recon",
        "asset-mapping",
        "threat-model",
        "vuln-analysis",
        "vuln-verification",
    ):
        run_stage(
            project_path=path,
            stage=stage,
            agent_name="stub",
            skill=None,
            target="example.com",
            timeout_seconds=60,
        )
    for stage in ("exploitation", "post-exploitation"):
        run_stage(
            project_path=path,
            stage=stage,
            agent_name="stub",
            skill=None,
            target="example.com",
            timeout_seconds=60,
            human_approval=f"ACCEPTANCE-{stage.upper()}",
        )
    generated = generate_report(path)
    results.append(
        _check(
            "valid authorization generates an existing report",
            generated.final_report.is_file()
            and generated.final_report.stat().st_size > 0,
            "report must exist before read-only validation",
        )
    )

    expired_request = request_authorization_renewal(
        project_path=path,
        start_time=_iso(now - timedelta(days=2)),
        end_time=_iso(now - timedelta(days=1)),
        emergency_contact="Duty desk",
        authorization_content="expired acceptance renewal\n",
    )
    approve_authorization_renewal(
        project_path=path,
        request_id=expired_request.request_id,
        approved_by="Acceptance duty manager",
        approval_note="Approve the expired window for read-only validation",
    )
    expired_status = _status(session, str(project_id))
    boundary = (
        expired_status.get("authorization_report_boundary")
        if isinstance(expired_status, dict)
        else None
    )
    results.append(
        _check(
            "expired authorization enters report read-only mode",
            bool(expired_status)
            and expired_status.get("authorization_status") == "expired"
            and expired_status.get("report_read_only") is True
            and boundary.get("report_read_only") is True
            and boundary.get("report_generation_allowed") is False
            and boundary.get("report_export_allowed") is True
            and boundary.get("target_interaction_allowed") is False,
            f"boundary={boundary}",
        )
    )
    generation = session.request(
        f"/api/projects/{project_id}/report/generate", "POST", {}
    )
    results.append(
        _check(
            "report read-only mode blocks new report generation",
            generation.status == 400
            and "report boundary" in generation.body.decode("utf-8", errors="replace"),
            f"status={generation.status}",
        )
    )
    download = session.request(f"/api/projects/{project_id}/reports/download")
    results.append(
        _check(
            "report read-only mode preserves existing report export",
            download.status == 200
            and len(download.body) > 0
            and "final-report.md" in download.body.decode("latin-1", errors="ignore"),
            f"status={download.status}, bytes={len(download.body)}",
        )
    )
    return results


def main() -> int:
    results: list[CheckResult] = []
    results.extend(_frontend_contract_checks())
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        server = WebServer(root=root, host=HOST, port=0)
        url = server.start()
        port = int(url.rsplit(":", 1)[1])
        session = HttpSession(port)
        try:
            session.establish()
            health = session.request("/api/health")
            health_document = health.json
            results.append(
                _check(
                    "package version",
                    (ROOT / "VERSION").read_text(encoding="utf-8").strip()
                    == EXPECTED_PACKAGE_VERSION,
                    f"expected={EXPECTED_PACKAGE_VERSION}",
                )
            )
            results.append(
                _check(
                    "web display version",
                    health_document.get("version") == EXPECTED_DISPLAY_VERSION
                    if isinstance(health_document, dict)
                    else False,
                    f"status={health.status}",
                )
            )
            results.append(
                _check(
                    "loopback health and version",
                    health.status == 200
                    and health_document.get("loopback") is True
                    if isinstance(health_document, dict)
                    else False,
                    f"status={health.status}",
                )
            )
            results.extend(_static_checks(session))
            renewal_results, project_id = _renewal_approval_checks(session, root)
            results.extend(renewal_results)
            if project_id:
                results.extend(_audit_export_checks(session, root, project_id))
            results.extend(_report_readonly_checks(session, root))
        finally:
            server.stop()

    passed = sum(result.passed for result in results)
    total = len(results)
    for result in results:
        print(
            f"{'PASS' if result.passed else 'FAIL'} · {result.name}: {result.detail}"
        )
    print(f"Checks: {passed}/{total} passed")
    print(
        "Web v0.5.11-alpha renewal approval, signed audit, and read-only acceptance: "
        + ("PASS" if passed == total else "FAIL")
    )
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
