#!/usr/bin/env python3
"""End-to-end regression checks for the current kali-claw Web authorization flow."""

from __future__ import annotations

import json
import getpass
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from kali_claw.web import WebServer


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
EXPECTED_PACKAGE_VERSION = "0.5.12a1"
EXPECTED_DISPLAY_VERSION = "v0.5.12-alpha"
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
        "show-authorization-renewal",
        "authorization-renewal-form",
        "authorization-renewal-table-body",
        "authorization-renewal-result",
        "export-authorization-audit-json",
        "export-authorization-audit-markdown",
        "dashboard-authorization-report-boundary",
        "overview-authorization-report-boundary",
    }
    required_i18n_keys = {
        "s.renew-authorization",
        "s.authorization-renewal-start",
        "s.authorization-renewal-end",
        "s.authorization-renewal-emergency-contact",
        "s.submit-authorization-renewal",
        "s.authorization-renewal-comparison",
        "s.export-authorization-audit-json",
        "s.export-authorization-audit-markdown",
        "d.authorizationReportBoundaryExpired",
        "d.authorizationCurrent",
        "d.authorizationNew",
        "d.authorizationRenewalContactRequired",
        "d.authorizationRenewalSubmitting",
        "d.authorizationRenewalSubmitted",
        "d.authorizationRenewalFailed",
        "d.authorizationAuditExported",
    }
    return [
        _check(
            "frontend exposes authorization renewal controls",
            all(f'id="{identifier}"' in index for identifier in required_index_ids),
            "renewal and boundary controls must exist",
        ),
        _check(
            "frontend renewal does not require pasted authorization text",
            'name="authorization_content"' not in index,
            "the local workbench generates renewal records",
        ),
        _check(
            "frontend calls backend renewal and audit export",
            "API_AUTHORIZATION_RENEW" in app
            and "API_AUTHORIZATION_AUDIT_EXPORT" in app,
            "renewal and export must use the backend API",
        ),
        _check(
            "frontend renders report boundary from backend state",
            "authorization_report_boundary" in app,
            "backend boundary must drive the UI",
        ),
        _check(
            "bilingual authorization renewal copy has parity",
            all(i18n.count(f'"{key}":') == 2 for key in required_i18n_keys),
            "every required key must exist in Chinese and English",
        ),
    ]


def _api_checks(session: HttpSession, root: Path) -> list[CheckResult]:
    results: list[CheckResult] = []
    now = datetime.now(timezone.utc)
    created = _create_project(
        session,
        _project_payload(
            "Renewal Boundary",
            now - timedelta(minutes=5),
            now + timedelta(days=1),
        ),
    )
    created_document = created.json
    project_id = (
        created_document.get("project", {}).get("project_id")
        if isinstance(created_document, dict)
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
        return results

    status = _status(session, str(project_id))
    results.append(
        _check(
            "active authorization remains valid",
            bool(status and status.get("authorization_status") == "valid"),
            f"status={status and status.get('authorization_status')}",
        )
    )

    renewal_payload = {
        "authorization_content": "renewed acceptance authorization\n",
        "start_time": _iso(now - timedelta(minutes=1)),
        "end_time": _iso(now + timedelta(days=2)),
    }
    renewal = session.request(
        f"/api/projects/{project_id}/authorization/renew", "POST", renewal_payload
    )
    renewal_document = renewal.json
    results.append(
        _check(
            "authorization renewal request is pending approval",
            renewal.status == 202
            and isinstance(renewal_document, dict)
            and renewal_document.get("renewal_request", {}).get("status") == "pending",
            f"status={renewal.status}",
        )
    )
    results.append(
        _check(
            "authorization renewal response is privacy-safe",
            str(root) not in renewal.body.decode("utf-8", errors="replace")
            and "renewed acceptance authorization" not in renewal.body.decode(
                "utf-8", errors="replace"
            ),
            "renewal must not expose local paths or authorization text",
        )
    )

    request_id = (
        renewal_document.get("renewal_request", {}).get("request_id")
        if isinstance(renewal_document, dict)
        else None
    )
    approval = session.request(
        f"/api/projects/{project_id}/authorization/renew/approve",
        "POST",
        {
            "request_id": request_id,
            "approved_by": getpass.getuser(),
            "approval_note": "Approved by acceptance review",
        },
    )
    approval_document = approval.json
    results.append(
        _check(
            "authorization renewal approval succeeds",
            approval.status == 200
            and isinstance(approval_document, dict)
            and approval_document.get("renewal", {}).get("status") == "approved"
            and approval_document.get("renewal", {}).get("mode") == "web-local",
            f"status={approval.status}",
        )
    )

    renewed_status = _status(session, str(project_id))
    results.append(
        _check(
            "renewed authorization is active",
            bool(renewed_status and renewed_status.get("authorization_status") == "valid"),
            f"status={renewed_status and renewed_status.get('authorization_status')}",
        )
    )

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
            "authorization audit export requires a session",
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
            and bool(exported and exported.get("hash_chain_valid"))
            and int(exported.get("event_count", 0)) >= 2,
            f"status={export.status}, count={exported and exported.get('event_count')}",
        )
    )
    results.append(
        _check(
            "authorization audit export preserves renewal event",
            any(
                record.get("event") == "authorization-renewed"
                or record.get("event") == "authorization-renewal-approved"
                for record in exported.get("records", [])
            )
            if exported
            else False,
            "the renewal event must be append-only",
        )
    )
    results.append(
        _check(
            "authorization audit export is privacy-safe",
            str(root) not in export.body.decode("utf-8", errors="replace")
            and "renewed acceptance authorization" not in export.body.decode(
                "utf-8", errors="replace"
            ),
            "audit export must not expose paths or authorization text",
        )
    )

    expired_payload = _project_payload(
        "Expired Boundary",
        now - timedelta(days=2),
        now - timedelta(days=1),
    )
    expired_project = _create_project(session, expired_payload)
    expired_document = expired_project.json
    expired_id = (
        expired_document.get("project", {}).get("project_id")
        if isinstance(expired_document, dict)
        else None
    )
    expired_status = _status(session, str(expired_id)) if expired_id else None
    boundary = expired_status.get("authorization_report_boundary") if expired_status else None
    results.append(
        _check(
            "expired authorization blocks target interaction",
            bool(expired_status and expired_status.get("blocked"))
            and expired_status.get("authorization_status") == "expired",
            f"status={expired_status and expired_status.get('authorization_status')}",
        )
    )
    results.append(
        _check(
            "expired authorization keeps report boundary explicit",
            bool(boundary)
            and boundary.get("report_read_only") is True
            and boundary.get("report_generation_allowed") is False
            and boundary.get("report_export_allowed") is True
            and boundary.get("target_interaction_allowed") is False,
            f"boundary={boundary}",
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
            results.extend(_api_checks(session, root))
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
        "Web v0.5.12-alpha authorization renewal acceptance: "
        + ("PASS" if passed == total else "FAIL")
    )
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
