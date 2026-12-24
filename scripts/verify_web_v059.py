#!/usr/bin/env python3
"""End-to-end acceptance checks for kali-claw v0.5.12-alpha."""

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
        connection = HTTPConnection(HOST, self.port, timeout=8)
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
    response = session.request(
        f"/api/projects/{project_id}/status"
    )
    document = response.json
    if isinstance(document, dict):
        return document.get("status")
    return None


def _audit(session: HttpSession, project_id: str) -> Response:
    return session.request(
        f"/api/projects/{project_id}/authorization/audit"
    )


def _static_checks(session: HttpSession) -> list[CheckResult]:
    results: list[CheckResult] = []
    index_response = session.request("/")
    index = index_response.body.decode("utf-8", errors="replace")
    parser = StaticAssetParser()
    parser.feed(index)
    required_ids = (
        "dashboard-authorization-warning",
        "overview-authorization-status",
        "overview-authorization-warning",
        "overview-authorization-remaining",
        "authorization-audit-table-body",
    )
    results.append(
        _check(
            "frontend authorization and audit views",
            index_response.status == 200
            and all(f'id="{item}"' in index for item in required_ids),
            f"status={index_response.status}; ids={required_ids}",
        )
    )
    for asset in parser.assets:
        response = session.request(asset)
        results.append(
            _check(
                f"local static asset {asset}",
                response.status == 200,
                f"HTTP {response.status}",
            )
        )

    app_source = (ROOT / "src" / "kali_claw" / "web_static" / "app.js").read_text(
        encoding="utf-8"
    )
    i18n_source = (ROOT / "src" / "kali_claw" / "web_static" / "i18n.js").read_text(
        encoding="utf-8"
    )
    required_frontend_tokens = (
        "renderAuthorizationLifecycle",
        "renderAuthorizationAudit",
        "API_AUTHORIZATION_AUDIT",
        "authorization_expiry_warning",
        "expiring-soon",
    )
    results.append(
        _check(
            "frontend audit implementation",
            all(token in app_source for token in required_frontend_tokens),
            "missing=" + ",".join(token for token in required_frontend_tokens if token not in app_source),
        )
    )
    required_i18n_keys = (
        "s.authorization-audit-log",
        "s.authorization-status",
        "s.authorization-warning",
        "s.remaining-seconds",
        "d.authorizationExpiringSoon",
        "d.authorizationAuditEventProjectCreated",
        "d.authorizationAuditEventStatusObserved",
        "d.noAuthorizationAuditRecords",
    )
    results.append(
        _check(
            "bilingual authorization audit copy",
            all(key in i18n_source for key in required_i18n_keys)
            and i18n_source.count('"zh-CN": {') == 1
            and i18n_source.count('"en-US": {') == 1,
            "missing=" + ",".join(key for key in required_i18n_keys if key not in i18n_source),
        )
    )
    browser_storage = ("localStorage", "sessionStorage", "document.cookie")
    results.append(
        _check(
            "frontend does not use browser storage",
            not any(item in app_source for item in browser_storage),
            "used=" + ",".join(item for item in browser_storage if item in app_source),
        )
    )
    return results


def _run_checks() -> list[CheckResult]:
    results: list[CheckResult] = []
    from kali_claw import __version__

    web_source = (ROOT / "src" / "kali_claw" / "web.py").read_text(encoding="utf-8")
    results.append(
        _check(
            "package version",
            __version__ == EXPECTED_PACKAGE_VERSION,
            f"actual={__version__}",
        )
    )
    results.append(
        _check(
            "web display version",
            f'WEB_VERSION_TARGET = "{EXPECTED_DISPLAY_VERSION}"' in web_source,
            f"expected={EXPECTED_DISPLAY_VERSION}",
        )
    )

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        server = WebServer(root=root, host=HOST, port=0)
        url = server.start()
        session = HttpSession(int(url.rsplit(":", 1)[1]))
        session.establish()
        try:
            health = session.request("/api/health")
            health_document = health.json
            results.append(
                _check(
                    "loopback health and version",
                    health.status == 200
                    and isinstance(health_document, dict)
                    and health_document.get("version") == EXPECTED_DISPLAY_VERSION
                    and health_document.get("loopback") is True,
                    f"HTTP {health.status}; body={health_document}",
                )
            )

            now = datetime.now(timezone.utc)
            expiring = _create_project(
                session,
                _project_payload(
                    "Expiring Soon", now - timedelta(minutes=5), now + timedelta(minutes=30)
                ),
            )
            expiring_document = expiring.json
            expiring_project = (
                expiring_document.get("project", {}) if isinstance(expiring_document, dict) else {}
            )
            expiring_status = _status(
                session, str(expiring_project.get("project_id", ""))
            )
            results.append(
                _check(
                    "expiring-soon warning",
                    expiring.status == 201
                    and isinstance(expiring_status, dict)
                    and expiring_status.get("authorization_status") == "valid"
                    and expiring_status.get("authorization_expiry_warning") == "expiring-soon"
                    and isinstance(
                        expiring_status.get("authorization_remaining_seconds"), int
                    ),
                    f"HTTP {expiring.status}; status={expiring_status}",
                )
            )

            active = _create_project(
                session,
                _project_payload(
                    "Active Authorization", now - timedelta(minutes=5), now + timedelta(days=2)
                ),
            )
            active_document = active.json
            active_project = (
                active_document.get("project", {}) if isinstance(active_document, dict) else {}
            )
            active_status = _status(
                session, str(active_project.get("project_id", ""))
            )
            results.append(
                _check(
                    "active authorization without warning",
                    active.status == 201
                    and isinstance(active_status, dict)
                    and active_status.get("authorization_status") == "valid"
                    and active_status.get("authorization_expiry_warning") is None,
                    f"HTTP {active.status}; status={active_status}",
                )
            )

            expired = _create_project(
                session,
                _project_payload(
                    "Expired Authorization", now - timedelta(days=2), now - timedelta(minutes=5)
                ),
            )
            expired_document = expired.json
            expired_project = (
                expired_document.get("project", {}) if isinstance(expired_document, dict) else {}
            )
            expired_status = _status(
                session, str(expired_project.get("project_id", ""))
            )
            results.append(
                _check(
                    "expired authorization blocks execution",
                    expired.status == 201
                    and isinstance(expired_status, dict)
                    and expired_status.get("authorization_status") == "expired"
                    and expired_status.get("blocked") is True,
                    f"HTTP {expired.status}; status={expired_status}",
                )
            )

            not_started = _create_project(
                session,
                _project_payload(
                    "Future Authorization", now + timedelta(hours=2), now + timedelta(days=2)
                ),
            )
            not_started_document = not_started.json
            not_started_project = (
                not_started_document.get("project", {})
                if isinstance(not_started_document, dict)
                else {}
            )
            not_started_status = _status(
                session, str(not_started_project.get("project_id", ""))
            )
            results.append(
                _check(
                    "not-yet-valid authorization blocks execution",
                    not_started.status == 201
                    and isinstance(not_started_status, dict)
                    and not_started_status.get("authorization_status") == "not-yet-valid"
                    and not_started_status.get("blocked") is True,
                    f"HTTP {not_started.status}; status={not_started_status}",
                )
            )

            expiring_id = str(expiring_project.get("project_id", ""))
            unauthorized = HttpSession(int(url.rsplit(":", 1)[1]))
            unauthorized_audit = unauthorized.request(
                f"/api/projects/{expiring_id}/authorization/audit"
            )
            results.append(
                _check(
                    "authorization audit requires session",
                    unauthorized_audit.status == 401,
                    f"HTTP {unauthorized_audit.status}",
                )
            )

            audit_response = _audit(session, expiring_id)
            audit_document = audit_response.json
            records = (
                audit_document.get("records", [])
                if isinstance(audit_document, dict)
                else []
            )
            audit_text = audit_response.body.decode("utf-8", errors="replace")
            results.append(
                _check(
                    "hash-chained authorization audit records",
                    audit_response.status == 200
                    and len(records) >= 2
                    and all(
                        isinstance(record, dict)
                        and str(record.get("event_hash", "")).startswith("sha256:")
                        for record in records
                    )
                    and str(records[-1].get("previous_hash", "")).startswith("sha256:")
                    and records[-1].get("event") == "status-observed"
                    and records[-1].get("authorization_expiry_warning")
                    == "expiring-soon",
                    f"HTTP {audit_response.status}; count={len(records)}",
                )
            )
            results.append(
                _check(
                    "authorization audit privacy boundary",
                    "local acceptance authorization" not in audit_text
                    and str(temporary) not in audit_text
                    and "authorization/audit.jsonl" not in audit_text,
                    "audit response leaked authorization text or a local path",
                )
            )

            audit_path = (
                root
                / str(expiring_project.get("path", ""))
                / "authorization"
                / "audit.jsonl"
            )
            before_count = len(records)
            _status(session, expiring_id)
            after_response = _audit(session, expiring_id)
            after_document = after_response.json
            after_records = (
                after_document.get("records", [])
                if isinstance(after_document, dict)
                else []
            )
            results.append(
                _check(
                    "status observations append audit events",
                    len(after_records) == before_count + 1,
                    f"before={before_count}; after={len(after_records)}",
                )
            )

            with audit_path.open("a", encoding="utf-8") as handle:
                handle.write("{\"tampered\":true}\n")
            tampered = _audit(session, expiring_id)
            tampered_text = tampered.body.decode("utf-8", errors="replace")
            results.append(
                _check(
                    "tampered authorization audit fails closed",
                    tampered.status == 400
                    and "invalid" in tampered_text.lower()
                    and str(temporary) not in tampered_text,
                    f"HTTP {tampered.status}; body={tampered_text[:160]}",
                )
            )

            results.extend(_static_checks(session))
        finally:
            server.stop()
    return results


def main() -> int:
    results = _run_checks()
    for result in results:
        print(f"[{'PASS' if result.passed else 'FAIL'}] {result.name}: {result.detail}")
    passed = sum(result.passed for result in results)
    total = len(results)
    print(f"Checks: {passed}/{total} passed")
    print(
        "Web v0.5.12-alpha authorization observability acceptance: "
        + ("PASS" if passed == total else "FAIL")
    )
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
