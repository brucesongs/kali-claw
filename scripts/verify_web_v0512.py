#!/usr/bin/env python3
"""Fail-closed acceptance checks for kali-claw v0.5.12-alpha.

The release closure covers approval identity binding, offline verification of
signed authorization audit exports, and read-only delivery packages. The script
binds only to loopback, uses the standard-library HTTP client, and does not
contact a model or an external target.
"""

from __future__ import annotations

import contextlib
import getpass
import io
import json
import sys
import tempfile
import zipfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from kali_claw.authorization_audit import (
    render_audit_export_markdown,
    verify_audit_export_file,
)
from kali_claw.authorization_delivery import verify_read_only_delivery
from kali_claw.authorization_identity import current_system_user_identity
from kali_claw.authorization_renewal import request_authorization_renewal
from kali_claw.cli import run_cli
from kali_claw.report import generate_report
from kali_claw.stage_runner import run_stage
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
        connection = HTTPConnection(HOST, self.port, timeout=15)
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


def _project_path(root: Path, response: Response) -> Path | None:
    document = response.json
    if not isinstance(document, dict):
        return None
    project = document.get("project")
    if not isinstance(project, dict):
        return None
    relative = project.get("path")
    if not isinstance(relative, str) or not relative:
        return None
    return root / relative


def _status(session: HttpSession, project_id: str) -> dict[str, Any]:
    response = session.request(f"/api/projects/{project_id}/status")
    document = response.json
    if isinstance(document, dict) and isinstance(document.get("status"), dict):
        return document["status"]
    return {}


def _cli(*args: str) -> tuple[int, str]:
    output = io.StringIO()
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
        code = run_cli(list(args))
    return code, output.getvalue()


def _static_checks(session: HttpSession) -> list[CheckResult]:
    response = session.request("/")
    parser = StaticAssetParser()
    parser.feed(response.body.decode("utf-8", errors="replace"))
    results = [
        _check(
            "frontend exposes local static resources",
            response.status == 200 and len(parser.assets) >= 3,
            f"assets={parser.assets}",
        )
    ]
    for asset in parser.assets:
        asset_response = session.request(asset)
        results.append(
            _check(
                f"local static resource loads: {asset}",
                asset_response.status == 200 and len(asset_response.body) > 0,
                f"status={asset_response.status}",
            )
        )
    app = (ROOT / "src" / "kali_claw" / "web_static" / "app.js").read_text(
        encoding="utf-8"
    )
    results.append(
        _check(
            "frontend does not use browser storage or client-side authorization time",
            all(
                token not in app
                for token in (
                    "localStorage",
                    "sessionStorage",
                    "document.cookie",
                    "Date.now",
                    "new Date().getTime",
                    "performance.now",
                )
            ),
            "browser storage and client time are forbidden",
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
        "authorization-approval-identity-name",
        "authorization-approval-key-id",
        "authorization-approval-key-fingerprint",
        "authorization-approval-key-algorithm",
        "authorization-approval-identity-status",
        "export-authorization-audit-verification-guide",
        "read-only-delivery-package-status",
        "read-only-delivery-package-file-table-body",
        "export-read-only-delivery-package",
    }
    required_i18n_keys = {
        "s.approval-identity-binding",
        "s.approval-identity",
        "s.approval-key-id",
        "s.approval-key-fingerprint",
        "s.approval-key-algorithm",
        "s.approval-identity-status",
        "s.export-authorization-audit-verification-guide",
        "s.read-only-delivery-package",
        "s.read-only-delivery-package-note",
        "s.refresh-read-only-delivery-package",
        "s.export-read-only-delivery-package",
        "d.authorizationApprovalIdentityBound",
        "d.authorizationApprovalIdentityInvalid",
        "d.authorizationApprovalIdentityUnknown",
        "d.authorizationApprovalIdentityRequired",
        "d.authorizationAuditGuideExporting",
        "d.authorizationAuditGuideExported",
        "d.authorizationAuditGuideExportFailed",
        "d.authorizationAuditGuideEmpty",
        "d.readOnlyDeliveryPackageReady",
        "d.readOnlyDeliveryPackageUnavailable",
        "d.readOnlyDeliveryPackageExporting",
        "d.readOnlyDeliveryPackageExported",
        "d.readOnlyDeliveryPackageExportFailed",
    }
    return [
        _check(
            "frontend exposes approval identity and read-only delivery controls",
            all(f'id="{identifier}"' in index for identifier in required_index_ids),
            "identity, verification guide, and delivery controls must exist",
        ),
        _check(
            "frontend calls backend identity and delivery APIs",
            "API_AUTHORIZATION_APPROVAL_IDENTITY" in app
            and "API_READ_ONLY_DELIVERY_PACKAGE" in app
            and "API_READ_ONLY_DELIVERY_PACKAGE_DOWNLOAD" in app,
            "identity and delivery workflows must use backend APIs",
        ),
        _check(
            "frontend disables approval until backend identity is valid",
            'request.status !== "pending" || !state.authorizationApprovalIdentityValid' in app
            and "d.authorizationApprovalIdentityRequired" in app,
            "the backend identity must gate renewal approval",
        ),
        _check(
            "bilingual approval identity and delivery copy has parity",
            all(i18n.count(f'"{key}":') == 2 for key in required_i18n_keys),
            "every required key must exist in Chinese and English",
        ),
    ]


def _identity_and_renewal_checks(
    session: HttpSession, root: Path
) -> tuple[list[CheckResult], Path | None]:
    results: list[CheckResult] = []
    now = datetime.now(timezone.utc)
    created = session.request(
        "/api/projects",
        "POST",
        _project_payload(
            "Identity Binding", now - timedelta(minutes=5), now + timedelta(days=1)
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
    path = _project_path(root, created)
    if not project_id or path is None:
        return results, None

    identity = session.request(
        f"/api/projects/{project_id}/authorization/approval-identity"
    )
    identity_document = identity.json
    expected_identity = current_system_user_identity()
    results.extend(
        [
            _check(
                "approval identity is bound to the effective local system user",
                identity.status == 200
                and isinstance(identity_document, dict)
                and identity_document.get("identity", {}).get("name")
                == expected_identity.user
                and identity_document.get("identity", {}).get("uid")
                == expected_identity.uid
                and identity_document.get("identity_bound") is True,
                f"status={identity.status}",
            ),
            _check(
                "approval identity exposes non-secret key metadata only",
                isinstance(identity_document, dict)
                and identity_document.get("key", {}).get("algorithm") == "hmac-sha256"
                and identity_document.get("key", {}).get("valid") is True
                and "audit-export.key" not in identity.body.decode(
                    "utf-8", errors="replace"
                ),
                "key id, fingerprint, and algorithm are allowed; key bytes are not",
            ),
        ]
    )

    renewal = session.request(
        f"/api/projects/{project_id}/authorization/renew",
        "POST",
        {
            "authorization_content": "identity-bound renewal\n",
            "start_time": _iso(now - timedelta(minutes=1)),
            "end_time": _iso(now + timedelta(days=2)),
        },
    )
    renewal_document = renewal.json
    request_id = (
        renewal_document.get("renewal_request", {}).get("request_id")
        if isinstance(renewal_document, dict)
        else None
    )
    before = json.loads((path / "project.json").read_text(encoding="utf-8"))
    wrong = session.request(
        f"/api/projects/{project_id}/authorization/renew/approve",
        "POST",
        {
            "request_id": request_id,
            "approved_by": "not-the-effective-local-user",
            "approval_note": "must fail closed",
        },
    )
    after_wrong = json.loads((path / "project.json").read_text(encoding="utf-8"))
    results.append(
        _check(
            "wrong approval identity is rejected without changing authorization",
            renewal.status == 202
            and wrong.status == 400
            and after_wrong["authorization"]["sha256"]
            == before["authorization"]["sha256"],
            f"request={renewal.status}, approval={wrong.status}",
        )
    )

    correct = session.request(
        f"/api/projects/{project_id}/authorization/renew/approve",
        "POST",
        {
            "request_id": request_id,
            "approved_by": getpass.getuser(),
            "approval_note": "approved by the effective local user",
        },
    )
    correct_document = correct.json
    approval = (
        correct_document.get("renewal") if isinstance(correct_document, dict) else None
    )
    results.append(
        _check(
            "effective local user approval is bound into the renewal record",
            correct.status == 200
            and isinstance(approval, dict)
            and approval.get("approved_by") == expected_identity.user
            and approval.get("approved_by_type") == "system-user"
            and approval.get("approved_by_uid") == expected_identity.uid,
            f"status={correct.status}",
        )
    )
    return results, path


def _offline_audit_checks(
    session: HttpSession, root: Path, project: Path
) -> list[CheckResult]:
    project_id = json.loads((project / "project.json").read_text(encoding="utf-8"))[
        "project_id"
    ]
    export_response = session.request(
        f"/api/projects/{project_id}/authorization/audit/export"
    )
    export_document = export_response.json
    export = (
        export_document.get("audit_export")
        if isinstance(export_document, dict)
        else None
    )
    export_path = root / "authorization-audit.json"
    export_path.write_text(json.dumps(export), encoding="utf-8")
    key_path = project / "authorization" / "audit-export.key"
    json_verification = verify_audit_export_file(export_path, key_path)

    markdown_path = root / "authorization-audit.md"
    markdown_path.write_text(render_audit_export_markdown(export), encoding="utf-8")
    markdown_verification = verify_audit_export_file(markdown_path, key_path)
    cli_code, cli_output = _cli(
        "authorization-audit",
        "verify",
        "--project",
        str(project),
        "--export",
        str(markdown_path),
    )

    tampered = dict(export)
    tampered["event_count"] = int(tampered["event_count"]) + 1
    tampered_path = root / "tampered-audit.json"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
    tampered_verification = verify_audit_export_file(tampered_path, key_path)

    return [
        _check(
            "signed authorization audit export is available",
            export_response.status == 200
            and bool(export)
            and export.get("hash_chain_valid") is True
            and export.get("signature_valid") is True,
            f"status={export_response.status}",
        ),
        _check(
            "JSON audit export verifies offline",
            json_verification.get("valid") is True
            and json_verification.get("signature_valid") is True
            and json_verification.get("hash_chain_valid") is True,
            f"verification={json_verification}",
        ),
        _check(
            "Markdown audit envelope verifies offline",
            markdown_verification.get("valid") is True,
            f"verification={markdown_verification}",
        ),
        _check(
            "CLI offline audit verification succeeds",
            cli_code == 0 and "Valid: yes" in cli_output,
            f"code={cli_code}, output={cli_output.strip()}",
        ),
        _check(
            "tampered audit export fails closed offline",
            tampered_verification.get("valid") is False
            and tampered_verification.get("signature_valid") is False,
            f"verification={tampered_verification}",
        ),
    ]


def _read_only_delivery_checks(
    session: HttpSession, root: Path
) -> tuple[list[CheckResult], Path | None]:
    results: list[CheckResult] = []
    now = datetime.now(timezone.utc)
    created = session.request(
        "/api/projects",
        "POST",
        _project_payload(
            "Readonly Delivery", now - timedelta(minutes=5), now + timedelta(days=1)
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
            _check(
                "read-only delivery project can be created",
                False,
                f"status={created.status}",
            )
        )
        return results, None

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
            "report must exist before read-only delivery",
        )
    )

    expired = request_authorization_renewal(
        project_path=path,
        start_time=_iso(now - timedelta(days=2)),
        end_time=_iso(now - timedelta(days=1)),
        emergency_contact="Duty desk",
        authorization_content="expired acceptance renewal\n",
    )
    approval = session.request(
        f"/api/projects/{project_id}/authorization/renew/approve",
        "POST",
        {
            "request_id": expired.request_id,
            "approved_by": getpass.getuser(),
            "approval_note": "approve expired window for read-only delivery",
        },
    )
    status = _status(session, str(project_id))
    boundary = status.get("authorization_report_boundary")
    results.append(
        _check(
            "expired authorization enters report read-only delivery mode",
            approval.status == 200
            and status.get("authorization_status") == "expired"
            and status.get("report_read_only") is True
            and boundary.get("report_export_allowed") is True
            and boundary.get("report_generation_allowed") is False,
            f"approval={approval.status}, boundary={boundary}",
        )
    )

    summary_response = session.request(
        f"/api/projects/{project_id}/reports/read-only-package"
    )
    summary_document = summary_response.json
    summary = (
        summary_document.get("package")
        if isinstance(summary_document, dict)
        else None
    )
    results.append(
        _check(
            "read-only delivery package summary is backend-derived",
            summary_response.status == 200
            and isinstance(summary, dict)
            and summary.get("report_read_only") is True
            and summary.get("report_export_allowed") is True
            and summary.get("report_generation_allowed") is False
            and summary.get("hash_chain_valid") is True
            and summary.get("signature", {}).get("valid") is True,
            f"status={summary_response.status}",
        )
    )

    package_path = root / "kali-claw-read-only-delivery.zip"
    export_code, export_output = _cli(
        "delivery",
        "export",
        "--project",
        str(path),
        "--output",
        str(package_path),
    )
    verify_code, verify_output = _cli(
        "delivery",
        "verify",
        "--project",
        str(path),
        "--package",
        str(package_path),
    )
    verification = verify_read_only_delivery(
        package_path, project_path=path
    )
    with zipfile.ZipFile(package_path, "r") as archive:
        names = set(archive.namelist())
    results.extend(
        [
            _check(
                "CLI exports a read-only delivery package",
                export_code == 0 and package_path.is_file(),
                f"code={export_code}, output={export_output.strip()}",
            ),
            _check(
                "delivery package contains manifest, audit, evidence index, and reports",
                {
                    "DELIVERY-MANIFEST.json",
                    "authorization-audit.json",
                    "evidence-index.json",
                    "report/final-report.md",
                }.issubset(names),
                f"names={sorted(names)}",
            ),
            _check(
                "delivery package excludes the signing key and raw tool outputs",
                "authorization/audit-export.key" not in names
                and not any(
                    name.startswith("evidence/tool-runs/") for name in names
                ),
                "key bytes and raw outputs must not be packaged",
            ),
            _check(
                "CLI verifies the read-only delivery package offline",
                verify_code == 0 and "Valid: yes" in verify_output,
                f"code={verify_code}, output={verify_output.strip()}",
            ),
            _check(
                "delivery verification validates manifest, audit, and report hashes",
                verification.get("valid") is True
                and verification.get("manifest_valid") is True
                and verification.get("audit_export_valid") is True
                and verification.get("report_hashes_valid") is True
                and int(verification.get("report_count") or 0) > 0,
                f"verification={verification}",
            ),
            _check(
                "read-only delivery package is privacy-safe",
                str(root) not in package_path.read_bytes().decode(
                    "latin-1", errors="ignore"
                )
                and "expired acceptance renewal" not in package_path.read_bytes().decode(
                    "latin-1", errors="ignore"
                ),
                "local paths and authorization text must not be exported",
            ),
        ]
    )

    tampered_path = root / "tampered-delivery.zip"
    with zipfile.ZipFile(package_path, "r") as source:
        with zipfile.ZipFile(tampered_path, "w") as target:
            for name in source.namelist():
                content = source.read(name)
                if name == "report/final-report.md":
                    content += b"\ntampered\n"
                target.writestr(name, content)
    tampered = verify_read_only_delivery(tampered_path, project_path=path)
    results.append(
        _check(
            "tampered read-only delivery package fails closed",
            tampered.get("valid") is False
            and tampered.get("report_hashes_valid") is False,
            f"verification={tampered}",
        )
    )
    return results, path


def main() -> int:
    results = _frontend_contract_checks()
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
            results.extend(
                [
                    _check(
                        "package version",
                        (ROOT / "VERSION").read_text(encoding="utf-8").strip()
                        == EXPECTED_PACKAGE_VERSION,
                        f"expected={EXPECTED_PACKAGE_VERSION}",
                    ),
                    _check(
                        "web display version",
                        health_document.get("version") == EXPECTED_DISPLAY_VERSION
                        if isinstance(health_document, dict)
                        else False,
                        f"status={health.status}",
                    ),
                    _check(
                        "loopback health and version",
                        health.status == 200
                        and health_document.get("loopback") is True
                        if isinstance(health_document, dict)
                        else False,
                        f"status={health.status}",
                    ),
                ]
            )
            results.extend(_static_checks(session))
            identity_results, identity_project = _identity_and_renewal_checks(
                session, root
            )
            results.extend(identity_results)
            if identity_project is not None:
                results.extend(
                    _offline_audit_checks(session, root, identity_project)
                )
            delivery_results, _delivery_project = _read_only_delivery_checks(
                session, root
            )
            results.extend(delivery_results)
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
        "Web v0.5.12-alpha approval identity, offline verification, and read-only delivery acceptance: "
        + ("PASS" if passed == total else "FAIL")
    )
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
