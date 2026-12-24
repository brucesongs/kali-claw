"""Zero-dependency local Web API for the kali-claw workbench.

The server is intentionally conservative: it binds only to loopback, exposes a
same-origin JSON API, protects state-changing requests with a session cookie
and CSRF token, and delegates every workflow mutation to the existing core
modules. It does not add a CORS policy and never enables cross-origin access.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import io
import json
import mimetypes
import os
import re
import secrets
import tempfile
import threading
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import parse_qs, unquote, urlparse
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from .agents import AGENT_ADAPTERS
from .authorization_audit import (
    AuthorizationAuditStore,
    AuthorizationAuditError,
    parse_authorization_audit_markdown,
    render_audit_export_markdown,
)
from .authorization_delivery import build_read_only_delivery
from .authorization_identity import current_system_user_identity
from .authorization_renewal import (
    approve_authorization_renewal,
    list_authorization_renewal_requests,
    reject_authorization_renewal,
    request_authorization_renewal,
)
from .assets import AssetGraph
from .artifacts import ArtifactSubmitResult, submit_artifact
from .coverage_tasks import CoverageTaskStore
from .evidence import EvidenceError, EvidenceStore
from .findings import FindingRegistry
from .project import init_project, load_project, remove_empty_project, slugify
from .report import generate_report
from .retest import RetestResult, list_retests, run_retest
from .sandbox import build_policy, describe_policy, sandbox_available
from .schemas import HIGH_RISK_STAGES, STAGE_REQUIREMENTS
from .scope import is_target_in_scope
from .stage_runner import run_stage
from .state import (
    authorization_state,
    build_status,
    record_authorization_observation,
    refresh_status,
)


MAX_REQUEST_BYTES = 4 * 1024 * 1024
MAX_BASE64_ARTIFACT_REQUEST_BYTES = 6 * 1024 * 1024
MAX_BATCH_ARTIFACTS = 12
MAX_BATCH_BASE64_ARTIFACT_REQUEST_BYTES = 68 * 1024 * 1024
MAX_BATCH_ARTIFACT_BYTES = 4 * 1024 * 1024
MAX_PROJECT_SCAN = 10_000
MAX_ACTIVE_AGENT_JOBS = 4
SESSION_COOKIE = "kali_claw_session"
SESSION_TTL_SECONDS = 12 * 60 * 60
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
WEB_VERSION_TARGET = "v0.5.12-alpha"
REPORT_BASE_FILES = (
    "final-report.md",
    "executive-summary.md",
    "scope-and-methodology.md",
    "findings-summary.md",
    "evidence-index.md",
    "artifact-trail.md",
    "remediation-plan.md",
    "retest-results.md",
)
TECHNICAL_REPORT_PATTERN = re.compile(r"^F-[0-9]{4,}\.md$")


class WebError(ValueError):
    """A user-facing error raised by the local Web API."""


@dataclass
class WebSession:
    token: str
    csrf_token: str
    expires_at: datetime


@dataclass
class AgentJob:
    job_id: str
    project_id: str
    stage: str
    agent: str
    status: str
    created_at: str
    updated_at: str
    result: dict[str, Any] | None = None
    error: str | None = None


@dataclass(frozen=True)
class WebFileResponse:
    """A non-JSON response used for controlled project file downloads."""

    body: bytes
    content_type: str
    filename: str


@dataclass(frozen=True)
class BatchArtifactItem:
    """One decoded item from a transactional artifact batch request."""

    index: int
    stage: str
    destination: str
    content: bytes
    human_approval: str | None


@dataclass(frozen=True)
class BatchItemError:
    """A per-item validation failure that must not mutate the project."""

    index: int
    stage: str | None
    destination: str | None
    error: str


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso_now() -> str:
    return _utc_now().isoformat(timespec="seconds").replace("+00:00", "Z")


def _mapping(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise WebError(f"{field} must be a JSON object")
    return value


def _string(payload: Mapping[str, Any], field: str, *, required: bool = True) -> str:
    value = payload.get(field)
    if value is None:
        if required:
            raise WebError(f"{field} is required")
        return ""
    if not isinstance(value, str):
        raise WebError(f"{field} must be a string")
    return value.strip()


def _string_list(payload: Mapping[str, Any], field: str) -> list[str]:
    value = payload.get(field, [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise WebError(f"{field} must be an array of strings")
    return [item.strip() for item in value if item.strip()]


def _nonempty_text(payload: Mapping[str, Any], field: str) -> str:
    value = payload.get(field)
    if not isinstance(value, str) or not value.strip():
        raise WebError(f"{field} is required and cannot be empty")
    return value


def _relative_project_path(project_path: Path, value: Path) -> str:
    return str(value.resolve().relative_to(project_path))


class WebServer:
    """A loopback HTTP server that exposes the workbench without dependencies."""

    def __init__(
        self,
        *,
        root: str | Path = ".",
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        if host not in LOOPBACK_HOSTS:
            raise WebError("Web workbench may only bind to a loopback host")
        self.root = Path(root).expanduser().resolve()
        if not self.root.is_dir():
            raise WebError(f"Web workbench root is not a directory: {self.root}")
        self.host = host
        self.port = port
        self.static_root = Path(__file__).resolve().with_name("web_static")
        self._sessions: dict[str, WebSession] = {}
        self._sessions_lock = threading.Lock()
        self._jobs: dict[str, AgentJob] = {}
        self._jobs_lock = threading.Lock()
        self._job_threads: dict[str, threading.Thread] = {}
        self._project_locks: dict[str, threading.RLock] = {}
        self._project_locks_lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._handler_class = self._build_handler()

    def _project_write_lock(self, project_path: Path) -> threading.RLock:
        """Return a per-project lock so transactional writes cannot interleave."""

        key = str(project_path.resolve())
        with self._project_locks_lock:
            lock = self._project_locks.get(key)
            if lock is None:
                lock = threading.RLock()
                self._project_locks[key] = lock
            return lock

    @property
    def url(self) -> str:
        if self._server is None:
            raise WebError("Web workbench server is not started")
        host = "[::1]" if self.host == "::1" else self.host
        return f"http://{host}:{self.port}"

    def start(self) -> str:
        if self._server is not None:
            return self.url
        try:
            self._server = ThreadingHTTPServer(
                (self.host, self.port), self._handler_class
            )
        except OSError as exc:
            raise WebError(f"Web workbench could not bind: {exc}") from exc
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="kali-claw-web",
            daemon=True,
        )
        self._thread.start()
        return self.url

    def serve_forever(self) -> None:
        self.start()
        self.wait()

    def wait(self) -> None:
        if self._thread is not None:
            self._thread.join()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        with self._jobs_lock:
            threads = list(self._job_threads.values())
        for thread in threads:
            thread.join(timeout=5)

    def _build_handler(self) -> type[BaseHTTPRequestHandler]:
        server = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:  # noqa: N802 - stdlib naming
                try:
                    request_path = self.path.split("?", 1)[0]
                    if request_path.startswith("/api/") or request_path == "/healthz":
                        status, payload, set_cookie = server._api_get(
                            self.path, self.headers
                        )
                        if isinstance(payload, WebFileResponse):
                            self._file(status, payload)
                        else:
                            self._json(status, payload, set_cookie=set_cookie)
                    else:
                        self._static()
                except WebError as exc:
                    self._error(400, str(exc))
                except _HTTPError as exc:
                    self._error(exc.status, exc.message)
                except ValueError as exc:
                    self._error(400, str(exc))
                except OSError:
                    self._error(500, "local workbench operation failed")

            def do_POST(self) -> None:  # noqa: N802 - stdlib naming
                try:
                    status, payload = server._api_post(self.path, self)
                    self._json(status, payload)
                except _HTTPError as exc:
                    self._error(exc.status, exc.message)
                except WebError as exc:
                    self._error(400, str(exc))
                except ValueError as exc:
                    self._error(400, str(exc))
                except OSError:
                    self._error(500, "local workbench operation failed")

            def _json(
                self,
                status: int,
                payload: Mapping[str, Any],
                *,
                set_cookie: str | None = None,
            ) -> None:
                body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode(
                    "utf-8"
                )
                self.send_response(status)
                if set_cookie:
                    self.send_header("Set-Cookie", set_cookie)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def _error(self, status: int, message: str) -> None:
                self._json(status, {"error": server._sanitize_error(message)})

            def _file(self, status: int, response: WebFileResponse) -> None:
                self.send_response(status)
                self.send_header("Content-Type", response.content_type)
                self.send_header("Content-Length", str(len(response.body)))
                self.send_header(
                    "Content-Disposition", f'attachment; filename="{response.filename}"'
                )
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(response.body)

            def _static(self) -> None:
                path = unquote(self.path.split("?", 1)[0])
                if path == "/":
                    path = "/static/index.html"
                elif path == "/static/":
                    path = "/static/index.html"
                elif not path.startswith("/static/"):
                    self._error(404, "not found")
                    return

                relative = path[len("/static/") :]
                target = (server.static_root / relative).resolve()
                if (
                    not relative
                    or server.static_root.resolve() not in target.parents
                    or not target.is_file()
                ):
                    self._error(404, "static asset not found")
                    return
                content_type = (
                    mimetypes.guess_type(target.name)[0] or "application/octet-stream"
                )
                body = target.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        return Handler

    def _api_get(
        self, raw_path: str, headers: Mapping[str, str]
    ) -> tuple[int, dict[str, Any] | WebFileResponse, str | None]:
        self._validate_request_host(headers)
        self._reject_cross_origin(headers)
        parsed_url = urlparse(raw_path)
        query = parse_qs(parsed_url.query)
        path = unquote(parsed_url.path).rstrip("/")
        if path in {"/api/health", "/healthz"}:
            return (
                200,
                {"status": "ok", "version": WEB_VERSION_TARGET, "loopback": True},
                None,
            )
        if path == "/api/session":
            session = self._ensure_session(headers.get("Cookie"))
            return (
                200,
                {
                    "csrf_token": session.csrf_token,
                    "expires_at": session.expires_at.isoformat().replace("+00:00", "Z"),
                    "cookie": SESSION_COOKIE,
                    "cookie_attributes": "HttpOnly; SameSite=Strict; Path=/",
                },
                self._set_cookie(session),
            )
        if path == "/api/stages":
            return 200, {"stages": self._stage_catalog()}, None
        if path == "/api/agents":
            return 200, {"agents": sorted(AGENT_ADAPTERS)}, None
        if path == "/api/projects":
            return 200, {"projects": self._project_summaries()}, None
        if path == "/api/jobs":
            return 200, {"jobs": self._job_summaries()}, None

        if path.startswith("/api/projects/"):
            remainder = path[len("/api/projects/") :]
            project_id, _, action = remainder.partition("/")
            if not action:
                project = self._project_path(project_id)
                return (
                    200,
                    {
                        "project": self._project_document(project),
                        "status": self._status_with_audit(project, "web-project-detail").to_dict(),
                    },
                    None,
                )
            if action == "status":
                project = self._project_path(project_id)
                return (
                    200,
                    {
                        "status": self._status_with_audit(
                            project, "web-status"
                        ).to_dict()
                    },
                    None,
                )
            if action == "authorization/audit":
                if self._session_from_cookie(headers.get("Cookie")) is None:
                    raise _HTTPError(401, "Web workbench session is required")
                project = self._project_path(project_id)
                return 200, self._authorization_audit_response(project_id, project), None
            if action == "authorization/audit/export":
                if self._session_from_cookie(headers.get("Cookie")) is None:
                    raise _HTTPError(401, "Web workbench session is required")
                project = self._project_path(project_id)
                export = AuthorizationAuditStore(project).export()
                export_format = (query.get("format") or ["json"])[0].lower()
                if export_format == "markdown":
                    return 200, WebFileResponse(
                        body=render_audit_export_markdown(export).encode("utf-8"),
                        content_type="text/markdown; charset=utf-8",
                        filename="authorization-audit.md",
                    ), None
                if export_format != "json":
                    raise WebError("format must be json or markdown")
                return 200, {
                    "project_id": project_id,
                    "audit_export": export,
                }, None
            if action == "authorization/approval-identity":
                if self._session_from_cookie(headers.get("Cookie")) is None:
                    raise _HTTPError(401, "Web workbench session is required")
                project = self._project_path(project_id)
                return 200, self._approval_identity_response(project_id, project), None
            if action == "authorization/renewal-requests":
                if self._session_from_cookie(headers.get("Cookie")) is None:
                    raise _HTTPError(401, "Web workbench session is required")
                project = self._project_path(project_id)
                requests = list_authorization_renewal_requests(project)
                return 200, {
                    "project_id": project_id,
                    "renewal_requests": [
                        {
                            key: value
                            for key, value in request.items()
                            if key != "emergency_contact"
                        }
                        for request in requests
                    ],
                }, None
            if action == "stage-board":
                project = self._project_path(project_id)
                return (
                    200,
                    {
                        "project_id": project_id,
                        "current_stage": build_status(project).current_stage,
                        "stages": self._stage_catalog(),
                    },
                    None,
                )
            if action == "assets":
                project = self._project_path(project_id)
                graph = AssetGraph(project)
                assets = graph.view()
                return (
                    200,
                    {
                        "project_id": project_id,
                        "assets": assets,
                        "stats": self._asset_stats(graph, assets),
                    },
                    None,
                )
            if action == "assets/graph":
                project = self._project_path(project_id)
                graph = AssetGraph(project)
                return 200, self._asset_graph_response(project_id, graph), None
            if action == "assets/coverage":
                project = self._project_path(project_id)
                coverage = AssetGraph(project).coverage()
                return 200, {"project_id": project_id, "coverage": coverage}, None
            if action == "coverage/tasks":
                if self._session_from_cookie(headers.get("Cookie")) is None:
                    raise _HTTPError(401, "Web workbench session is required")
                project = self._project_path(project_id)
                result = CoverageTaskStore(project).list_tasks()
                return (
                    200,
                    {
                        "project_id": project_id,
                        "tasks": result["tasks"],
                        "stats": result["stats"],
                        "coverage": result["coverage"],
                    },
                    None,
                )
            if action == "assets/coverage/tasks":
                if self._session_from_cookie(headers.get("Cookie")) is None:
                    raise _HTTPError(401, "Web workbench session is required")
                project = self._project_path(project_id)
                result = CoverageTaskStore(project).list_tasks()
                return (
                    200,
                    {
                        "project_id": project_id,
                        "coverage_tasks": result["tasks"],
                        "stats": result["stats"],
                        "coverage": result["coverage"],
                    },
                    None,
                )
            if action.startswith("evidence/"):
                if self._session_from_cookie(headers.get("Cookie")) is None:
                    raise _HTTPError(401, "Web workbench session is required")
                evidence_id = action[len("evidence/") :]
                if (
                    not evidence_id
                    or "/" in evidence_id
                    or "\\" in evidence_id
                    or evidence_id in {".", ".."}
                ):
                    raise WebError("invalid evidence_id")
                project = self._project_path(project_id)
                return (
                    200,
                    self._evidence_detail(project_id, project, evidence_id),
                    None,
                )
            if action == "evidence":
                project = self._project_path(project_id)
                records = EvidenceStore(project)._load_index()["records"]
                return 200, {"evidence": list(records)}, None
            if action == "findings":
                project = self._project_path(project_id)
                return (
                    200,
                    {"findings": list(FindingRegistry(project).document["findings"])},
                    None,
                )
            if action == "policy":
                project = self._project_path(project_id)
                return 200, {"policy": self._policy_document(project)}, None
            if action == "retests":
                project = self._project_path(project_id)
                return 200, {"retests": list_retests(project)}, None
            if action == "reports":
                if self._session_from_cookie(headers.get("Cookie")) is None:
                    raise _HTTPError(401, "Web workbench session is required")
                project = self._project_path(project_id)
                reports = self._report_records(project)
                return (
                    200,
                    {
                        "project_id": project_id,
                        "count": len(reports),
                        "reports": reports,
                    },
                    None,
                )
            if action == "reports/download":
                if self._session_from_cookie(headers.get("Cookie")) is None:
                    raise _HTTPError(401, "Web workbench session is required")
                project = self._project_path(project_id)
                return 200, self._reports_zip_download(project), None
            if action == "reports/read-only-package":
                if self._session_from_cookie(headers.get("Cookie")) is None:
                    raise _HTTPError(401, "Web workbench session is required")
                project = self._project_path(project_id)
                _package, summary = build_read_only_delivery(project)
                return 200, {"project_id": project_id, "package": summary}, None
            if action == "reports/read-only-package/download":
                if self._session_from_cookie(headers.get("Cookie")) is None:
                    raise _HTTPError(401, "Web workbench session is required")
                project = self._project_path(project_id)
                return 200, self._read_only_delivery_download(project), None
            if action == "reports/delivery":
                if self._session_from_cookie(headers.get("Cookie")) is None:
                    raise _HTTPError(401, "Web workbench session is required")
                project = self._project_path(project_id)
                return 200, self._read_only_delivery_download(project), None
            if action.startswith("reports/"):
                if self._session_from_cookie(headers.get("Cookie")) is None:
                    raise _HTTPError(401, "Web workbench session is required")
                filename = action[len("reports/") :]
                if not filename:
                    raise _HTTPError(404, "report file not found")
                project = self._project_path(project_id)
                return 200, self._report_file_download(project, filename), None
            if action == "report/download":
                if self._session_from_cookie(headers.get("Cookie")) is None:
                    raise _HTTPError(401, "Web workbench session is required")
                project = self._project_path(project_id)
                return 200, self._final_report_download(project), None

        if path.startswith("/api/jobs/"):
            job_id = path[len("/api/jobs/") :]
            return 200, {"job": self._job_record(job_id)}, None

        raise WebError("unknown endpoint")

    def _api_post(
        self, raw_path: str, handler: BaseHTTPRequestHandler
    ) -> tuple[int, dict[str, Any]]:
        self._validate_request_host(handler.headers)
        path = unquote(raw_path.split("?", 1)[0]).rstrip("/")
        session = self._session_from_cookie(handler.headers.get("Cookie"))
        self._reject_cross_origin(handler.headers)
        if session is None:
            raise _HTTPError(401, "Web workbench session is required")
        token = handler.headers.get("X-CSRF-Token", "")
        if not token or not hmac.compare_digest(token, session.csrf_token):
            raise _HTTPError(403, "valid CSRF token is required")
        artifact_route = path.startswith("/api/projects/") and path.endswith(
            "/artifacts"
        )
        batch_artifact_route = path.startswith("/api/projects/") and path.endswith(
            "/artifacts/batch"
        )
        payload = self._read_json(
            handler,
            max_bytes=(
                MAX_BATCH_BASE64_ARTIFACT_REQUEST_BYTES
                if batch_artifact_route
                else MAX_BASE64_ARTIFACT_REQUEST_BYTES
                if artifact_route
                else MAX_REQUEST_BYTES
            ),
        )

        if path == "/api/projects":
            project = self._create_project(payload)
            return 201, {
                "project": self._project_document(project),
                "status": build_status(project).to_dict(),
            }

        if not path.startswith("/api/projects/"):
            raise WebError("unknown endpoint")
        remainder = path[len("/api/projects/") :]
        project_id, _, action = remainder.partition("/")
        if not action:
            raise WebError("unknown endpoint")
        project = self._project_path(project_id)

        if action == "authorization/audit/verify":
            document_value = payload.get("document")
            if document_value is None:
                markdown = _string(payload, "markdown", required=False)
                if not markdown:
                    raise WebError("document or markdown is required")
                try:
                    document_value = parse_authorization_audit_markdown(markdown)
                except AuthorizationAuditError as exc:
                    return 200, {
                        "project_id": project_id,
                        "verification": {
                            "valid": False,
                            "signature_valid": False,
                            "hash_chain_valid": False,
                            "algorithm": "hmac-sha256",
                            "payload_sha256": None,
                            "error": str(exc),
                        },
                    }
            if not isinstance(document_value, Mapping):
                raise WebError("document must be a JSON object")
            verification = AuthorizationAuditStore(project).verify_export(document_value)
            return 200, {
                "project_id": project_id,
                "verification": verification,
            }

        if action == "authorization/renew":
            previous_project = load_project(project)
            previous_snapshot = build_status(project)
            authorization_content = _string(
                payload, "authorization_content", required=False
            )
            if not authorization_content:
                authorization_content = "\n".join(
                    [
                        "Local authorization renewal",
                        f"Project: {previous_project['name']}",
                        f"Client: {previous_project['client']}",
                        f"Scope: {', '.join(previous_project['target']['assets'])}",
                        f"Window: {_string(payload, 'start_time')} to {_string(payload, 'end_time')}",
                        f"Emergency contact: {_string(payload, 'emergency_contact', required=False) or str(previous_project['authorization'].get('emergency_contact', ''))}",
                    ]
                )
            with self._project_write_lock(project):
                request = request_authorization_renewal(
                    project_path=project,
                    start_time=_string(payload, "start_time"),
                    end_time=_string(payload, "end_time"),
                    emergency_contact=_string(
                        payload, "emergency_contact", required=False
                    )
                    or None,
                    authorization_content=authorization_content,
                )
            snapshot = refresh_status(project)
            current_project = load_project(project)
            return 202, {
                "renewal_request": {
                    "project_id": project_id,
                    "request_id": request.request_id,
                    "status": request.status,
                    "authorization_hash": request.authorization_hash,
                    "start_time": request.start_time,
                    "end_time": request.end_time,
                    "mode": request.mode,
                    "requested_at": request.requested_at,
                    "audit_event_id": request.audit_event_id,
                    "previous": {
                        "mode": previous_snapshot.authorization_mode,
                        "start_time": previous_snapshot.authorization_start_time,
                        "end_time": previous_snapshot.authorization_end_time,
                        "status": previous_snapshot.authorization_status,
                    },
                    "current": {
                        "mode": current_project["authorization"].get("mode"),
                        "start_time": current_project["authorization"].get("start_time"),
                        "end_time": current_project["authorization"].get("end_time"),
                        "status": snapshot.authorization_status,
                    },
                },
                "status": snapshot.to_dict(),
            }

        if action == "authorization/renew/approve":
            with self._project_write_lock(project):
                approval = approve_authorization_renewal(
                    project_path=project,
                    request_id=_string(payload, "request_id"),
                    approved_by=_string(payload, "approved_by", required=False) or None,
                    approval_note=_string(payload, "approval_note", required=False)
                    or None,
                )
            snapshot = refresh_status(project)
            current_project = load_project(project)
            return 200, {
                "renewal": {
                    "project_id": project_id,
                    "request_id": approval.request_id,
                    "status": approval.status,
                    "approved_by": approval.approved_by,
                    "approved_by_type": approval.approved_by_type,
                    "approved_by_uid": approval.approved_by_uid,
                    "approved_at": approval.approved_at,
                    "approval_audit_event_id": approval.approval_audit_event_id,
                    "authorization_hash": approval.renewal.authorization_hash,
                    "start_time": approval.renewal.start_time,
                    "end_time": approval.renewal.end_time,
                    "mode": approval.renewal.mode,
                    "renewed_at": approval.renewal.renewed_at,
                    "audit_event_id": approval.renewal.audit_event_id,
                    "current": {
                        "mode": current_project["authorization"].get("mode"),
                        "start_time": current_project["authorization"].get("start_time"),
                        "end_time": current_project["authorization"].get("end_time"),
                        "status": snapshot.authorization_status,
                    },
                },
                "status": snapshot.to_dict(),
            }

        if action == "authorization/renew/reject":
            with self._project_write_lock(project):
                rejection = reject_authorization_renewal(
                    project_path=project,
                    request_id=_string(payload, "request_id"),
                    rejected_by=_string(payload, "rejected_by", required=False) or None,
                    rejection_reason=_string(
                        payload, "rejection_reason", required=False
                    )
                    or None,
                )
            snapshot = refresh_status(project)
            current_project = load_project(project)
            return 200, {
                "renewal": {
                    "project_id": project_id,
                    "request_id": rejection.request_id,
                    "status": rejection.status,
                    "rejected_by": rejection.rejected_by,
                    "rejected_by_type": rejection.rejected_by_type,
                    "rejected_by_uid": rejection.rejected_by_uid,
                    "rejected_at": rejection.rejected_at,
                    "rejection_reason": rejection.rejection_reason,
                    "audit_event_id": rejection.audit_event_id,
                    "current": {
                        "mode": current_project["authorization"].get("mode"),
                        "start_time": current_project["authorization"].get("start_time"),
                        "end_time": current_project["authorization"].get("end_time"),
                        "status": snapshot.authorization_status,
                    },
                },
                "status": snapshot.to_dict(),
            }

        if action == "coverage/tasks":
            with self._project_write_lock(project):
                result = CoverageTaskStore(project).create_task(
                    asset_id=_string(payload, "asset_id"),
                    reason=_string(payload, "reason", required=False) or None,
                    action=_string(payload, "action", required=False) or None,
                    operator="web-operator",
                )
            status = 201 if result["created"] else 200
            return (
                status,
                {
                    "project_id": project_id,
                    "task": result["task"],
                    "created": result["created"],
                    "coverage": result["coverage"],
                },
            )

        if action == "coverage/tasks/status":
            reason = _string(payload, "reason", required=False) or _string(
                payload, "note", required=False
            )
            with self._project_write_lock(project):
                result = CoverageTaskStore(project).update_status(
                    task_id=_string(payload, "task_id"),
                    status=_string(payload, "status"),
                    reason=reason or None,
                    evidence_id=_string(payload, "evidence_id", required=False) or None,
                    finding_id=_string(payload, "finding_id", required=False) or None,
                    operator="web-operator",
                )
            return (
                200,
                {
                    "project_id": project_id,
                    "task": result["task"],
                    "updated": result["updated"],
                },
            )

        if action == "assets/coverage/tasks":
            with self._project_write_lock(project):
                result = CoverageTaskStore(project).generate_tasks(operator="web-operator")
            status = 201 if result["created_count"] else 200
            return (
                status,
                {
                    "project_id": project_id,
                    "coverage_tasks": result["tasks"],
                    "created_task_ids": result["created_task_ids"],
                    "created_count": result["created_count"],
                    "coverage": result["coverage"],
                },
            )

        if action == "assets/coverage/tasks/status":
            with self._project_write_lock(project):
                result = CoverageTaskStore(project).update_status(
                    task_id=_string(payload, "task_id"),
                    status=_string(payload, "status"),
                    reason=_string(payload, "reason", required=False) or None,
                    evidence_id=_string(payload, "evidence_id", required=False) or None,
                    finding_id=_string(payload, "finding_id", required=False) or None,
                    operator="web-operator",
                )
            return (
                200,
                {
                    "project_id": project_id,
                    "coverage_task": result["task"],
                    "updated": result["updated"],
                },
            )

        if action in {"scope/check", "scope-check"}:
            target = _string(payload, "target")
            project_document = load_project(project)
            return 200, {
                "project_id": project_id,
                "target": target,
                "in_scope": is_target_in_scope(
                    target, project_document["target"]["assets"]
                ),
            }
        if action == "assets/anchor":
            with self._project_write_lock(project):
                anchored, created = self._anchor_asset(project, payload)
            status = 201 if created else 200
            return status, {"anchor": anchored, "created": created}
        if action == "artifacts/batch":
            batch = self._submit_artifact_batch(project, payload)
            refresh_status(project)
            status_code = 201 if batch["status"] == "succeeded" else 207
            return status_code, {"batch": batch}
        if action == "artifacts":
            with self._project_write_lock(project):
                submitted = self._submit_artifact(project, payload)
            refresh_status(project)
            return 201, {"artifact": asdict(submitted)}
        if action == "findings":
            with self._project_write_lock(project):
                finding = FindingRegistry(project).add_finding(
                    title=_string(payload, "title"),
                    risk=_string(payload, "risk"),
                    asset=_string(payload, "asset"),
                    skill=_string(payload, "skill"),
                    evidence_ids=_string_list(payload, "evidence_ids"),
                    status=_string(payload, "status", required=False) or "candidate",
                    description=_string(payload, "description", required=False),
                )
            refresh_status(project)
            return 201, {"finding": finding}
        if action in {"report/generate", "report", "reports"}:
            with self._project_write_lock(project):
                generated = generate_report(project)
            refresh_status(project)
            markdown = generated.final_report.read_text(encoding="utf-8")
            report_path = _relative_project_path(project, generated.final_report)
            return 201, {
                "markdown": markdown,
                "path": report_path,
                "report_path": report_path,
                "report": {
                    "project_id": project_id,
                    "path": report_path,
                    "report_path": report_path,
                    "final_report": report_path,
                    "executive_summary": _relative_project_path(
                        project, generated.executive_summary
                    ),
                    "findings_summary": _relative_project_path(
                        project, generated.findings_summary
                    ),
                    "evidence_index": _relative_project_path(
                        project, generated.evidence_index
                    ),
                    "artifact_trail": _relative_project_path(
                        project, generated.artifact_trail
                    ),
                    "remediation_plan": _relative_project_path(
                        project, generated.remediation_plan
                    ),
                    "retest_results": _relative_project_path(
                        project, generated.retest_results
                    ),
                    "markdown": markdown,
                },
            }
        if action in {"agent-runs", "runs"}:
            job = self._submit_agent_job(project, project_id, payload)
            return 202, {"job": self._job_summary(job)}

        if action == "retests":
            with self._project_write_lock(project):
                result = self._run_retest(project, payload)
            return 201, {
                "retest": {
                    "retest_id": result.retest_id,
                    "finding_id": result.finding_id,
                    "verdict": result.verdict,
                    "evidence_id": result.evidence_id,
                    "result_path": _relative_project_path(project, result.result_path),
                    "stage_complete": result.stage_complete,
                },
                "status": result.project_status.to_dict(),
            }

        raise WebError("unknown endpoint")

    def _read_json(
        self, handler: BaseHTTPRequestHandler, *, max_bytes: int
    ) -> dict[str, Any]:
        if (
            handler.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            != "application/json"
        ):
            raise WebError("Content-Type must be application/json")
        try:
            length = int(handler.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise WebError("invalid Content-Length") from exc
        if length <= 0 or length > max_bytes:
            raise WebError("request body is empty or too large")
        raw = handler.rfile.read(length)
        try:
            payload = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise WebError("request body is not valid JSON") from exc
        return _mapping(payload, "request body")

    def _reject_cross_origin(self, headers: Mapping[str, str]) -> None:
        origin = headers.get("Origin")
        if origin:
            parsed = urlparse(origin if "//" in origin else f"//{origin}")
            expected = f"{self.url.removeprefix('http://')}"
            if parsed.scheme not in {"http", ""} or parsed.netloc != expected:
                raise _HTTPError(403, "cross-origin requests are not allowed")
        fetch_site = headers.get("Sec-Fetch-Site", "")
        if fetch_site and fetch_site not in {"same-origin", "same-site", "none"}:
            raise _HTTPError(403, "cross-site requests are not allowed")

    def _validate_request_host(self, headers: Mapping[str, str]) -> None:
        host = headers.get("Host", "").strip()
        if host.startswith("["):
            host_without_port = host[1:].split("]", 1)[0].lower()
        else:
            host_without_port = host.split(":", 1)[0].lower()
        if host_without_port not in LOOPBACK_HOSTS:
            raise _HTTPError(403, "invalid local workbench host")
        display_host = "[::1]" if self.host == "::1" else self.host
        if host not in {f"{display_host}:{self.port}", display_host}:
            raise _HTTPError(403, "invalid local workbench host port")

    def _ensure_session(self, cookie_header: str | None) -> WebSession:
        session = self._session_from_cookie(cookie_header)
        if session is not None:
            return session
        token = secrets.token_urlsafe(32)
        session = WebSession(
            token=token,
            csrf_token=secrets.token_urlsafe(32),
            expires_at=_utc_now() + timedelta(seconds=SESSION_TTL_SECONDS),
        )
        with self._sessions_lock:
            self._cleanup_sessions_unlocked()
            self._sessions[token] = session
        return session

    def _session_from_cookie(self, cookie_header: str | None) -> WebSession | None:
        if not cookie_header:
            return None
        try:
            cookie = SimpleCookie()
            cookie.load(cookie_header)
            morsel = cookie.get(SESSION_COOKIE)
            if morsel is None:
                return None
            token = morsel.value
        except Exception:
            return None
        with self._sessions_lock:
            session = self._sessions.get(token)
            if session is None:
                return None
            if session.expires_at <= _utc_now():
                del self._sessions[token]
                return None
            return session

    def _cleanup_sessions_unlocked(self) -> None:
        now = _utc_now()
        expired = [
            token
            for token, session in self._sessions.items()
            if session.expires_at <= now
        ]
        for token in expired:
            del self._sessions[token]

    def _set_cookie(self, session: WebSession) -> str:
        return (
            f"{SESSION_COOKIE}={session.token}; Path=/; HttpOnly; SameSite=Strict; "
            f"Max-Age={SESSION_TTL_SECONDS}"
        )

    def _sanitize_error(self, message: str) -> str:
        sanitized = message.replace(str(self.root), "<workbench-root>")
        sanitized = sanitized.replace(str(self.static_root), "<web-static-root>")
        return sanitized.replace(tempfile.gettempdir(), "<temp-dir>")

    def _project_paths(self) -> dict[str, Path]:
        projects: dict[str, Path] = {}
        scanned = 0
        for directory, _subdirectories, filenames in os.walk(
            self.root, followlinks=False
        ):
            scanned += 1
            if scanned > MAX_PROJECT_SCAN:
                raise WebError("Web workbench project scan limit exceeded")
            if "project.json" not in filenames:
                continue
            if (Path(directory) / "project.json").is_symlink():
                continue
            project_path = Path(directory).resolve()
            if self.root not in project_path.parents:
                continue
            project = load_project(project_path)
            project_id = str(project["project_id"])
            if project_id in projects:
                raise WebError(f"project_id is ambiguous: {project_id}")
            projects[project_id] = project_path
        return projects

    def _project_path(self, project_id: str) -> Path:
        if (
            not project_id
            or "/" in project_id
            or "\\" in project_id
            or ".." in project_id
        ):
            raise WebError("invalid project_id")
        project = self._project_paths().get(project_id)
        if project is None:
            raise WebError(f"project not found: {project_id}")
        return project

    def _project_document(self, project_path: Path) -> dict[str, Any]:
        document = dict(load_project(project_path))
        document["path"] = _relative_project_path(self.root, project_path)
        authorization = document.get("authorization")
        if isinstance(authorization, dict):
            authorization = dict(authorization)
            authorization.pop("document", None)
            document["authorization"] = authorization
        return document

    def _status_with_audit(self, project: Path, source: str):
        with self._project_write_lock(project):
            snapshot = build_status(project)
            return record_authorization_observation(project, snapshot, source=source)

    def _authorization_audit_response(
        self, project_id: str, project: Path
    ) -> dict[str, Any]:
        records = AuthorizationAuditStore(project).read()
        latest = records[-1] if records else None
        return {
            "project_id": project_id,
            "schema_version": 1,
            "count": len(records),
            "latest_event_id": latest["event_id"] if latest else None,
            "records": records,
        }

    def _approval_identity_response(
        self, project_id: str, project: Path
    ) -> dict[str, Any]:
        identity = current_system_user_identity()
        key = AuthorizationAuditStore(project).approval_key_metadata()
        return {
            "project_id": project_id,
            "identity": {
                "name": identity.user,
                "type": identity.identity_type,
                "uid": identity.uid,
                "bound": True,
            },
            "key": key,
            "identity_bound": True,
            "key_valid": key["valid"],
        }

    def _project_summaries(self) -> list[dict[str, Any]]:
        summaries: list[dict[str, Any]] = []
        for project_id, project_path in sorted(self._project_paths().items()):
            project = load_project(project_path)
            with self._project_write_lock(project_path):
                snapshot = build_status(project_path)
            summaries.append(
                {
                    "project_id": project_id,
                    "name": str(project["name"]),
                    "path": _relative_project_path(self.root, project_path),
                    "current_stage": snapshot.current_stage,
                    "authorization_status": snapshot.authorization_status,
                    "authorization_mode": snapshot.authorization_mode,
                    "authorization_start_time": snapshot.authorization_start_time,
                    "authorization_end_time": snapshot.authorization_end_time,
                    "authorization_remaining_seconds": snapshot.authorization_remaining_seconds,
                    "authorization_expiry_warning": snapshot.authorization_expiry_warning,
                    "expiring_soon": snapshot.expiring_soon,
                    "authorization_audit": snapshot.authorization_audit,
                    "blocked": snapshot.blocked,
                    "report_ready": snapshot.report_ready,
                    "updated_at": snapshot.updated_at,
                }
            )
        return summaries

    def _stage_catalog(self) -> list[dict[str, Any]]:
        return [
            {
                "stage": stage,
                "required_artifacts": list(artifacts),
                "high_risk": stage in HIGH_RISK_STAGES,
            }
            for stage, artifacts in STAGE_REQUIREMENTS.items()
        ]

    def _safe_output_path(self, payload: Mapping[str, Any], name: str) -> Path:
        output = _string(payload, "output", required=False)
        if not output:
            output = f"projects/{slugify(name)}"
        candidate = Path(output)
        if (
            candidate.is_absolute()
            or ".." in candidate.parts
            or candidate.parts in {(".",), ()}
        ):
            raise WebError("output must be a non-empty project-relative path")
        destination = (self.root / candidate).resolve()
        if self.root not in destination.parents:
            raise WebError("output must remain inside the Web workbench root")
        if destination.exists() and not destination.is_dir():
            raise WebError("output path exists and is not a directory")
        return destination

    def _create_project(self, payload: Mapping[str, Any]) -> Path:
        name = _string(payload, "name")
        authorization_content = _nonempty_text(payload, "authorization_content")
        output = self._safe_output_path(payload, name)
        staging_root = self.root / ".kali-web" / "authorization"
        staging_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        staging_root.chmod(0o700)
        authorization_file = (
            staging_root / f"{slugify(name)}-{secrets.token_hex(12)}.txt"
        )
        authorization_file.write_text(authorization_content, encoding="utf-8")
        authorization_file.chmod(0o600)
        try:
            return init_project(
                name=name,
                client=_string(payload, "client"),
                output=str(output),
                target_type=_string(payload, "target_type", required=False) or "web",
                scope_values=_string_list(payload, "scope"),
                scope_file=None,
                authorization_file=str(authorization_file),
                authorization_mode="web-local",
                start_time=_string(payload, "start_time"),
                end_time=_string(payload, "end_time"),
                emergency_contact=_string(payload, "emergency_contact"),
                prohibited_actions=_string_list(payload, "prohibited_actions"),
            )
        except Exception:
            try:
                authorization_file.unlink()
            except OSError:
                pass
            remove_empty_project(output)
            raise

    def _policy_document(self, project_path: Path) -> dict[str, Any]:
        policy = build_policy()
        sandbox_ready, _detail = sandbox_available()
        document = describe_policy(
            policy,
            sandbox_mode="seatbelt" if sandbox_ready else "unavailable",
        )
        # The executable prefix can contain a local interpreter path in source
        # checkouts. The policy contract needs the command class, not that path.
        document["cli_prefix"] = (
            "kali-claw" if policy.cli_prefix == "kali-claw" else "python -m kali_claw"
        )
        document["sandbox_available"] = sandbox_ready
        document["high_risk_stages"] = sorted(HIGH_RISK_STAGES)
        document["human_approval_required"] = build_status(
            project_path
        ).human_approval_required
        return document

    def _decode_batch_artifacts(
        self, payload: Mapping[str, Any]
    ) -> tuple[list[BatchArtifactItem], list[BatchItemError]]:
        value = payload.get("artifacts")
        default_stage = (
            payload.get("stage").strip()
            if isinstance(payload.get("stage"), str)
            else None
        )
        if not isinstance(value, list):
            raise WebError("artifacts must be an array")
        if not value:
            raise WebError("artifacts cannot be empty")
        if len(value) > MAX_BATCH_ARTIFACTS:
            raise WebError(
                f"artifacts cannot contain more than {MAX_BATCH_ARTIFACTS} items"
            )

        items: list[BatchArtifactItem] = []
        errors: list[BatchItemError] = []
        for index, item in enumerate(value):
            stage = item.get("stage") if isinstance(item, dict) else None
            if stage is None:
                stage = default_stage
            destination = item.get("destination") if isinstance(item, dict) else None
            stage = stage.strip() if isinstance(stage, str) else None
            destination = destination.strip() if isinstance(destination, str) else None
            try:
                if not isinstance(item, dict):
                    raise WebError("each artifact must be a JSON object")
                if "content" in item or "content_b64" in item:
                    raise WebError("batch artifacts require content_base64")
                encoded = item.get("content_base64")
                if not isinstance(encoded, str) or not encoded.strip():
                    raise WebError("content_base64 must be a non-empty base64 string")
                try:
                    content = base64.b64decode(encoded.strip(), validate=True)
                except (binascii.Error, ValueError) as exc:
                    raise WebError("content_base64 is not valid base64") from exc
                if not content:
                    raise WebError("artifact content cannot be empty")
                if len(content) > MAX_BATCH_ARTIFACT_BYTES:
                    raise WebError("artifact content exceeds the 4 MiB limit")
                if stage is None:
                    stage = _string(payload, "stage")
                destination = _string(item, "destination")
                approval = _string(item, "human_approval", required=False) or None
                if stage in HIGH_RISK_STAGES and not approval:
                    raise WebError(
                        "human approval is required for exploitation and post-exploitation"
                    )
                items.append(
                    BatchArtifactItem(
                        index=index,
                        stage=stage,
                        destination=destination,
                        content=content,
                        human_approval=approval,
                    )
                )
            except WebError as exc:
                errors.append(
                    BatchItemError(
                        index=index,
                        stage=stage,
                        destination=destination,
                        error=str(exc),
                    )
                )
        return items, errors

    def _batch_plan_error(
        self, project: Path, items: list[BatchArtifactItem]
    ) -> BatchItemError | None:
        status = build_status(project)
        if status.current_stage is None:
            first = items[0]
            return BatchItemError(
                index=first.index,
                stage=first.stage,
                destination=first.destination,
                error="project has no remaining brokered stage artifacts",
            )

        workflow = list(STAGE_REQUIREMENTS)
        expected = status.current_stage
        supplied: set[str] = set()
        for item in items:
            if not expected:
                return BatchItemError(
                    item.index,
                    item.stage,
                    item.destination,
                    "project has no remaining brokered stage artifacts",
                )
            if item.stage not in STAGE_REQUIREMENTS:
                return BatchItemError(
                    item.index, item.stage, item.destination, "unknown workflow stage"
                )
            if item.stage in {"project-scope", "evidence-reporting"}:
                return BatchItemError(
                    item.index,
                    item.stage,
                    item.destination,
                    "stage artifacts are generated by the workbench",
                )
            if item.destination not in STAGE_REQUIREMENTS[item.stage]:
                return BatchItemError(
                    item.index,
                    item.stage,
                    item.destination,
                    "destination is not a required artifact for the stage",
                )
            if item.destination in supplied:
                return BatchItemError(
                    item.index,
                    item.stage,
                    item.destination,
                    "duplicate artifact destination in batch",
                )
            if (project / item.destination).exists():
                return BatchItemError(
                    item.index,
                    item.stage,
                    item.destination,
                    "artifact already exists and cannot be replaced",
                )

            item_index = workflow.index(item.stage)
            expected_index = workflow.index(expected)
            if item_index < expected_index:
                return BatchItemError(
                    item.index,
                    item.stage,
                    item.destination,
                    f"stage out of order: requested {item.stage}, current stage is {expected}",
                )
            while expected != item.stage:
                missing = [
                    path
                    for path in STAGE_REQUIREMENTS[expected]
                    if path not in supplied and not (project / path).is_file()
                ]
                if missing:
                    return BatchItemError(
                        item.index,
                        item.stage,
                        item.destination,
                        f"batch skips required artifacts for {expected}: {', '.join(missing)}",
                    )
                expected = workflow[workflow.index(expected) + 1]

            supplied.add(item.destination)
            while expected in STAGE_REQUIREMENTS and all(
                path in supplied or (project / path).is_file()
                for path in STAGE_REQUIREMENTS[expected]
            ):
                next_index = workflow.index(expected) + 1
                if next_index >= len(workflow):
                    expected = ""
                    break
                expected = workflow[next_index]
        return None

    @staticmethod
    def _batch_result_record(
        index: int,
        stage: str | None,
        destination: str | None,
        status: str,
        *,
        error: str | None = None,
        artifact: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        record: dict[str, Any] = {
            "index": index,
            "stage": stage,
            "destination": destination,
            "status": status,
        }
        if error is not None:
            record["error"] = error
        if artifact is not None:
            record["artifact"] = artifact
        return record

    @staticmethod
    def _batch_error_record(error: BatchItemError) -> dict[str, Any]:
        return WebServer._batch_result_record(
            error.index,
            error.stage,
            error.destination,
            "failed",
            error=error.error,
        )

    @staticmethod
    def _batch_counts(results: list[dict[str, Any]]) -> dict[str, int]:
        statuses = ("submitted", "rolled_back", "failed", "not_submitted")
        return {
            status: sum(record["status"] == status for record in results)
            for status in statuses
        }

    @staticmethod
    def _restore_evidence_index(
        project: Path, backup: bytes | None, index_path: Path
    ) -> list[str]:
        errors: list[str] = []
        try:
            if backup is None:
                index_path.unlink(missing_ok=True)
                return errors
            file_descriptor, temporary_name = tempfile.mkstemp(
                dir=index_path.parent,
                prefix=".evidence-index.rollback.",
                suffix=".tmp",
            )
            temporary_path = Path(temporary_name)
            try:
                with os.fdopen(file_descriptor, "wb") as handle:
                    handle.write(backup)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(temporary_path, index_path)
            finally:
                temporary_path.unlink(missing_ok=True)
        except OSError as exc:
            errors.append(f"evidence index rollback failed: {exc}")
        return errors

    def _rollback_batch(
        self,
        project: Path,
        submitted: list[tuple[BatchArtifactItem, ArtifactSubmitResult]],
        evidence_backup: bytes | None,
    ) -> list[str]:
        errors: list[str] = []
        for item, result in reversed(submitted):
            target = project / item.destination
            try:
                if target.is_file():
                    digest = hashlib.sha256(target.read_bytes()).hexdigest()
                    if f"sha256:{digest}" == result.sha256:
                        target.unlink()
                    else:
                        errors.append(
                            f"artifact hash changed during rollback: {item.destination}"
                        )
            except OSError as exc:
                errors.append(f"artifact rollback failed: {item.destination}: {exc}")
        errors.extend(
            self._restore_evidence_index(
                project,
                evidence_backup,
                project / "evidence" / "evidence-index.json",
            )
        )
        return errors

    def _submit_artifact_batch(
        self, project: Path, payload: Mapping[str, Any]
    ) -> dict[str, Any]:
        items, errors = self._decode_batch_artifacts(payload)
        if errors:
            error_indexes = {error.index for error in errors}
            results = [self._batch_error_record(error) for error in errors]
            results.extend(
                self._batch_result_record(
                    item.index,
                    item.stage,
                    item.destination,
                    "not_submitted",
                )
                for item in items
                if item.index not in error_indexes
            )
            results = sorted(results, key=lambda record: record["index"])
            return {
                "status": "failed",
                "counts": self._batch_counts(results),
                "results": results,
            }

        plan_error = self._batch_plan_error(project, items)
        if plan_error is not None:
            plan_error = BatchItemError(
                plan_error.index,
                plan_error.stage,
                plan_error.destination,
                self._sanitize_error(plan_error.error),
            )
            results = [self._batch_error_record(plan_error)]
            results.extend(
                self._batch_result_record(
                    item.index,
                    item.stage,
                    item.destination,
                    "not_submitted",
                )
                for item in items
                if item.index != plan_error.index
            )
            results = sorted(results, key=lambda record: record["index"])
            return {
                "status": "failed",
                "counts": self._batch_counts(results),
                "results": results,
            }

        with self._project_write_lock(project):
            index_path = project / "evidence" / "evidence-index.json"
            evidence_backup = index_path.read_bytes() if index_path.is_file() else None
            submitted: list[tuple[BatchArtifactItem, ArtifactSubmitResult]] = []
            for item in items:
                try:
                    result = submit_artifact(
                        project_path=project,
                        stage=item.stage,
                        destination=item.destination,
                        content=item.content,
                        content_file=None,
                        human_approval=item.human_approval,
                    )
                except Exception as exc:
                    rollback_errors = self._rollback_batch(
                        project, submitted, evidence_backup
                    )
                    rollback_status = "failed" if rollback_errors else "complete"
                    error = self._sanitize_error(str(exc))
                    if rollback_errors:
                        error = self._sanitize_error(
                            f"{error}; rollback failed: {'; '.join(rollback_errors)}"
                        )
                    results = [
                        self._batch_result_record(
                            prior_item.index,
                            prior_item.stage,
                            prior_item.destination,
                            "rolled_back",
                            artifact=asdict(prior_result),
                        )
                        for prior_item, prior_result in submitted
                    ]
                    results.append(
                        self._batch_result_record(
                            item.index,
                            item.stage,
                            item.destination,
                            "failed",
                            error=error,
                        )
                    )
                    processed_indexes = {record["index"] for record in results}
                    results.extend(
                        self._batch_result_record(
                            later.index,
                            later.stage,
                            later.destination,
                            "not_submitted",
                        )
                        for later in items
                        if later.index not in processed_indexes
                    )
                    results = sorted(results, key=lambda record: record["index"])
                    return {
                        "status": "failed",
                        "rollback_status": rollback_status,
                        "counts": self._batch_counts(results),
                        "results": results,
                    }
                submitted.append((item, result))

            results = [
                self._batch_result_record(
                    item.index,
                    item.stage,
                    item.destination,
                    "submitted",
                    artifact=asdict(result),
                )
                for item, result in submitted
            ]
            return {
                "status": "succeeded",
                "counts": self._batch_counts(results),
                "results": results,
            }

    def _submit_artifact(
        self, project: Path, payload: Mapping[str, Any]
    ) -> ArtifactSubmitResult:
        has_content = "content" in payload
        has_content_b64 = "content_base64" in payload or "content_b64" in payload
        if has_content and has_content_b64:
            raise WebError("provide exactly one of content or content_base64")
        if has_content_b64:
            value = payload.get("content_base64", payload.get("content_b64"))
            if not isinstance(value, str) or not value.strip():
                raise WebError("content_base64 must be a non-empty base64 string")
            try:
                content = base64.b64decode(value.strip(), validate=True)
            except (binascii.Error, ValueError) as exc:
                raise WebError("content_base64 is not valid base64") from exc
            if not content:
                raise WebError("artifact content cannot be empty")
            if len(content) > MAX_REQUEST_BYTES:
                raise WebError("artifact content exceeds the 4 MiB limit")
        elif has_content:
            content = _string(payload, "content")
        else:
            raise WebError("content or content_base64 is required")

        with self._project_write_lock(project):
            return submit_artifact(
                project_path=project,
                stage=_string(payload, "stage"),
                destination=_string(payload, "destination"),
                content=content,
                content_file=None,
                human_approval=_string(payload, "human_approval", required=False)
                or None,
            )

    def _run_retest(self, project: Path, payload: Mapping[str, Any]) -> RetestResult:
        if "raw_output_base64" in payload:
            value = payload.get("raw_output_base64")
            if not isinstance(value, str) or not value.strip():
                raise WebError("raw_output_base64 must be a non-empty base64 string")
            try:
                raw_output = base64.b64decode(value.strip(), validate=True).decode(
                    "utf-8"
                )
            except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
                raise WebError("raw_output_base64 is not valid UTF-8 base64") from exc
            if not raw_output.strip():
                raise WebError("raw_output cannot be empty")
        else:
            raw_output = _nonempty_text(payload, "raw_output")
        operator = _string(payload, "operator", required=False) or "kali-claw"
        with tempfile.TemporaryDirectory(prefix="kali-claw-web-retest-") as directory:
            raw_output_path = Path(directory) / "raw-output.txt"
            raw_output_path.write_text(raw_output, encoding="utf-8")
            with self._project_write_lock(project):
                return run_retest(
                    project_path=project,
                    finding_id=_string(payload, "finding_id"),
                    verdict=_string(payload, "verdict"),
                    result_summary=_nonempty_text(payload, "result_summary"),
                    raw_output_file=raw_output_path,
                    operator=operator,
                )

    def _asset_stats(
        self, graph: AssetGraph, assets: list[dict[str, Any]]
    ) -> dict[str, Any]:
        anchors = graph.anchors()
        evidence_anchor_count = sum(
            1 for anchor in anchors if anchor.get("record_type") == "evidence"
        )
        finding_anchor_count = sum(
            1 for anchor in anchors if anchor.get("record_type") == "finding"
        )
        known_ids = {str(item.get("asset_id")) for item in assets}
        in_scope_by_id = {
            str(item.get("asset_id")): bool(item.get("in_scope")) for item in assets
        }
        anchored_asset_ids = {str(anchor["asset_id"]) for anchor in anchors}
        anchored_out_of_scope_ids = {
            asset_id
            for asset_id in anchored_asset_ids
            if asset_id in in_scope_by_id and not in_scope_by_id[asset_id]
        }
        dangling_ids = anchored_asset_ids - known_ids
        endpoints = [item for item in assets if item.get("type") == "endpoint"]
        return {
            "asset_count": len(assets),
            "counts_by_type": graph.counts_by_type(assets),
            "in_scope_assets": sum(bool(item.get("in_scope")) for item in assets),
            "out_of_scope_assets": sum(
                not bool(item.get("in_scope")) for item in assets
            ),
            "out_of_scope_endpoints": sum(
                not bool(item.get("in_scope")) for item in endpoints
            ),
            "anchor_count": len(anchors),
            "anchored_asset_count": len(anchored_asset_ids & known_ids),
            "evidence_anchor_count": evidence_anchor_count,
            "finding_anchor_count": finding_anchor_count,
            "out_of_scope_anchor_count": sum(
                1
                for anchor in anchors
                if str(anchor["asset_id"]) in in_scope_by_id
                and not in_scope_by_id[str(anchor["asset_id"])]
            ),
            "anchored_out_of_scope_asset_ids": sorted(anchored_out_of_scope_ids),
            "dangling_anchor_count": sum(
                1 for anchor in anchors if str(anchor["asset_id"]) not in known_ids
            ),
            "dangling_anchor_asset_ids": sorted(dangling_ids),
        }

    def _asset_graph_response(
        self, project_id: str, graph: AssetGraph
    ) -> dict[str, Any]:
        document = graph.graph_document()
        assets = list(document["assets"])
        known_ids = {str(item.get("asset_id")) for item in assets}
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []
        for asset in assets:
            asset_id = str(asset.get("asset_id"))
            parent_id = asset.get("parent_id")
            anchors = list(asset.get("anchors") or [])
            nodes.append(
                {
                    "id": asset_id,
                    "asset_id": asset_id,
                    "type": str(asset.get("type")),
                    "value": str(asset.get("value")),
                    "parent_id": parent_id,
                    "in_scope": bool(asset.get("in_scope")),
                    "anchor_count": len(anchors),
                    "anchors": anchors,
                    "child_ids": list(asset.get("child_ids") or []),
                }
            )
            if parent_id is not None and str(parent_id) in known_ids:
                edges.append(
                    {
                        "source": str(parent_id),
                        "target": asset_id,
                        "relation": "parent",
                    }
                )
        coverage = graph.coverage()
        stats = self._asset_stats(graph, graph.view())
        return {
            "project_id": project_id,
            "schema_version": document.get("schema_version"),
            "generated_at": document.get("generated_at"),
            "nodes": nodes,
            "edges": edges,
            "coverage": coverage,
            "stats": stats,
            "out_of_scope_anchors": {
                "anchor_count": stats["out_of_scope_anchor_count"],
                "asset_count": len(stats["anchored_out_of_scope_asset_ids"]),
                "asset_ids": stats["anchored_out_of_scope_asset_ids"],
                "dangling_anchor_count": stats["dangling_anchor_count"],
                "dangling_asset_ids": stats["dangling_anchor_asset_ids"],
            },
        }

    def _anchor_asset(
        self, project: Path, payload: Mapping[str, Any]
    ) -> tuple[dict[str, Any], bool]:
        asset_id = _string(payload, "asset_id")
        record_type = _string(payload, "record_type", required=False)
        record_id = _string(payload, "record_id", required=False)
        evidence_id = _string(payload, "evidence_id", required=False)
        finding_id = _string(payload, "finding_id", required=False)

        supplied_ids = [
            value for value in (record_id, evidence_id, finding_id) if value
        ]
        if record_type and record_type not in {"evidence", "finding"}:
            raise WebError("record_type must be 'evidence' or 'finding'")
        if len(supplied_ids) > 1:
            raise WebError("provide only one of record_id, evidence_id, finding_id")
        if evidence_id:
            if record_type and record_type != "evidence":
                raise WebError("evidence_id requires record_type 'evidence'")
            record_type = "evidence"
            record_id = evidence_id
        elif finding_id:
            if record_type and record_type != "finding":
                raise WebError("finding_id requires record_type 'finding'")
            record_type = "finding"
            record_id = finding_id
        if not record_type or not record_id:
            raise WebError("record_type and record_id are required")

        result = AssetGraph(project).anchor(
            asset_id=asset_id,
            record_type=record_type,
            record_id=record_id,
            note=_string(payload, "note", required=False) or None,
        )
        return dict(result["anchor"]), bool(result["created"])

    def _evidence_detail(
        self, project_id: str, project: Path, evidence_id: str
    ) -> dict[str, Any]:
        try:
            result = EvidenceStore(project).show(evidence_id)
        except EvidenceError as exc:
            message = str(exc)
            if "not found" in message.lower():
                raise _HTTPError(404, message) from exc
            raise WebError(message) from exc
        return {
            "project_id": project_id,
            "evidence_id": evidence_id,
            "record": result["record"],
            "framed_output": result["framed_output"],
            "integrity": result["integrity"],
            "boundary_nonce": result["boundary_nonce"],
            "untrusted_output": True,
        }

    def _final_report_download(self, project: Path) -> WebFileResponse:
        self._ensure_report_read_allowed(project)
        report_path = project / "report" / "final-report.md"
        resolved = report_path.resolve()
        if (
            not resolved.is_file()
            or resolved.stat().st_size == 0
            or project.resolve() not in resolved.parents
        ):
            raise _HTTPError(404, "final report is not ready")
        return WebFileResponse(
            body=resolved.read_bytes(),
            content_type="text/markdown; charset=utf-8",
            filename="final-report.md",
        )

    def _report_records(self, project: Path) -> list[dict[str, Any]]:
        self._ensure_report_read_allowed(project)
        project_root = project.resolve()
        report_dir = project / "report"
        candidates: list[Path] = [report_dir / name for name in REPORT_BASE_FILES]
        technical_dir = report_dir / "technical-findings"
        if technical_dir.is_dir():
            candidates.extend(
                path
                for path in sorted(technical_dir.iterdir())
                if path.is_file() and TECHNICAL_REPORT_PATTERN.match(path.name)
            )

        records: list[dict[str, Any]] = []
        seen: set[str] = set()
        for candidate in candidates:
            relative = candidate.relative_to(project).as_posix()
            if relative in seen:
                continue
            resolved = candidate.resolve()
            if (
                not resolved.is_file()
                or resolved.stat().st_size == 0
                or project_root not in resolved.parents
            ):
                continue
            seen.add(relative)
            digest = hashlib.sha256(resolved.read_bytes()).hexdigest()
            records.append(
                {
                    "path": relative,
                    "filename": resolved.name,
                    "size_bytes": resolved.stat().st_size,
                    "sha256": f"sha256:{digest}",
                }
            )
        return records

    def _ensure_report_read_allowed(self, project: Path) -> None:
        project_document = load_project(project)
        auth_status, _ = authorization_state(project_document, project)
        if auth_status not in {"valid", "expired", "not-yet-valid"}:
            raise _HTTPError(
                403,
                "report read-only mode requires a readable authorization record",
            )

    def _report_file_download(self, project: Path, filename: str) -> WebFileResponse:
        records = self._report_records(project)
        record = next(
            (
                item
                for item in records
                if item["path"] == filename or item["path"] == f"report/{filename}"
            ),
            None,
        )
        if record is None:
            raise _HTTPError(404, "report file not found")
        resolved = (project / str(record["path"])).resolve()
        return WebFileResponse(
            body=resolved.read_bytes(),
            content_type="text/markdown; charset=utf-8",
            filename=str(record["filename"]),
        )

    def _reports_zip_download(self, project: Path) -> WebFileResponse:
        records = self._report_records(project)
        if not records:
            raise _HTTPError(404, "reports are not ready")
        buffer = io.BytesIO()
        with ZipFile(buffer, "w", compression=ZIP_DEFLATED) as archive:
            for record in records:
                path = project / str(record["path"])
                info = ZipInfo(
                    filename=str(record["path"]),
                    date_time=(1980, 1, 1, 0, 0, 0),
                )
                info.compress_type = ZIP_DEFLATED
                info.external_attr = 0o644 << 16
                archive.writestr(info, path.read_bytes())
        return WebFileResponse(
            body=buffer.getvalue(),
            content_type="application/zip",
            filename="kali-claw-reports.zip",
        )

    def _read_only_delivery_download(self, project: Path) -> WebFileResponse:
        package, _summary = build_read_only_delivery(project)
        return WebFileResponse(
            body=package,
            content_type="application/zip",
            filename="kali-claw-read-only-delivery.zip",
        )

    def _submit_agent_job(
        self,
        project: Path,
        project_id: str,
        payload: Mapping[str, Any],
    ) -> AgentJob:
        human_approval = _string(payload, "human_approval", required=False)
        stage = _string(payload, "stage")
        if stage in HIGH_RISK_STAGES and not human_approval:
            raise _HTTPError(
                400,
                "human approval is required for exploitation and post-exploitation",
            )
        agent = (
            _string(payload, "agent", required=False)
            or _string(payload, "agent_name", required=False)
            or "manual"
        )
        if agent not in AGENT_ADAPTERS:
            raise WebError(f"unknown agent: {agent}")
        timeout = payload.get("timeout_seconds", 1800)
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, int)
            or not 1 <= timeout <= 86400
        ):
            raise WebError("timeout_seconds must be an integer between 1 and 86400")
        job = AgentJob(
            job_id=f"JOB-{uuid.uuid4().hex[:12]}",
            project_id=project_id,
            stage=stage,
            agent=agent,
            status="queued",
            created_at=_iso_now(),
            updated_at=_iso_now(),
        )
        with self._jobs_lock:
            active = sum(
                item.status in {"queued", "running"} for item in self._jobs.values()
            )
            if active >= MAX_ACTIVE_AGENT_JOBS:
                raise WebError("too many active agent jobs")
            self._jobs[job.job_id] = job
        thread = threading.Thread(
            target=self._run_agent_job,
            args=(job.job_id, project, payload),
            name=f"kali-claw-web-{job.job_id}",
            daemon=True,
        )
        with self._jobs_lock:
            self._job_threads[job.job_id] = thread
        thread.start()
        return job

    def _run_agent_job(
        self, job_id: str, project: Path, payload: Mapping[str, Any]
    ) -> None:
        with self._jobs_lock:
            job = self._jobs[job_id]
            job.status = "running"
            job.updated_at = _iso_now()
        try:
            with self._project_write_lock(project):
                result = run_stage(
                    project_path=project,
                    stage=job.stage,
                    agent_name=job.agent,
                    skill=_string(payload, "skill", required=False) or None,
                    target=_string(payload, "target", required=False) or None,
                    timeout_seconds=int(payload.get("timeout_seconds", 1800)),
                    human_approval=_string(payload, "human_approval", required=False)
                    or None,
                    policy=build_policy(),
                )
            serialized = asdict(result)
            serialized["project_status"] = result.project_status.to_dict()
            with self._jobs_lock:
                job.result = serialized
                job.status = "succeeded"
                job.updated_at = _iso_now()
        except Exception as exc:
            with self._jobs_lock:
                job.error = str(exc)
                job.status = "failed"
                job.updated_at = _iso_now()
        finally:
            with self._jobs_lock:
                self._job_threads.pop(job_id, None)

    def _job_summaries(self) -> list[dict[str, Any]]:
        with self._jobs_lock:
            return [self._job_summary(job) for job in self._jobs.values()]

    def _job_summary(self, job: AgentJob) -> dict[str, Any]:
        return {
            "job_id": job.job_id,
            "project_id": job.project_id,
            "stage": job.stage,
            "agent": job.agent,
            "status": job.status,
            "created_at": job.created_at,
            "updated_at": job.updated_at,
            "error": job.error,
        }

    def _job_record(self, job_id: str) -> dict[str, Any]:
        with self._jobs_lock:
            job = self._jobs.get(job_id)
            if job is None:
                raise WebError(f"job not found: {job_id}")
            record = self._job_summary(job)
            record["result"] = job.result
            return record


class _HTTPError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


__all__ = [
    "MAX_REQUEST_BYTES",
    "SESSION_COOKIE",
    "WEB_VERSION_TARGET",
    "WebError",
    "WebServer",
]
