"""Zero-dependency local Web API for the kali-claw workbench.

The server is intentionally conservative: it binds only to loopback, exposes a
same-origin JSON API, protects state-changing requests with a session cookie
and CSRF token, and delegates every workflow mutation to the existing core
modules. It does not add a CORS policy and never enables cross-origin access.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import mimetypes
import os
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
from urllib.parse import unquote, urlparse

from .agents import AGENT_ADAPTERS
from .artifacts import ArtifactSubmitResult, submit_artifact
from .evidence import EvidenceStore
from .findings import FindingRegistry
from .project import init_project, load_project, remove_empty_project, slugify
from .report import generate_report
from .retest import RetestResult, list_retests, run_retest
from .sandbox import build_policy, describe_policy, sandbox_available
from .schemas import HIGH_RISK_STAGES, STAGE_REQUIREMENTS
from .scope import is_target_in_scope
from .stage_runner import run_stage
from .state import build_status, refresh_status


MAX_REQUEST_BYTES = 4 * 1024 * 1024
MAX_BASE64_ARTIFACT_REQUEST_BYTES = 6 * 1024 * 1024
MAX_PROJECT_SCAN = 10_000
MAX_ACTIVE_AGENT_JOBS = 4
SESSION_COOKIE = "kali_claw_session"
SESSION_TTL_SECONDS = 12 * 60 * 60
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
WEB_VERSION_TARGET = "v0.5.3-alpha"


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
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._handler_class = self._build_handler()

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
        path = unquote(raw_path.split("?", 1)[0]).rstrip("/")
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
                        "status": build_status(project).to_dict(),
                    },
                    None,
                )
            if action == "status":
                project = self._project_path(project_id)
                return 200, {"status": build_status(project).to_dict()}, None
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
        payload = self._read_json(
            handler,
            max_bytes=(
                MAX_BASE64_ARTIFACT_REQUEST_BYTES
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
        if action == "artifacts":
            submitted = self._submit_artifact(project, payload)
            refresh_status(project)
            return 201, {"artifact": asdict(submitted)}
        if action == "findings":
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

    def _project_summaries(self) -> list[dict[str, Any]]:
        summaries: list[dict[str, Any]] = []
        for project_id, project_path in sorted(self._project_paths().items()):
            project = load_project(project_path)
            snapshot = build_status(project_path)
            summaries.append(
                {
                    "project_id": project_id,
                    "name": str(project["name"]),
                    "path": _relative_project_path(self.root, project_path),
                    "current_stage": snapshot.current_stage,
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

        return submit_artifact(
            project_path=project,
            stage=_string(payload, "stage"),
            destination=_string(payload, "destination"),
            content=content,
            content_file=None,
            human_approval=_string(payload, "human_approval", required=False) or None,
        )

    def _run_retest(self, project: Path, payload: Mapping[str, Any]) -> RetestResult:
        if "raw_output_base64" in payload:
            value = payload.get("raw_output_base64")
            if not isinstance(value, str) or not value.strip():
                raise WebError("raw_output_base64 must be a non-empty base64 string")
            try:
                raw_output = base64.b64decode(value.strip(), validate=True).decode("utf-8")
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
            return run_retest(
                project_path=project,
                finding_id=_string(payload, "finding_id"),
                verdict=_string(payload, "verdict"),
                result_summary=_nonempty_text(payload, "result_summary"),
                raw_output_file=raw_output_path,
                operator=operator,
            )

    def _final_report_download(self, project: Path) -> WebFileResponse:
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
