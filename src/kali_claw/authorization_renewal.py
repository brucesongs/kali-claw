"""Authorization renewal for a kali-claw project.

Renewal intentionally does not widen the existing security boundary. It creates
a new project-local authorization record, preserves the previous record and the
append-only audit chain, and keeps the project's authorization mode unchanged.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .authorization_audit import AuthorizationAuditStore
from .project import (
    load_project,
    parse_datetime,
    render_authorization_md,
    write_json,
    write_text,
)
from .schemas import AUTHORIZATION_MODES
from .state import authorization_state


class AuthorizationRenewalError(ValueError):
    """Raised when an authorization renewal request is invalid."""


@dataclass(frozen=True)
class AuthorizationRenewalResult:
    project_path: Path
    authorization_file: Path
    authorization_hash: str
    start_time: str
    end_time: str
    emergency_contact: str
    mode: str
    renewed_at: str
    audit_event_id: str


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _atomic_write_json(path: Path, document: dict[str, Any]) -> None:
    file_descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    temporary_path = Path(temporary_name)
    os.close(file_descriptor)
    try:
        write_json(temporary_path, document)
        os.chmod(temporary_path, 0o600)
        os.replace(temporary_path, path)
    finally:
        try:
            temporary_path.unlink()
        except FileNotFoundError:
            pass


def _authorization_bytes(
    *,
    authorization_content: str | None,
    authorization_file: str | Path | None,
) -> bytes:
    if (authorization_content is None) == (authorization_file is None):
        raise AuthorizationRenewalError(
            "provide exactly one of authorization_content or authorization_file"
        )
    if authorization_content is not None:
        if not authorization_content.strip():
            raise AuthorizationRenewalError("authorization_content cannot be empty")
        return authorization_content.encode("utf-8")
    source = Path(authorization_file).expanduser()  # type: ignore[arg-type]
    if not source.is_file() or source.stat().st_size == 0:
        raise AuthorizationRenewalError("authorization_file is missing or empty")
    return source.read_bytes()


def _new_authorization_path(project_path: Path) -> Path:
    directory = project_path / "authorization" / "renewals"
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory.chmod(0o700)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    token = secrets.token_hex(12)
    return directory / f"renewal-{timestamp}-{token}.txt"


def renew_authorization(
    *,
    project_path: str | Path,
    start_time: str,
    end_time: str,
    emergency_contact: str | None = None,
    authorization_content: str | None = None,
    authorization_file: str | Path | None = None,
) -> AuthorizationRenewalResult:
    """Create a new authorization record without losing the old history.

    The previous authorization file is never modified or removed. The existing
    authorization mode is preserved, so renewal works identically for
    ``external``, ``web-local``, ``ctf``, ``lab``, and ``profile`` projects.
    """

    path = Path(project_path).expanduser()
    project = load_project(path)
    authorization = dict(project["authorization"])
    mode = str(authorization.get("mode", "external"))
    if mode not in AUTHORIZATION_MODES:
        raise AuthorizationRenewalError(f"unsupported authorization mode: {mode}")

    try:
        start_dt = parse_datetime(start_time, "start_time")
        end_dt = parse_datetime(end_time, "end_time")
    except ValueError as exc:
        raise AuthorizationRenewalError(str(exc)) from exc
    if end_dt <= start_dt:
        raise AuthorizationRenewalError("end_time must be later than start_time")

    contact = emergency_contact or str(authorization.get("emergency_contact", ""))
    if not contact.strip():
        raise AuthorizationRenewalError("emergency_contact is required")

    payload = _authorization_bytes(
        authorization_content=authorization_content,
        authorization_file=authorization_file,
    )
    new_authorization = _new_authorization_path(path)
    try:
        with new_authorization.open("xb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        new_authorization.chmod(0o600)
    except FileExistsError as exc:
        raise AuthorizationRenewalError(
            "authorization renewal record already exists"
        ) from exc
    except OSError as exc:
        raise AuthorizationRenewalError(
            "authorization renewal record could not be written"
        ) from exc

    digest = hashlib.sha256(payload).hexdigest()
    authorization_hash = f"sha256:{digest}"
    renewed_at = _utc_now()
    authorization.update(
        {
            "document": str(new_authorization.resolve()),
            "sha256": authorization_hash,
            "start_time": start_time,
            "end_time": end_time,
            "emergency_contact": contact.strip(),
            "status": "renewed",
            "renewed_at": renewed_at,
        }
    )
    project["authorization"] = authorization
    project["updated_at"] = renewed_at

    _atomic_write_json(path / "project.json", project)
    write_text(
        path / "authorization.md",
        render_authorization_md(
            str(project["name"]),
            new_authorization.resolve(),
            authorization_hash,
            mode,
            start_time,
            end_time,
            contact.strip(),
            list(authorization.get("prohibited_actions", [])),
        ),
    )

    status, reason = authorization_state(project, path)
    remaining_seconds: int | None = None
    if status == "valid":
        now = datetime.now(timezone.utc)
        remaining_seconds = max(0, int((end_dt - now).total_seconds()))
    audit_record = AuthorizationAuditStore(path).append(
        event="authorization-renewed",
        authorization_status=status,
        authorization_mode=mode,
        authorization_reason=reason or "authorization renewed",
        window_start=start_time,
        window_end=end_time,
        remaining_seconds=remaining_seconds,
        source="authorization-renewal",
    )

    return AuthorizationRenewalResult(
        project_path=path,
        authorization_file=new_authorization.resolve(),
        authorization_hash=authorization_hash,
        start_time=start_time,
        end_time=end_time,
        emergency_contact=contact.strip(),
        mode=mode,
        renewed_at=renewed_at,
        audit_event_id=str(audit_record["event_id"]),
    )
