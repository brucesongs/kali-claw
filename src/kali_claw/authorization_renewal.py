"""Pending approval and approval execution for authorization renewal.

Renewal intentionally does not widen the existing security boundary. A request
first creates an append-only pending record; only an explicit human approval
creates the new project-local authorization, preserves the previous record and
the audit chain, and keeps the project's authorization mode unchanged.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from .authorization_audit import AuthorizationAuditStore
from .authorization_identity import (
    AuthorizationIdentityError,
    bind_decision_identity,
    current_system_user_identity,
)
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
    """Raised when a renewal request or approval is invalid."""


RENEWAL_REQUEST_SCHEMA_VERSION = 2
RENEWAL_REQUEST_SUPPORTED_SCHEMA_VERSIONS = frozenset({1, 2})
RENEWAL_REQUEST_FILE_NAME = Path("authorization") / "renewal-requests.jsonl"
RENEWAL_REQUEST_EVENTS = frozenset({"requested", "approved", "rejected"})
RENEWAL_REQUEST_ID_PATTERN = re.compile(r"^AR-(\d{4,})$")
SHA256_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")


@dataclass(frozen=True)
class AuthorizationRenewalRequestResult:
    project_path: Path
    request_id: str
    status: str
    start_time: str
    end_time: str
    emergency_contact: str
    mode: str
    authorization_hash: str
    requested_at: str
    audit_event_id: str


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


@dataclass(frozen=True)
class AuthorizationRenewalApprovalResult:
    request_id: str
    status: str
    approved_by: str
    approved_by_type: str
    approved_by_uid: int
    approved_at: str
    renewal: AuthorizationRenewalResult
    approval_audit_event_id: str


@dataclass(frozen=True)
class AuthorizationRenewalRejectionResult:
    request_id: str
    status: str
    rejected_by: str
    rejected_by_type: str
    rejected_by_uid: int
    rejected_at: str
    rejection_reason: str | None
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


def _request_payload_path(project_path: Path, request_id: str) -> Path:
    directory = project_path / "authorization" / "renewal-requests"
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory.chmod(0o700)
    return directory / f"{request_id}.txt"


def _canonical_request_event(event: Mapping[str, Any]) -> bytes:
    value = {key: item for key, item in event.items() if key != "event_hash"}
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _request_event_hash(event: Mapping[str, Any]) -> str:
    return f"sha256:{hashlib.sha256(_canonical_request_event(event)).hexdigest()}"


def _valid_identity_binding(identity_type: Any, uid: Any) -> bool:
    return (
        identity_type == "system-user"
        and isinstance(uid, int)
        and not isinstance(uid, bool)
        and uid >= 0
    )


def _validate_request_record(
    record: Any,
    index: int,
    previous_hash: str | None,
    *,
    requested_ids: set[str],
    decided_ids: set[str],
) -> None:
    if not isinstance(record, Mapping):
        raise AuthorizationRenewalError(
            f"authorization renewal request record {index + 1} is not an object"
        )
    event = str(record.get("event", ""))
    schema_version = record.get("schema_version")
    if schema_version not in RENEWAL_REQUEST_SUPPORTED_SCHEMA_VERSIONS:
        raise AuthorizationRenewalError(
            f"authorization renewal request record {index + 1} has unsupported schema_version"
        )
    if event == "requested":
        expected_fields = {
            "schema_version",
            "event_id",
            "event",
            "request_id",
            "observed_at",
            "start_time",
            "end_time",
            "emergency_contact",
            "authorization_mode",
            "authorization_sha256",
            "previous_hash",
            "event_hash",
        }
        if schema_version == 2:
            expected_fields.add("requested_by_type")
            expected_fields.add("requested_by_uid")
    elif event == "approved":
        expected_fields = {
            "schema_version",
            "event_id",
            "event",
            "request_id",
            "observed_at",
            "approved_by",
            "approval_note",
            "result_authorization_sha256",
            "previous_hash",
            "event_hash",
        }
        if schema_version == 2:
            expected_fields.add("approved_by_type")
            expected_fields.add("approved_by_uid")
    elif event == "rejected":
        expected_fields = {
            "schema_version",
            "event_id",
            "event",
            "request_id",
            "observed_at",
            "rejected_by",
            "rejection_reason",
            "previous_hash",
            "event_hash",
        }
        if schema_version == 2:
            expected_fields.add("rejected_by_type")
            expected_fields.add("rejected_by_uid")
    else:
        raise AuthorizationRenewalError(
            f"authorization renewal request record {index + 1} has an unknown event"
        )
    if set(record) != expected_fields:
        missing = sorted(expected_fields - set(record))
        extra = sorted(set(record) - expected_fields)
        raise AuthorizationRenewalError(
            f"authorization renewal request record {index + 1} has invalid fields; "
            f"missing={missing}; extra={extra}"
        )
    if str(record["event_id"]) != f"AR-{index + 1:04d}":
        raise AuthorizationRenewalError(
            f"authorization renewal request record {index + 1} has a non-sequential event_id"
        )
    request_id = str(record["request_id"])
    if RENEWAL_REQUEST_ID_PATTERN.fullmatch(request_id) is None:
        raise AuthorizationRenewalError(
            f"authorization renewal request record {index + 1} has an invalid request_id"
        )
    if event == "requested":
        if request_id != record["event_id"]:
            raise AuthorizationRenewalError(
                f"authorization renewal request record {index + 1} has mismatched request and event ids"
            )
        if request_id in requested_ids:
            raise AuthorizationRenewalError(
                f"authorization renewal request {request_id} is duplicated"
            )
        requested_ids.add(request_id)
        if str(record["authorization_mode"]) not in AUTHORIZATION_MODES:
            raise AuthorizationRenewalError(
                f"authorization renewal request record {index + 1} has an unknown mode"
            )
        for field in ("start_time", "end_time", "emergency_contact"):
            if not isinstance(record[field], str) or not record[field].strip():
                raise AuthorizationRenewalError(
                    f"authorization renewal request record {index + 1} has invalid {field}"
                )
        if not SHA256_PATTERN.fullmatch(str(record["authorization_sha256"])):
            raise AuthorizationRenewalError(
                f"authorization renewal request record {index + 1} has an invalid authorization hash"
            )
        if schema_version == 2 and not _valid_identity_binding(
            record.get("requested_by_type"), record.get("requested_by_uid")
        ):
            raise AuthorizationRenewalError(
                f"authorization renewal request record {index + 1} has invalid requester identity"
            )
    else:
        if request_id not in requested_ids:
            raise AuthorizationRenewalError(
                f"authorization renewal decision {record['event_id']} references an unknown request"
            )
        if request_id in decided_ids:
            raise AuthorizationRenewalError(
                f"authorization renewal request {request_id} is already decided"
            )
        decided_ids.add(request_id)
        if event == "approved":
            if not isinstance(record["approved_by"], str) or not record["approved_by"].strip():
                raise AuthorizationRenewalError(
                    f"authorization renewal approval {record['event_id']} has invalid approved_by"
                )
            if record["approval_note"] is not None and not isinstance(
                record["approval_note"], str
            ):
                raise AuthorizationRenewalError(
                    f"authorization renewal approval {record['event_id']} has invalid approval_note"
                )
            if not SHA256_PATTERN.fullmatch(str(record["result_authorization_sha256"])):
                raise AuthorizationRenewalError(
                    f"authorization renewal approval {record['event_id']} has an invalid result hash"
                )
            if schema_version == 2 and not _valid_identity_binding(
                record.get("approved_by_type"), record.get("approved_by_uid")
            ):
                raise AuthorizationRenewalError(
                    f"authorization renewal approval {record['event_id']} has invalid identity binding"
                )
        else:
            if not isinstance(record["rejected_by"], str) or not record["rejected_by"].strip():
                raise AuthorizationRenewalError(
                    f"authorization renewal rejection {record['event_id']} has invalid rejected_by"
                )
            if record["rejection_reason"] is not None and not isinstance(
                record["rejection_reason"], str
            ):
                raise AuthorizationRenewalError(
                    f"authorization renewal rejection {record['event_id']} has invalid rejection_reason"
                )
            if schema_version == 2 and not _valid_identity_binding(
                record.get("rejected_by_type"), record.get("rejected_by_uid")
            ):
                raise AuthorizationRenewalError(
                    f"authorization renewal rejection {record['event_id']} has invalid identity binding"
                )
    if record["previous_hash"] != previous_hash:
        raise AuthorizationRenewalError(
            f"authorization renewal request record {index + 1} breaks the request hash chain"
        )
    if record["event_hash"] != _request_event_hash(record):
        raise AuthorizationRenewalError(
            f"authorization renewal request record {index + 1} has an invalid event hash"
        )
    if not isinstance(record["observed_at"], str) or not record["observed_at"].strip():
        raise AuthorizationRenewalError(
            f"authorization renewal request record {index + 1} has invalid observed_at"
        )


class AuthorizationRenewalRequestStore:
    """Append-only, hash-chained renewal request state.

    Pending request payloads are staged in project-local files and are never used
    by the authorization state machine until an approval event exists.
    """

    def __init__(self, project_path: str | Path) -> None:
        self.project_path = Path(project_path).expanduser()
        self.path = self.project_path / RENEWAL_REQUEST_FILE_NAME

    def read(self) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise AuthorizationRenewalError(
                "authorization renewal request log is not readable"
            ) from exc
        if not lines or any(not line.strip() for line in lines):
            raise AuthorizationRenewalError(
                "authorization renewal request log is empty or malformed"
            )
        records: list[dict[str, Any]] = []
        previous_hash: str | None = None
        requested_ids: set[str] = set()
        decided_ids: set[str] = set()
        for index, line in enumerate(lines):
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise AuthorizationRenewalError(
                    f"authorization renewal request record {index + 1} is not valid JSON"
                ) from exc
            _validate_request_record(
                record,
                index,
                previous_hash,
                requested_ids=requested_ids,
                decided_ids=decided_ids,
            )
            records.append(dict(record))
            previous_hash = record["event_hash"]
        return records

    def requests(self) -> list[dict[str, Any]]:
        records = self.read()
        by_id: dict[str, dict[str, Any]] = {}
        for record in records:
            request_id = str(record["request_id"])
            if record["event"] == "requested":
                by_id[request_id] = {
                    "request_id": request_id,
                    "status": "pending",
                    "start_time": record["start_time"],
                    "end_time": record["end_time"],
                    "emergency_contact": record["emergency_contact"],
                    "mode": record["authorization_mode"],
                    "authorization_sha256": record["authorization_sha256"],
                    "requested_at": record["observed_at"],
                    "requested_by_type": record.get("requested_by_type"),
                    "requested_by_uid": record.get("requested_by_uid"),
                }
            elif record["event"] == "approved":
                request = by_id[request_id]
                request["status"] = "approved"
                request["approved_by"] = record["approved_by"]
                request["approved_by_type"] = record.get("approved_by_type")
                request["approved_by_uid"] = record.get("approved_by_uid")
                request["approved_at"] = record["observed_at"]
                request["approval_note"] = record["approval_note"]
                request["result_authorization_sha256"] = record[
                    "result_authorization_sha256"
                ]
            elif record["event"] == "rejected":
                request = by_id[request_id]
                request["status"] = "rejected"
                request["rejected_by"] = record["rejected_by"]
                request["rejected_by_type"] = record.get("rejected_by_type")
                request["rejected_by_uid"] = record.get("rejected_by_uid")
                request["rejected_at"] = record["observed_at"]
                request["rejection_reason"] = record["rejection_reason"]
        return list(by_id.values())

    def get(self, request_id: str) -> dict[str, Any]:
        identifier = request_id.strip()
        request = next(
            (
                item
                for item in self.requests()
                if item["request_id"] == identifier
            ),
            None,
        )
        if request is None:
            raise AuthorizationRenewalError(
                f"authorization renewal request not found: {identifier}"
            )
        return request

    def _append(self, record: dict[str, Any]) -> dict[str, Any]:
        records = self.read()
        previous_hash = records[-1]["event_hash"] if records else None
        complete_record: dict[str, Any] = {
            **record,
            "schema_version": RENEWAL_REQUEST_SCHEMA_VERSION,
            "event_id": f"AR-{len(records) + 1:04d}",
            "observed_at": _utc_now(),
            "previous_hash": previous_hash,
        }
        complete_record["event_hash"] = _request_event_hash(complete_record)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path.parent.chmod(0o700)
        existed = self.path.exists()
        try:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(
                    json.dumps(
                        complete_record, ensure_ascii=False, separators=(",", ":")
                    )
                    + "\n"
                )
                handle.flush()
                os.fsync(handle.fileno())
            if not existed:
                self.path.chmod(0o600)
        except OSError as exc:
            raise AuthorizationRenewalError(
                "authorization renewal request log could not be written"
            ) from exc
        return complete_record


def request_authorization_renewal(
    *,
    project_path: str | Path,
    start_time: str,
    end_time: str,
    emergency_contact: str | None = None,
    authorization_content: str | None = None,
    authorization_file: str | Path | None = None,
) -> AuthorizationRenewalRequestResult:
    """Create a pending renewal request without changing the active authorization."""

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
    store = AuthorizationRenewalRequestStore(path)
    request_id = f"AR-{len(store.read()) + 1:04d}"
    staged_path = _request_payload_path(path, request_id)
    try:
        with staged_path.open("xb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        staged_path.chmod(0o600)
    except FileExistsError as exc:
        raise AuthorizationRenewalError(
            "authorization renewal request payload already exists"
        ) from exc
    except OSError as exc:
        raise AuthorizationRenewalError(
            "authorization renewal request payload could not be staged"
        ) from exc

    authorization_hash = f"sha256:{hashlib.sha256(payload).hexdigest()}"
    authorization_status, authorization_reason = authorization_state(project, path)
    requester = current_system_user_identity()
    try:
        store._append(
            {
                "event": "requested",
                "request_id": request_id,
                "start_time": start_time,
                "end_time": end_time,
                "emergency_contact": contact.strip(),
                "authorization_mode": mode,
                "authorization_sha256": authorization_hash,
                "requested_by_type": requester.identity_type,
                "requested_by_uid": requester.uid,
            }
        )
    except AuthorizationRenewalError:
        try:
            staged_path.unlink()
        except FileNotFoundError:
            pass
        raise
    audit_record = AuthorizationAuditStore(path).append(
        event="authorization-renewal-requested",
        authorization_status=authorization_status,
        authorization_mode=mode,
        authorization_reason=authorization_reason
        or "authorization renewal requested",
        window_start=start_time,
        window_end=end_time,
        remaining_seconds=None,
        source="authorization-renewal-request",
    )

    return AuthorizationRenewalRequestResult(
        project_path=path,
        request_id=request_id,
        status="pending",
        start_time=start_time,
        end_time=end_time,
        emergency_contact=contact.strip(),
        mode=mode,
        authorization_hash=authorization_hash,
        requested_at=_utc_now(),
        audit_event_id=str(audit_record["event_id"]),
    )


def list_authorization_renewal_requests(
    project_path: str | Path,
) -> list[dict[str, Any]]:
    """Return pending and approved renewal requests without payload content."""

    return AuthorizationRenewalRequestStore(project_path).requests()


def _apply_authorization_renewal(
    *,
    project_path: Path,
    project: dict[str, Any],
    payload: bytes,
    start_time: str,
    end_time: str,
    emergency_contact: str,
    start_dt: datetime,
    end_dt: datetime,
) -> AuthorizationRenewalResult:
    authorization = dict(project["authorization"])
    mode = str(authorization.get("mode", "external"))
    new_authorization = _new_authorization_path(project_path)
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

    authorization_hash = f"sha256:{hashlib.sha256(payload).hexdigest()}"
    renewed_at = _utc_now()
    authorization.update(
        {
            "document": str(new_authorization.resolve()),
            "sha256": authorization_hash,
            "start_time": start_time,
            "end_time": end_time,
            "emergency_contact": emergency_contact,
            "status": "renewed",
            "renewed_at": renewed_at,
        }
    )
    project["authorization"] = authorization
    project["updated_at"] = renewed_at

    _atomic_write_json(project_path / "project.json", project)
    write_text(
        project_path / "authorization.md",
        render_authorization_md(
            str(project["name"]),
            new_authorization.resolve(),
            authorization_hash,
            mode,
            start_time,
            end_time,
            emergency_contact,
            list(authorization.get("prohibited_actions", [])),
        ),
    )

    status, reason = authorization_state(project, project_path)
    remaining_seconds: int | None = None
    if status == "valid":
        now = datetime.now(timezone.utc)
        remaining_seconds = max(0, int((end_dt - now).total_seconds()))
    audit_record = AuthorizationAuditStore(project_path).append(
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
        project_path=project_path,
        authorization_file=new_authorization.resolve(),
        authorization_hash=authorization_hash,
        start_time=start_time,
        end_time=end_time,
        emergency_contact=emergency_contact,
        mode=mode,
        renewed_at=renewed_at,
        audit_event_id=str(audit_record["event_id"]),
    )


def approve_authorization_renewal(
    *,
    project_path: str | Path,
    request_id: str,
    approved_by: str | None = None,
    approval_note: str | None = None,
) -> AuthorizationRenewalApprovalResult:
    """Apply one pending renewal only after an explicit human approval."""

    path = Path(project_path).expanduser()
    project = load_project(path)
    try:
        identity = bind_decision_identity(approved_by)
    except AuthorizationIdentityError as exc:
        raise AuthorizationRenewalError(str(exc)) from exc
    approved_by = identity.user
    if approval_note is not None and not approval_note.strip():
        raise AuthorizationRenewalError("approval_note cannot be empty")
    note = approval_note.strip() if approval_note is not None else None

    store = AuthorizationRenewalRequestStore(path)
    request = store.get(request_id)
    if request["status"] != "pending":
        raise AuthorizationRenewalError(
            f"authorization renewal request is not pending: {request_id}"
        )

    staged_path = _request_payload_path(path, request["request_id"])
    if not staged_path.is_file() or staged_path.stat().st_size == 0:
        raise AuthorizationRenewalError(
            "authorization renewal request payload is missing or empty"
        )
    payload = staged_path.read_bytes()
    payload_hash = f"sha256:{hashlib.sha256(payload).hexdigest()}"
    if payload_hash != request["authorization_sha256"]:
        raise AuthorizationRenewalError(
            "authorization renewal request payload hash mismatch"
        )

    start_time = str(request["start_time"])
    end_time = str(request["end_time"])
    try:
        start_dt = parse_datetime(start_time, "start_time")
        end_dt = parse_datetime(end_time, "end_time")
    except ValueError as exc:
        raise AuthorizationRenewalError(str(exc)) from exc
    if end_dt <= start_dt:
        raise AuthorizationRenewalError("end_time must be later than start_time")

    renewal = _apply_authorization_renewal(
        project_path=path,
        project=project,
        payload=payload,
        start_time=start_time,
        end_time=end_time,
        emergency_contact=str(request["emergency_contact"]),
        start_dt=start_dt,
        end_dt=end_dt,
    )
    store._append(
        {
            "event": "approved",
            "request_id": request["request_id"],
            "approved_by": approved_by,
            "approved_by_type": identity.identity_type,
            "approved_by_uid": identity.uid,
            "approval_note": note,
            "result_authorization_sha256": renewal.authorization_hash,
        }
    )
    current_project = load_project(path)
    status, reason = authorization_state(current_project, path)
    approval_record = AuthorizationAuditStore(path).append(
        event="authorization-renewal-approved",
        authorization_status=status,
        authorization_mode=renewal.mode,
        authorization_reason=reason or "authorization renewal approved",
        window_start=start_time,
        window_end=end_time,
        remaining_seconds=None,
        source="authorization-renewal-approval",
    )

    return AuthorizationRenewalApprovalResult(
        request_id=request["request_id"],
        status="approved",
        approved_by=approved_by,
        approved_by_type=identity.identity_type,
        approved_by_uid=identity.uid,
        approved_at=str(approval_record["observed_at"]),
        renewal=renewal,
        approval_audit_event_id=str(approval_record["event_id"]),
    )


def reject_authorization_renewal(
    *,
    project_path: str | Path,
    request_id: str,
    rejected_by: str | None = None,
    rejection_reason: str | None = None,
) -> AuthorizationRenewalRejectionResult:
    """Reject a pending renewal without changing the active authorization."""

    path = Path(project_path).expanduser()
    project = load_project(path)
    try:
        identity = bind_decision_identity(rejected_by)
    except AuthorizationIdentityError as exc:
        raise AuthorizationRenewalError(str(exc)) from exc
    rejected_by = identity.user
    if rejection_reason is not None and not rejection_reason.strip():
        raise AuthorizationRenewalError("rejection_reason cannot be empty")
    reason = rejection_reason.strip() if rejection_reason is not None else None

    store = AuthorizationRenewalRequestStore(path)
    request = store.get(request_id)
    if request["status"] != "pending":
        raise AuthorizationRenewalError(
            f"authorization renewal request is not pending: {request_id}"
        )

    store._append(
        {
            "event": "rejected",
            "request_id": request["request_id"],
            "rejected_by": rejected_by,
            "rejected_by_type": identity.identity_type,
            "rejected_by_uid": identity.uid,
            "rejection_reason": reason,
        }
    )
    authorization_status, authorization_reason = authorization_state(project, path)
    audit_record = AuthorizationAuditStore(path).append(
        event="authorization-renewal-rejected",
        authorization_status=authorization_status,
        authorization_mode=str(request["mode"]),
        authorization_reason=authorization_reason or "authorization renewal rejected",
        window_start=str(request["start_time"]),
        window_end=str(request["end_time"]),
        remaining_seconds=None,
        source="authorization-renewal-rejection",
    )
    return AuthorizationRenewalRejectionResult(
        request_id=str(request["request_id"]),
        status="rejected",
        rejected_by=rejected_by,
        rejected_by_type=identity.identity_type,
        rejected_by_uid=identity.uid,
        rejected_at=str(audit_record["observed_at"]),
        rejection_reason=reason,
        audit_event_id=str(audit_record["event_id"]),
    )
