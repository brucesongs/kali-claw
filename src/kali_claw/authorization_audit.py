"""Append-only authorization audit records for a project."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


AUDIT_SCHEMA_VERSION = 1
AUDIT_FILE_NAME = Path("authorization") / "audit.jsonl"
AUDIT_EVENTS = frozenset(
    {
        "project-created",
        "status-observed",
        "authorization-renewed",
    }
)
AUTHORIZATION_STATUSES = frozenset(
    {
        "valid",
        "not-yet-valid",
        "expired",
        "missing",
        "invalid",
        "hash-mismatch",
        "invalid-window",
    }
)
AUTHORIZATION_WARNINGS = frozenset({None, "expiring-soon"})
EVENT_ID_PATTERN = re.compile(r"^AL-(\d{4,})$")
_SOURCE_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class AuthorizationAuditError(ValueError):
    """Raised when an authorization audit record is invalid or tampered."""


def _canonical_event(event: dict[str, Any]) -> bytes:
    value = {key: item for key, item in event.items() if key != "event_hash"}
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _event_hash(event: dict[str, Any]) -> str:
    return f"sha256:{hashlib.sha256(_canonical_event(event)).hexdigest()}"


def _validate_record(record: Any, index: int, previous_hash: str | None) -> None:
    if not isinstance(record, dict):
        raise AuthorizationAuditError(f"authorization audit record {index + 1} is not an object")
    expected_fields = {
        "schema_version",
        "event_id",
        "event",
        "observed_at",
        "authorization_status",
        "authorization_mode",
        "authorization_reason",
        "authorization_expiry_warning",
        "window_start",
        "window_end",
        "remaining_seconds",
        "source",
        "previous_hash",
        "event_hash",
    }
    if set(record) != expected_fields:
        missing = sorted(expected_fields - set(record))
        extra = sorted(set(record) - expected_fields)
        raise AuthorizationAuditError(
            f"authorization audit record {index + 1} has invalid fields; "
            f"missing={missing}; extra={extra}"
        )
    if record["schema_version"] != AUDIT_SCHEMA_VERSION:
        raise AuthorizationAuditError(
            f"authorization audit record {index + 1} has unsupported schema_version"
        )
    match = EVENT_ID_PATTERN.fullmatch(str(record["event_id"]))
    if match is None or int(match.group(1)) != index + 1:
        raise AuthorizationAuditError(
            f"authorization audit record {index + 1} has a non-sequential event_id"
        )
    if record["event"] not in AUDIT_EVENTS:
        raise AuthorizationAuditError(
            f"authorization audit record {index + 1} has an unknown event"
        )
    if record["authorization_status"] not in AUTHORIZATION_STATUSES:
        raise AuthorizationAuditError(
            f"authorization audit record {index + 1} has an unknown authorization status"
        )
    if record["authorization_expiry_warning"] not in AUTHORIZATION_WARNINGS:
        raise AuthorizationAuditError(
            f"authorization audit record {index + 1} has an unknown warning"
        )
    if record["previous_hash"] != previous_hash:
        raise AuthorizationAuditError(
            f"authorization audit record {index + 1} breaks the audit hash chain"
        )
    if record["event_hash"] != _event_hash(record):
        raise AuthorizationAuditError(
            f"authorization audit record {index + 1} has an invalid event hash"
        )
    for field in ("observed_at", "window_start", "window_end"):
        if not isinstance(record[field], str) or not record[field].strip():
            raise AuthorizationAuditError(
                f"authorization audit record {index + 1} has invalid {field}"
            )
    remaining = record["remaining_seconds"]
    if remaining is not None and (not isinstance(remaining, int) or remaining < 0):
        raise AuthorizationAuditError(
            f"authorization audit record {index + 1} has invalid remaining_seconds"
        )
    if not isinstance(record["source"], str) or not _SOURCE_PATTERN.fullmatch(
        record["source"]
    ):
        raise AuthorizationAuditError(
            f"authorization audit record {index + 1} has invalid source"
        )
    if not isinstance(record["authorization_reason"], str) or not record[
        "authorization_reason"
    ].strip():
        raise AuthorizationAuditError(
            f"authorization audit record {index + 1} has invalid authorization_reason"
        )


class AuthorizationAuditStore:
    """Read and append hash-chained authorization lifecycle observations.

    Records intentionally contain only lifecycle metadata. They never contain the
    authorization document content or its local filesystem path.
    """

    def __init__(self, project_path: str | Path) -> None:
        self.project_path = Path(project_path).expanduser()
        self.path = self.project_path / AUDIT_FILE_NAME

    def read(self) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise AuthorizationAuditError(
                "authorization audit log is not readable"
            ) from exc
        if not lines or any(not line.strip() for line in lines):
            raise AuthorizationAuditError("authorization audit log is empty or malformed")
        records: list[dict[str, Any]] = []
        previous_hash: str | None = None
        for index, line in enumerate(lines):
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise AuthorizationAuditError(
                    f"authorization audit record {index + 1} is not valid JSON"
                ) from exc
            _validate_record(record, index, previous_hash)
            records.append(record)
            previous_hash = record["event_hash"]
        return records

    def summary(self) -> dict[str, Any]:
        records = self.read()
        latest = records[-1] if records else None
        warning = latest.get("authorization_expiry_warning") if latest else None
        return {
            "available": bool(records),
            "event_count": len(records),
            "last_event_id": latest.get("event_id") if latest else None,
            "last_observed_at": latest.get("observed_at") if latest else None,
            "last_status": latest.get("authorization_status") if latest else None,
            "last_mode": latest.get("authorization_mode") if latest else None,
            "last_reason": latest.get("authorization_reason") if latest else None,
            "expiring_soon": warning == "expiring-soon",
        }

    def verify(self) -> dict[str, Any]:
        """Return a structured hash-chain verification result.

        A valid result is informational. Callers that need the records should use
        :meth:`export`, which fails closed when the chain cannot be read.
        """

        try:
            self.read()
        except AuthorizationAuditError as exc:
            return {"hash_chain_valid": False, "error": str(exc)}
        return {"hash_chain_valid": True, "error": None}

    def export(self) -> dict[str, Any]:
        """Export the append-only audit chain and its verification result."""

        records = self.read()
        latest = records[-1] if records else None
        return {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "event_count": len(records),
            "hash_chain_valid": True,
            "latest_event_id": latest.get("event_id") if latest else None,
            "latest_observed_at": latest.get("observed_at") if latest else None,
            "records": records,
        }

    def append(
        self,
        *,
        event: str,
        authorization_status: str,
        authorization_mode: str,
        authorization_reason: str,
        authorization_expiry_warning: str | None = None,
        window_start: str | None,
        window_end: str | None,
        remaining_seconds: int | None = None,
        source: str,
    ) -> dict[str, Any]:
        if event not in AUDIT_EVENTS:
            raise AuthorizationAuditError("unknown authorization audit event")
        if authorization_status not in AUTHORIZATION_STATUSES:
            raise AuthorizationAuditError("unknown authorization status")
        if authorization_expiry_warning not in AUTHORIZATION_WARNINGS:
            raise AuthorizationAuditError("unknown authorization warning")
        if not isinstance(authorization_mode, str) or not authorization_mode.strip():
            raise AuthorizationAuditError("authorization_mode is required")
        if not isinstance(authorization_reason, str) or not authorization_reason.strip():
            raise AuthorizationAuditError("authorization_reason is required")
        if not _SOURCE_PATTERN.fullmatch(source):
            raise AuthorizationAuditError("source must be a short lowercase identifier")
        if remaining_seconds is not None and (
            not isinstance(remaining_seconds, int) or remaining_seconds < 0
        ):
            raise AuthorizationAuditError("remaining_seconds must be a non-negative integer")

        records = self.read()
        previous_hash = records[-1]["event_hash"] if records else None
        record: dict[str, Any] = {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "event_id": f"AL-{len(records) + 1:04d}",
            "event": event,
            "observed_at": _utc_now(),
            "authorization_status": authorization_status,
            "authorization_mode": authorization_mode,
            "authorization_reason": authorization_reason,
            "authorization_expiry_warning": authorization_expiry_warning,
            "window_start": window_start,
            "window_end": window_end,
            "remaining_seconds": remaining_seconds,
            "source": source,
            "previous_hash": previous_hash,
        }
        record["event_hash"] = _event_hash(record)

        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path.parent.chmod(0o700)
        existed = self.path.exists()
        try:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
                handle.flush()
            if not existed:
                self.path.chmod(0o600)
        except OSError as exc:
            raise AuthorizationAuditError(
                "authorization audit log could not be written"
            ) from exc
        return record
