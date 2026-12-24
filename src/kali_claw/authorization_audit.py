"""Append-only authorization audit records for a project."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import base64
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping


AUDIT_SCHEMA_VERSION = 1
AUDIT_FILE_NAME = Path("authorization") / "audit.jsonl"
AUDIT_EVENTS = frozenset(
    {
        "project-created",
        "status-observed",
        "authorization-renewal-requested",
        "authorization-renewal-approved",
        "authorization-renewal-rejected",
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
AUDIT_EXPORT_KEY_BYTES = 32
AUDIT_EXPORT_KEY_FILE_NAME = Path("authorization") / "audit-export.key"
AUDIT_EXPORT_MANIFEST_FIELDS = (
    "schema_version",
    "event_count",
    "hash_chain_valid",
    "latest_event_id",
    "latest_observed_at",
    "exported_at",
    "signature",
    "signature_valid",
    "verification_checklist",
    "records",
)
AUDIT_EXPORT_SIGNATURE_PREFIX = "hmac-sha256:"
AUDIT_MARKDOWN_MARKER = "kali-claw-authorization-audit-export"
AUDIT_MARKDOWN_PATTERN = re.compile(
    rf"<!-- {AUDIT_MARKDOWN_MARKER}:([A-Za-z0-9+/=]+) -->"
)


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


def _canonical_document(document: Mapping[str, Any]) -> bytes:
    return json.dumps(
        document, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _export_payload(document: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in document.items() if key != "integrity"}


def _payload_sha256(document: Mapping[str, Any]) -> str:
    return f"sha256:{hashlib.sha256(_canonical_document(_export_payload(document))).hexdigest()}"


def _plain_payload_sha256(document: Mapping[str, Any]) -> str:
    return f"sha256:{hashlib.sha256(_canonical_document(document)).hexdigest()}"


def _verify_signed_document_with_key(
    document: Mapping[str, Any], key: bytes
) -> dict[str, Any]:
    """Verify payload SHA-256 and HMAC without exposing the signing key."""

    if not isinstance(document, Mapping):
        raise AuthorizationAuditError("signed document must be an object")
    integrity_value = document.get("integrity")
    if not isinstance(integrity_value, Mapping):
        raise AuthorizationAuditError("signed document integrity is missing")
    integrity = dict(integrity_value)
    signature = str(integrity.pop("signature", ""))
    if integrity.get("algorithm") != "hmac-sha256":
        raise AuthorizationAuditError("signed document algorithm is unsupported")
    if not signature.startswith(AUDIT_EXPORT_SIGNATURE_PREFIX):
        raise AuthorizationAuditError("signed document signature is malformed")
    payload = _export_payload(document)
    expected_payload_hash = _plain_payload_sha256(payload)
    if not hmac.compare_digest(
        str(integrity.get("payload_sha256", "")), expected_payload_hash
    ):
        raise AuthorizationAuditError("signed document payload hash mismatch")
    signature_input = dict(payload)
    signature_input["integrity"] = integrity
    expected_signature = (
        AUDIT_EXPORT_SIGNATURE_PREFIX
        + hmac.new(key, _canonical_document(signature_input), hashlib.sha256).hexdigest()
    )
    if not hmac.compare_digest(signature, expected_signature):
        raise AuthorizationAuditError("signed document signature mismatch")
    return integrity


def _validate_audit_export_document(document: Mapping[str, Any]) -> None:
    expected_fields = set(AUDIT_EXPORT_MANIFEST_FIELDS) | {"integrity"}
    if set(document) != expected_fields:
        raise AuthorizationAuditError("audit export has invalid fields")
    records = document.get("records")
    if not isinstance(records, list):
        raise AuthorizationAuditError("audit export records must be an array")
    previous_hash: str | None = None
    for index, record in enumerate(records):
        _validate_record(record, index, previous_hash)
        previous_hash = record["event_hash"]
    if document.get("schema_version") != AUDIT_SCHEMA_VERSION:
        raise AuthorizationAuditError("audit export schema_version is unsupported")
    if document.get("hash_chain_valid") is not True:
        raise AuthorizationAuditError("audit export hash_chain_valid is not true")
    if document.get("event_count") != len(records):
        raise AuthorizationAuditError("audit export event_count mismatch")
    latest_event_id = records[-1]["event_id"] if records else None
    if document.get("latest_event_id") != latest_event_id:
        raise AuthorizationAuditError("audit export latest_event_id mismatch")
    signature = document.get("signature")
    if not isinstance(signature, Mapping) or (
        signature.get("algorithm") != "hmac-sha256"
        or signature.get("valid") is not True
        or signature.get("signed_at") != document.get("exported_at")
    ):
        raise AuthorizationAuditError("audit export signature block is invalid")
    if document.get("signature_valid") is not True:
        raise AuthorizationAuditError("audit export signature_valid is not true")


def verify_audit_export_with_key(
    document: Mapping[str, Any], key: bytes
) -> dict[str, Any]:
    """Verify an audit export's HMAC, payload hash, and full hash chain."""

    signature_valid = False
    payload_sha256: str | None = None
    error: str | None = None
    try:
        integrity = _verify_signed_document_with_key(document, key)
        signature_valid = True
        payload_sha256 = str(integrity.get("payload_sha256"))
        _validate_audit_export_document(document)
    except AuthorizationAuditError as exc:
        error = str(exc)
    valid = signature_valid and error is None
    return {
        "valid": valid,
        "signature_valid": signature_valid,
        "hash_chain_valid": valid,
        "algorithm": "hmac-sha256",
        "payload_sha256": payload_sha256,
        "error": error,
    }


def verify_delivery_manifest_with_key(
    document: Mapping[str, Any], key: bytes
) -> dict[str, Any]:
    """Verify a signed read-only delivery manifest with an offline key."""

    try:
        integrity = _verify_signed_document_with_key(document, key)
    except AuthorizationAuditError as exc:
        return {
            "valid": False,
            "signature_valid": False,
            "hash_chain_valid": False,
            "error": str(exc),
        }
    return {
        "valid": True,
        "signature_valid": True,
        "hash_chain_valid": True,
        "algorithm": "hmac-sha256",
        "payload_sha256": integrity.get("payload_sha256"),
        "error": None,
    }


def load_audit_verification_key(key_path: str | Path) -> bytes:
    """Load a 32-byte HMAC verification key for fully offline verification."""

    path = Path(key_path).expanduser()
    try:
        key = path.read_bytes()
    except OSError as exc:
        raise AuthorizationAuditError(
            "authorization audit verification key is not readable"
        ) from exc
    if len(key) != AUDIT_EXPORT_KEY_BYTES:
        raise AuthorizationAuditError(
            "authorization audit verification key has an invalid length"
        )
    return key


def _load_audit_export_document(path: Path) -> dict[str, Any]:
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AuthorizationAuditError("audit export file is not readable") from exc
    if content.lstrip().startswith("{"):
        try:
            document = json.loads(content)
        except json.JSONDecodeError as exc:
            raise AuthorizationAuditError("audit export JSON is malformed") from exc
    else:
        document = _parse_audit_markdown(content)
    if not isinstance(document, dict):
        raise AuthorizationAuditError("audit export must be an object")
    return document


def verify_audit_export_file(
    export_path: str | Path, key_path: str | Path
) -> dict[str, Any]:
    """Verify JSON or machine-verifiable Markdown fully offline."""

    document = _load_audit_export_document(Path(export_path).expanduser())
    key = load_audit_verification_key(key_path)
    return verify_audit_export_with_key(document, key)


def render_audit_export_markdown(document: Mapping[str, Any]) -> str:
    """Render audit metadata plus an embedded, verifiable JSON envelope."""

    encoded = base64.b64encode(_canonical_document(document)).decode("ascii")
    records = document.get("records", [])
    if not isinstance(records, list):
        records = []
    integrity = document.get("integrity", {})
    payload_sha256 = (
        integrity.get("payload_sha256", "—") if isinstance(integrity, Mapping) else "—"
    )
    lines = [
        "# Authorization audit export",
        "",
        f"Event count: {document.get('event_count', len(records))}",
        f"Latest event: {document.get('latest_event_id', '—')}",
        f"Exported at: {document.get('exported_at', '—')}",
        f"Hash chain valid: {document.get('hash_chain_valid', False)}",
        f"Signature valid: {document.get('signature_valid', False)}",
        f"Payload SHA-256: {payload_sha256}",
        "",
        "## Records",
    ]
    for record in records:
        if isinstance(record, Mapping):
            lines.append(
                f"- {record.get('event_id', '—')}: {record.get('event', '—')} "
                f"at {record.get('observed_at', '—')}"
            )
    lines.extend(
        [
            "",
            "## Machine-verifiable envelope",
            "",
            f"<!-- {AUDIT_MARKDOWN_MARKER}:{encoded} -->",
            "",
        ]
    )
    return "\n".join(lines)


def _parse_audit_markdown(content: str) -> dict[str, Any]:
    match = AUDIT_MARKDOWN_PATTERN.search(content)
    if match is None:
        raise AuthorizationAuditError("audit Markdown envelope is missing")
    try:
        decoded = base64.b64decode(match.group(1), validate=True)
        document = json.loads(decoded.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AuthorizationAuditError("audit Markdown envelope is malformed") from exc
    if not isinstance(document, dict):
        raise AuthorizationAuditError("audit Markdown envelope is not an object")
    return document


def parse_authorization_audit_markdown(content: str) -> dict[str, Any]:
    """Public parser for API-submitted Markdown audit exports."""

    return _parse_audit_markdown(content)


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

    def _export_key(self) -> bytes:
        """Return the project-local HMAC key used to sign audit exports.

        The key is never included in an export or API response. It is created once
        with exclusive semantics and restrictive file permissions.
        """

        key_path = self.project_path / AUDIT_EXPORT_KEY_FILE_NAME
        key_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        key_path.parent.chmod(0o700)
        if key_path.exists():
            try:
                key = key_path.read_bytes()
            except OSError as exc:
                raise AuthorizationAuditError(
                    "authorization audit export key is not readable"
                ) from exc
            if len(key) != AUDIT_EXPORT_KEY_BYTES:
                raise AuthorizationAuditError(
                    "authorization audit export key has an invalid length"
                )
            return key
        try:
            with key_path.open("xb") as handle:
                key = secrets.token_bytes(AUDIT_EXPORT_KEY_BYTES)
                handle.write(key)
                handle.flush()
            key_path.chmod(0o600)
            return key
        except FileExistsError:
            return self._export_key()
        except OSError as exc:
            raise AuthorizationAuditError(
                "authorization audit export key could not be created"
            ) from exc

    def approval_key_metadata(self) -> dict[str, Any]:
        """Return non-secret metadata for the project-local approval key."""

        key = self._export_key()
        digest = hashlib.sha256(key).hexdigest()
        return {
            "key_id": f"AK-{digest[:16]}",
            "fingerprint": f"sha256:{digest}",
            "algorithm": "hmac-sha256",
            "valid": True,
        }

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
        """Export the chain with a payload hash and HMAC signature.

        The signature covers the complete export payload and integrity metadata
        (excluding the signature itself), so any later edit to records, counts,
        timestamps, or the manifest is detectable.
        """

        records = self.read()
        latest = records[-1] if records else None
        exported_at = _utc_now()
        payload: dict[str, Any] = {
            "schema_version": AUDIT_SCHEMA_VERSION,
            "event_count": len(records),
            "hash_chain_valid": True,
            "latest_event_id": latest.get("event_id") if latest else None,
            "latest_observed_at": latest.get("observed_at") if latest else None,
            "exported_at": exported_at,
            "signature": {
                "algorithm": "hmac-sha256",
                "valid": True,
                "signed_at": exported_at,
            },
            "signature_valid": True,
            "verification_checklist": [
                {"label": "hash-chain", "status": "valid"},
                {"label": "signature", "status": "valid"},
                {"label": "privacy", "status": "passed"},
            ],
            "records": records,
        }
        integrity: dict[str, Any] = {
            "manifest": {
                "payload_fields": list(AUDIT_EXPORT_MANIFEST_FIELDS),
                "record_fields": sorted(records[0]) if records else [],
            }
        }
        return self._sign_payload(payload, integrity)

    def _sign_payload(
        self, payload: Mapping[str, Any], extra_integrity: Mapping[str, Any]
    ) -> dict[str, Any]:
        integrity: dict[str, Any] = {
            "algorithm": "hmac-sha256",
            "payload_sha256": _plain_payload_sha256(payload),
            **dict(extra_integrity),
        }
        signature_input = dict(payload)
        signature_input["integrity"] = integrity
        signature = hmac.new(
            self._export_key(), _canonical_document(signature_input), hashlib.sha256
        ).hexdigest()
        document = dict(payload)
        document["integrity"] = dict(integrity)
        document["integrity"]["signature"] = f"hmac-sha256:{signature}"
        return document

    def sign_delivery_manifest(
        self, manifest: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Sign a read-only delivery manifest with the project-local key."""

        return self._sign_payload(manifest, {})

    def _verify_payload(self, document: Mapping[str, Any]) -> dict[str, Any]:
        return _verify_signed_document_with_key(document, self._export_key())

    def verify_delivery_manifest(
        self, document: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Verify a signed read-only delivery manifest without exposing the key."""

        try:
            integrity = self._verify_payload(document)
        except AuthorizationAuditError as exc:
            return {
                "valid": False,
                "signature_valid": False,
                "hash_chain_valid": False,
                "error": str(exc),
            }
        return {
            "valid": True,
            "signature_valid": True,
            "hash_chain_valid": True,
            "algorithm": "hmac-sha256",
            "payload_sha256": integrity["payload_sha256"],
            "error": None,
        }

    def verify_export(self, document: Mapping[str, Any]) -> dict[str, Any]:
        """Verify an audit export with this project's local signing key."""

        return verify_audit_export_with_key(document, self._export_key())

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
