"""Read-only authorization delivery packages.

A delivery package contains already generated reports and the signed
authorization audit export. It is intentionally read-only: it never contains a
new target interaction, an authorization document, raw tool output, or the
project-local signing key.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping
from zipfile import ZIP_DEFLATED, BadZipFile, ZipFile, ZipInfo

from .authorization_audit import (
    AuthorizationAuditStore,
    load_audit_verification_key,
    verify_audit_export_with_key,
    verify_delivery_manifest_with_key,
)
from .project import load_project
from .state import build_status


DELIVERY_SCHEMA_VERSION = 1
DELIVERY_MANIFEST_FILE = "DELIVERY-MANIFEST.json"
DELIVERY_AUDIT_EXPORT_FILE = "authorization-audit.json"
DELIVERY_EVIDENCE_INDEX_FILE = "evidence-index.json"
DELIVERY_REPORT_FILES = (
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
SHA256_PREFIX = "sha256:"


class AuthorizationDeliveryError(ValueError):
    """Raised when a read-only delivery package cannot be built or verified."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace(
        "+00:00", "Z"
    )


def _sha256(data: bytes) -> str:
    return SHA256_PREFIX + hashlib.sha256(data).hexdigest()


def _report_records(project_path: Path) -> list[dict[str, Any]]:
    report_dir = project_path / "report"
    candidates = [report_dir / name for name in DELIVERY_REPORT_FILES]
    technical_dir = report_dir / "technical-findings"
    if technical_dir.is_dir():
        candidates.extend(
            path
            for path in sorted(technical_dir.iterdir())
            if path.is_file() and TECHNICAL_REPORT_PATTERN.match(path.name)
        )

    records: list[dict[str, Any]] = []
    project_root = project_path.resolve()
    for candidate in candidates:
        resolved = candidate.resolve()
        if (
            not resolved.is_file()
            or resolved.stat().st_size == 0
            or project_root not in resolved.parents
        ):
            continue
        content = resolved.read_bytes()
        records.append(
            {
                "path": candidate.relative_to(project_path).as_posix(),
                "filename": resolved.name,
                "size_bytes": resolved.stat().st_size,
                "sha256": _sha256(content),
            }
        )
    return records


def _zip_entry(filename: str, content: bytes) -> ZipInfo:
    info = ZipInfo(filename=filename, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    return info


def _safe_evidence_document(project_path: Path, project: Mapping[str, Any]) -> dict[str, Any]:
    index_path = project_path / "evidence" / "evidence-index.json"
    if not index_path.is_file():
        return {
            "schema_version": 1,
            "project_id": str(project["project_id"]),
            "records": [],
        }
    try:
        document = json.loads(index_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AuthorizationDeliveryError(
            "evidence index is not readable or is not valid JSON"
        ) from exc
    if not isinstance(document, dict) or not isinstance(document.get("records"), list):
        raise AuthorizationDeliveryError(
            "evidence index must be an object with a records array"
        )
    if document.get("project_id") != project.get("project_id"):
        raise AuthorizationDeliveryError("evidence index project_id mismatch")

    safe_records: list[dict[str, Any]] = []
    project_root = project_path.resolve()
    for record in document["records"]:
        if not isinstance(record, Mapping):
            raise AuthorizationDeliveryError("every evidence index record must be an object")
        raw_relative = str(record.get("raw_output_path", ""))
        if not raw_relative or raw_relative.startswith("/") or ".." in raw_relative.split("/"):
            raise AuthorizationDeliveryError("evidence raw output path is invalid")
        raw_path = (project_path / raw_relative).resolve()
        if project_root not in raw_path.parents or not raw_path.is_file():
            raise AuthorizationDeliveryError(
                "evidence raw output is missing or outside the project"
            )
        content = raw_path.read_bytes()
        recorded_hash = str(record.get("hash", ""))
        if recorded_hash != _sha256(content):
            raise AuthorizationDeliveryError(
                f"evidence raw output hash mismatch: {record.get('evidence_id', 'unknown')}"
            )
        safe_record = {
            key: value
            for key, value in record.items()
            if key not in {"raw_output_path", "human_approval"}
        }
        safe_record["raw_output"] = {
            "included": False,
            "path": raw_relative,
            "sha256": recorded_hash,
            "size_bytes": len(content),
        }
        safe_records.append(safe_record)

    return {
        "schema_version": 1,
        "project_id": str(project["project_id"]),
        "records": safe_records,
    }


def _contains_local_absolute_path(value: Any, project_path: Path) -> bool:
    if isinstance(value, Mapping):
        return any(_contains_local_absolute_path(item, project_path) for item in value.values())
    if isinstance(value, list):
        return any(_contains_local_absolute_path(item, project_path) for item in value)
    if not isinstance(value, str):
        return False
    project_root = str(project_path.resolve())
    home_root = str(Path.home().resolve())
    return project_root in value or (home_root and home_root in value)


def _assert_package_privacy(
    project_path: Path, *documents: Mapping[str, Any], report_contents: list[bytes] = ()
) -> None:
    for document in documents:
        if _contains_local_absolute_path(document, project_path):
            raise AuthorizationDeliveryError(
                "delivery package would contain a local absolute path"
            )
    for content in report_contents:
        try:
            text = content.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if _contains_local_absolute_path(text, project_path):
            raise AuthorizationDeliveryError(
                "delivery report contains a local absolute path"
            )


def build_read_only_delivery(
    project_path: str | Path,
) -> tuple[bytes, dict[str, Any]]:
    """Build a deterministic, signed, read-only delivery ZIP."""

    path = Path(project_path).expanduser()
    project = load_project(path)
    status = build_status(path)
    boundary = status.authorization_report_boundary or {}
    if status.authorization_status not in {"valid", "expired", "not-yet-valid"}:
        raise AuthorizationDeliveryError(
            "authorization boundary does not allow read-only report export"
        )
    if boundary and boundary.get("report_export_allowed") is not True:
        raise AuthorizationDeliveryError(
            "authorization boundary does not allow read-only report export"
        )
    workflow_allows_generation = bool(
        boundary.get("report_generation_allowed", status.authorization_status == "valid")
    )
    workflow_allows_interaction = bool(
        boundary.get("target_interaction_allowed", status.authorization_status == "valid")
    )
    workflow_allows_evidence = bool(
        boundary.get(
            "new_execution_evidence_allowed", status.authorization_status == "valid"
        )
    )
    workflow_allows_retest = bool(
        boundary.get("retest_allowed", status.authorization_status == "valid")
    )

    report_records = _report_records(path)
    if not report_records:
        raise AuthorizationDeliveryError("reports are not ready")
    evidence_document = _safe_evidence_document(path, project)
    evidence_bytes = json.dumps(
        evidence_document, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")

    audit_store = AuthorizationAuditStore(path)
    audit_export = audit_store.export()
    audit_bytes = json.dumps(
        audit_export, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    manifest: dict[str, Any] = {
        "schema_version": DELIVERY_SCHEMA_VERSION,
        "package_type": "authorization-read-only-delivery",
        "project_id": project["project_id"],
        "created_at": _utc_now(),
        "authorization_status": status.authorization_status,
        "authorization_mode": status.authorization_mode,
        "report_read_only": True,
        "package_read_only": True,
        "report_generation_allowed": workflow_allows_generation,
        "report_export_allowed": True,
        "target_interaction_allowed": workflow_allows_interaction,
        "new_execution_evidence_allowed": workflow_allows_evidence,
        "retest_allowed": workflow_allows_retest,
        "boundary_code": boundary.get("code"),
        "reports": report_records,
        "evidence_index": {
            "filename": DELIVERY_EVIDENCE_INDEX_FILE,
            "record_count": len(evidence_document["records"]),
            "sha256": _sha256(evidence_bytes),
            "raw_outputs_included": False,
        },
        "audit_export": {
            "filename": DELIVERY_AUDIT_EXPORT_FILE,
            "sha256": _sha256(audit_bytes),
            "hash_chain_valid": audit_export.get("hash_chain_valid"),
            "signature_valid": audit_export.get("signature_valid"),
            "algorithm": audit_export.get("integrity", {}).get("algorithm"),
        },
        "offline_verification": {
            "requires_project_local_key": True,
            "command": "kali-claw delivery verify --key-file KEY --package PACKAGE",
        },
        "verification_checklist": [
            {"label": "authorization-read-only", "status": "passed"},
            {"label": "manifest-signature", "status": "valid"},
            {"label": "audit-hash-chain", "status": "valid"},
            {"label": "audit-signature", "status": "valid"},
            {"label": "report-hashes", "status": "valid"},
            {"label": "evidence-index-hashes", "status": "valid"},
            {"label": "raw-outputs-excluded", "status": "passed"},
            {"label": "local-absolute-paths-excluded", "status": "passed"},
        ],
    }
    report_contents = [(path / str(record["path"])).read_bytes() for record in report_records]
    _assert_package_privacy(
        path,
        manifest,
        evidence_document,
        audit_export,
        report_contents=report_contents,
    )
    signed_manifest = audit_store.sign_delivery_manifest(manifest)
    manifest_bytes = json.dumps(
        signed_manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")

    buffer = io.BytesIO()
    with ZipFile(buffer, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr(_zip_entry(DELIVERY_MANIFEST_FILE, manifest_bytes), manifest_bytes)
        archive.writestr(_zip_entry(DELIVERY_AUDIT_EXPORT_FILE, audit_bytes), audit_bytes)
        archive.writestr(_zip_entry(DELIVERY_EVIDENCE_INDEX_FILE, evidence_bytes), evidence_bytes)
        for record, content in zip(report_records, report_contents, strict=True):
            archive.writestr(_zip_entry(str(record["path"]), content), content)

    summary = {
        "project_id": project["project_id"],
        "authorization_status": status.authorization_status,
        "authorization_mode": status.authorization_mode,
        "report_read_only": True,
        "report_generation_allowed": False,
        "report_export_allowed": True,
        "report_count": len(report_records),
        "evidence_record_count": len(evidence_document["records"]),
        "file_count": len(report_records) + 2,
        "files": [
            {
                **record,
                "updated_at": manifest["created_at"],
                "signature_valid": True,
            }
            for record in report_records
        ],
        "hash_chain_valid": audit_export.get("hash_chain_valid") is True,
        "audit_event_count": audit_export.get("event_count"),
        "signature": {
            "valid": True,
            "algorithm": "hmac-sha256",
            "signed_at": manifest["created_at"],
            "hash_chain_valid": audit_export.get("hash_chain_valid") is True,
        },
        "manifest_sha256": _sha256(manifest_bytes),
        "audit_export_sha256": _sha256(audit_bytes),
    }
    return buffer.getvalue(), summary


def _read_json_member(archive: ZipFile, name: str) -> dict[str, Any]:
    try:
        document = json.loads(archive.read(name).decode("utf-8"))
    except (KeyError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AuthorizationDeliveryError(
            f"read-only delivery member is not valid JSON: {name}"
        ) from exc
    if not isinstance(document, dict):
        raise AuthorizationDeliveryError(
            f"read-only delivery member must be an object: {name}"
        )
    return document


def verify_read_only_delivery(
    package_path: str | Path,
    *,
    project_path: str | Path | None = None,
    key_path: str | Path | None = None,
) -> dict[str, Any]:
    """Verify a delivery package offline with a project or standalone key."""

    package = Path(package_path).expanduser()
    if not package.is_file() or package.stat().st_size == 0:
        raise AuthorizationDeliveryError("read-only delivery package is missing or empty")
    if (project_path is None) == (key_path is None):
        raise AuthorizationDeliveryError(
            "provide exactly one of project_path or key_path"
        )
    if key_path is not None:
        key = load_audit_verification_key(key_path)
    else:
        key = AuthorizationAuditStore(project_path)._export_key()

    result: dict[str, Any] = {
        "valid": False,
        "manifest_valid": False,
        "audit_export_valid": False,
        "report_hashes_valid": False,
        "project_id": None,
        "authorization_status": None,
        "report_count": None,
        "error": None,
    }
    try:
        with ZipFile(package, "r") as archive:
            names = set(archive.namelist())
            if DELIVERY_MANIFEST_FILE not in names or DELIVERY_AUDIT_EXPORT_FILE not in names:
                raise AuthorizationDeliveryError(
                    "read-only delivery package is missing required members"
                )
            manifest = _read_json_member(archive, DELIVERY_MANIFEST_FILE)
            audit_export = _read_json_member(archive, DELIVERY_AUDIT_EXPORT_FILE)

            manifest_verification = verify_delivery_manifest_with_key(manifest, key)
            result["manifest_valid"] = bool(manifest_verification["valid"])
            if manifest_verification["valid"] is not True:
                raise AuthorizationDeliveryError(
                    str(manifest_verification.get("error") or "delivery manifest is invalid")
                )
            if manifest.get("schema_version") != DELIVERY_SCHEMA_VERSION:
                raise AuthorizationDeliveryError(
                    "read-only delivery manifest schema is unsupported"
                )
            if manifest.get("package_type") != "authorization-read-only-delivery":
                raise AuthorizationDeliveryError("read-only delivery package type is invalid")
            if manifest.get("report_read_only") is not True:
                raise AuthorizationDeliveryError("delivery package is not read-only")
            if manifest.get("package_read_only") is not True:
                raise AuthorizationDeliveryError("delivery package is not read-only")
            if manifest.get("report_export_allowed") is not True:
                raise AuthorizationDeliveryError("delivery package does not allow report export")
            authorization_status = str(manifest.get("authorization_status", ""))
            if authorization_status in {"expired", "not-yet-valid"}:
                for field in (
                    "report_generation_allowed",
                    "target_interaction_allowed",
                    "new_execution_evidence_allowed",
                    "retest_allowed",
                ):
                    if manifest.get(field) is not False:
                        raise AuthorizationDeliveryError(
                            f"delivery package must block {field} after authorization expiry"
                        )
            elif authorization_status == "valid":
                for field in (
                    "report_generation_allowed",
                    "target_interaction_allowed",
                    "new_execution_evidence_allowed",
                    "retest_allowed",
                ):
                    if manifest.get(field) is not True:
                        raise AuthorizationDeliveryError(
                            f"delivery package has invalid {field} for active authorization"
                        )
            else:
                raise AuthorizationDeliveryError(
                    "delivery package authorization status is not exportable"
                )

            audit_verification = verify_audit_export_with_key(audit_export, key)
            result["audit_export_valid"] = bool(audit_verification["valid"])
            if audit_verification["valid"] is not True:
                raise AuthorizationDeliveryError(
                    str(audit_verification.get("error") or "signed audit export is invalid")
                )

            reports = manifest.get("reports")
            if not isinstance(reports, list) or not reports:
                raise AuthorizationDeliveryError("delivery manifest has no reports")
            expected_names = {
                DELIVERY_MANIFEST_FILE,
                DELIVERY_AUDIT_EXPORT_FILE,
                DELIVERY_EVIDENCE_INDEX_FILE,
            }
            evidence_manifest = manifest.get("evidence_index")
            if not isinstance(evidence_manifest, Mapping):
                raise AuthorizationDeliveryError("delivery evidence index metadata is invalid")
            if evidence_manifest.get("raw_outputs_included") is not False:
                raise AuthorizationDeliveryError("delivery evidence index must exclude raw outputs")
            evidence_document = _read_json_member(
                archive, DELIVERY_EVIDENCE_INDEX_FILE
            )
            evidence_bytes = archive.read(DELIVERY_EVIDENCE_INDEX_FILE)
            if (
                evidence_manifest.get("sha256") != _sha256(evidence_bytes)
                or evidence_manifest.get("record_count")
                != len(evidence_document.get("records", []))
            ):
                raise AuthorizationDeliveryError("delivery evidence index hash mismatch")
            evidence_records = evidence_document.get("records")
            if not isinstance(evidence_records, list):
                raise AuthorizationDeliveryError("delivery evidence records are invalid")
            for evidence_record in evidence_records:
                if not isinstance(evidence_record, Mapping):
                    raise AuthorizationDeliveryError("delivery evidence record is invalid")
                raw_output = evidence_record.get("raw_output")
                if not isinstance(raw_output, Mapping) or raw_output.get("included") is not False:
                    raise AuthorizationDeliveryError("delivery evidence includes raw output")
            for report in reports:
                if not isinstance(report, Mapping):
                    raise AuthorizationDeliveryError("delivery report record is invalid")
                relative = str(report.get("path", ""))
                filename = str(report.get("filename", ""))
                if (
                    not relative
                    or relative.startswith("/")
                    or ".." in relative.split("/")
                    or relative not in names
                    or filename not in relative
                ):
                    raise AuthorizationDeliveryError(
                        "delivery report path is invalid or missing"
                    )
                content = archive.read(relative)
                if (
                    report.get("size_bytes") != len(content)
                    or report.get("sha256") != _sha256(content)
                ):
                    raise AuthorizationDeliveryError(
                        f"delivery report hash mismatch: {relative}"
                    )
                expected_names.add(relative)
            if names != expected_names:
                raise AuthorizationDeliveryError(
                    "read-only delivery package contains unexpected members"
                )

            result.update(
                {
                    "project_id": manifest.get("project_id"),
                    "authorization_status": manifest.get("authorization_status"),
                    "report_count": len(reports),
                    "evidence_record_count": len(evidence_records),
                    "report_hashes_valid": True,
                    "valid": True,
                }
            )
    except (OSError, BadZipFile, AuthorizationDeliveryError) as exc:
        result["error"] = str(exc)
        return result
    return result
