"""Evidence schema implementation and project-local evidence store."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .project import load_project, utc_now, write_json
from .scope import is_target_in_scope
from .assets import AssetGraph
from .schemas import HIGH_RISK_STAGES, SCHEMA_VERSION, STAGE_REQUIREMENTS, validate_evidence_document
from .state import authorization_state
from .untrusted import UntrustedBoundary, UntrustedBoundaryError

from . import __version__


class EvidenceError(ValueError):
    """Raised when an evidence record violates the artifact contract."""


def _project_relative_path(project_path: Path, value: str | Path, field: str) -> str:
    relative = Path(value).as_posix()
    if Path(value).is_absolute() or ".." in relative.split("/"):
        raise EvidenceError(f"{field} must be a project-relative path: {value}")
    candidate = project_path / relative
    try:
        candidate.resolve().relative_to(project_path.resolve())
    except ValueError as exc:
        raise EvidenceError(f"{field} must stay inside the project directory: {value}") from exc
    return relative


def _parse_utc(value: str | None, field: str, default: str | None = None) -> str:
    if value is None:
        if default is None:
            raise EvidenceError(f"{field} is required")
        return default
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise EvidenceError(f"{field} must be ISO-8601 datetime") from exc
    if parsed.tzinfo is None:
        raise EvidenceError(f"{field} must include a timezone")
    return parsed.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


class EvidenceStore:
    """Append-only evidence store rooted at `<project>/evidence/`."""

    def __init__(self, project_path: str | Path):
        self.project_path = Path(project_path).expanduser()
        self.project = load_project(self.project_path)
        self.evidence_dir = self.project_path / "evidence"
        self.index_path = self.evidence_dir / "evidence-index.json"
        self.records_dir = self.evidence_dir / "tool-runs"
        self.records_dir.mkdir(parents=True, exist_ok=True)

    def _load_index(self, *, required: bool = False) -> dict[str, Any]:
        if not self.index_path.exists():
            if required:
                raise EvidenceError(
                    "evidence index is missing: evidence/evidence-index.json"
                )
            return {
                "schema_version": SCHEMA_VERSION,
                "project_id": self.project["project_id"],
                "records": [],
            }
        try:
            document = json.loads(self.index_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise EvidenceError(f"evidence index is not valid JSON: {self.index_path}") from exc
        if not isinstance(document, dict) or not isinstance(document.get("records"), list):
            raise EvidenceError("evidence index must be an object with a records array")
        if document.get("schema_version") != SCHEMA_VERSION:
            raise EvidenceError("evidence index has an unsupported schema_version")
        if document.get("project_id") != self.project["project_id"]:
            raise EvidenceError("evidence index project_id does not match project.json")
        if not all(isinstance(record, dict) for record in document["records"]):
            raise EvidenceError("every evidence index record must be an object")
        return document

    def _save_index(self, document: dict[str, Any]) -> None:
        file_descriptor, temporary_name = tempfile.mkstemp(
            dir=self.evidence_dir,
            prefix=".evidence-index.",
            suffix=".tmp",
        )
        os.close(file_descriptor)
        temporary_path = Path(temporary_name)
        try:
            write_json(temporary_path, document)
            os.replace(temporary_path, self.index_path)
        finally:
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass

    def _next_evidence_id(self, records: list[dict[str, Any]]) -> str:
        numbers = []
        for record in records:
            value = str(record.get("evidence_id", ""))
            if value.startswith("EV-"):
                try:
                    numbers.append(int(value[3:]))
                except ValueError:
                    continue
        return f"EV-{max(numbers, default=0) + 1:04d}"

    def add_record(
        self,
        *,
        stage: str,
        skill: str,
        tool: str,
        tool_version: str,
        target: str,
        command: str,
        raw_output_file: str | Path,
        result_summary: str,
        judgement: str,
        operator: str = "kali-claw",
        started_at: str | None = None,
        ended_at: str | None = None,
        human_approval: str | None = None,
        asset_id: str | None = None,
    ) -> dict[str, Any]:
        auth_status, auth_reason = authorization_state(self.project, self.project_path)
        if auth_status != "valid":
            raise EvidenceError(f"project is blocked by authorization: {auth_reason}")

        started = _parse_utc(started_at, "started_at", utc_now())
        ended = _parse_utc(ended_at, "ended_at", utc_now())
        if datetime.fromisoformat(ended.replace("Z", "+00:00")) < datetime.fromisoformat(
            started.replace("Z", "+00:00")
        ):
            raise EvidenceError("ended_at must not be earlier than started_at")

        source = Path(raw_output_file).expanduser()
        if not source.is_file() or source.stat().st_size == 0:
            raise EvidenceError(f"raw output file is missing or empty: {source}")

        if not is_target_in_scope(target, self.project["target"]["assets"]):
            raise EvidenceError(f"target is outside the authorized scope: {target}")

        if stage in HIGH_RISK_STAGES and (human_approval is None or not human_approval.strip()):
            raise EvidenceError("human_approval is required for exploitation and post-exploitation evidence")

        resolved_asset_id = self._resolve_asset_id(asset_id)

        index = self._load_index()
        evidence_id = self._next_evidence_id(index["records"])
        destination = self.records_dir / f"{evidence_id}-output.txt"
        if destination.exists():
            raise EvidenceError(f"evidence output already exists: {destination}")
        shutil.copyfile(source, destination)

        record = {
            "evidence_id": evidence_id,
            "stage": stage,
            "skill": skill.strip(),
            "tool": tool.strip(),
            "tool_version": tool_version.strip(),
            "started_at": started,
            "ended_at": ended,
            "target": target.strip(),
            "command": command.strip(),
            "raw_output_path": str(destination.relative_to(self.project_path)),
            "result_summary": result_summary.strip(),
            "judgement": judgement,
            "operator": operator.strip() or "kali-claw",
            "human_approval": human_approval.strip() if human_approval else None,
            "asset_id": resolved_asset_id,
            "hash": file_sha256(destination),
        }
        validate_evidence_document(record)
        index["records"].append(record)
        self._save_index(index)
        return record

    def _resolve_asset_id(self, asset_id: str | None) -> str | None:
        """Return a validated asset-graph id, or None when no anchor was given."""

        if asset_id is None:
            return None
        candidate = asset_id.strip()
        if not candidate:
            raise EvidenceError("asset_id cannot be empty")
        if not AssetGraph(self.project_path).has_asset(candidate):
            raise EvidenceError(
                f"asset not found in the asset graph: {candidate}; "
                "import observations with `asset add` first"
            )
        return candidate

    def show(self, evidence_id: str, *, boundary_nonce: str | None = None) -> dict[str, Any]:
        """Return one record with its raw output framed as untrusted data.

        The stored file is never modified: the hash is recomputed and compared
        with the index before the content is framed, so a tampered or truncated
        raw output is refused instead of being handed to an agent.
        """

        identifier = evidence_id.strip()
        if not identifier:
            raise EvidenceError("evidence id is required")
        if boundary_nonce is not None:
            try:
                boundary = UntrustedBoundary(boundary_nonce)
            except UntrustedBoundaryError as exc:
                raise EvidenceError(
                    "boundary nonce is invalid: it must be 32 lowercase hex characters "
                    "from new_nonce()"
                ) from exc
        else:
            boundary = UntrustedBoundary.new()

        index = self._load_index(required=True)
        record = next(
            (
                item
                for item in index["records"]
                if str(item.get("evidence_id")) == identifier
            ),
            None,
        )
        if record is None:
            raise EvidenceError(f"evidence record not found: {identifier}")
        raw_relative = record.get("raw_output_path")
        if not isinstance(raw_relative, str) or not raw_relative.strip():
            raise EvidenceError(f"raw output path is missing for {identifier}")
        raw_path = self.project_path / raw_relative
        try:
            raw_path.resolve().relative_to(self.project_path.resolve())
        except ValueError as exc:
            raise EvidenceError(
                f"raw output path must stay inside the project directory: {raw_relative}"
            ) from exc
        if not raw_path.is_file():
            raise EvidenceError(f"raw output file is missing: {raw_relative}")
        try:
            digest = file_sha256(raw_path)
        except OSError as exc:
            raise EvidenceError(f"raw output file cannot be read: {raw_relative}") from exc
        if digest != str(record.get("hash")):
            raise EvidenceError(
                f"raw output hash mismatch for {identifier}: "
                f"index records {record.get('hash')}, file computes {digest}"
            )
        boundary = UntrustedBoundary.new()
        framed = boundary.wrap(
            raw_path.read_text(encoding="utf-8", errors="replace"),
            source=f"evidence {identifier}",
        )
        return {
            "record": record,
            "framed_output": framed,
            "integrity": "verified",
            "boundary_nonce": boundary.nonce,
        }

    def add_artifact_record(
        self,
        *,
        stage: str,
        artifact_path: str | Path,
        sha256: str,
        size_bytes: int,
        human_approval: str | None = None,
        operator: str = "external-agent",
        started_at: str | None = None,
        ended_at: str | None = None,
        expected_current_stage: str | None = None,
    ) -> dict[str, Any]:
        """Append an evidence record that binds a brokered stage artifact."""
        auth_status, auth_reason = authorization_state(self.project, self.project_path)
        if auth_status != "valid":
            raise EvidenceError(f"project is blocked by authorization: {auth_reason}")

        if stage not in STAGE_REQUIREMENTS:
            raise EvidenceError(f"unknown workflow stage: {stage}")
        if stage in {"project-scope", "evidence-reporting"}:
            raise EvidenceError(f"stage artifacts are generated by the workbench: {stage}")
        if stage in HIGH_RISK_STAGES and (human_approval is None or not human_approval.strip()):
            raise EvidenceError("human_approval is required for exploitation and post-exploitation evidence")

        relative_path = _project_relative_path(self.project_path, artifact_path, "artifact_path")
        if relative_path not in STAGE_REQUIREMENTS[stage]:
            raise EvidenceError(
                f"artifact path is not a required artifact for stage {stage}: {relative_path}"
            )
        if expected_current_stage is not None and expected_current_stage != stage:
            raise EvidenceError(
                f"stage out of order: requested {stage}, current stage is {expected_current_stage}"
            )
        artifact_file = self.project_path / relative_path
        if not artifact_file.is_file() or artifact_file.stat().st_size == 0:
            raise EvidenceError(f"artifact is missing or empty: {artifact_file}")

        actual_hash = file_sha256(artifact_file)
        actual_size = artifact_file.stat().st_size
        if sha256 != actual_hash:
            raise EvidenceError("artifact hash does not match the written artifact")
        if size_bytes != actual_size:
            raise EvidenceError("artifact size does not match the written artifact")

        index = self._load_index()
        for record in index["records"]:
            if not isinstance(record, dict):
                continue
            existing_artifact = record.get("artifact")
            existing_path = (
                existing_artifact.get("path")
                if isinstance(existing_artifact, dict)
                else record.get("artifact_path")
            )
            if existing_path == relative_path:
                raise EvidenceError(f"artifact is already linked to evidence: {relative_path}")

        now = utc_now()
        started = _parse_utc(started_at, "started_at", now)
        ended = _parse_utc(ended_at, "ended_at", now)
        evidence_id = self._next_evidence_id(index["records"])
        record = {
            "evidence_id": evidence_id,
            "stage": stage,
            "skill": "external-agent",
            "tool": "artifact-broker",
            "tool_version": __version__,
            "started_at": started,
            "ended_at": ended,
            "target": f"project:{self.project['project_id']}",
            "command": f"artifact submit --stage {stage} --destination {relative_path}",
            "raw_output_path": relative_path,
            "result_summary": f"Brokered required stage artifact: {relative_path}",
            "judgement": "informational",
            "operator": operator.strip() or "external-agent",
            "human_approval": human_approval.strip() if human_approval else None,
            "hash": actual_hash,
            "source": "artifact-submit",
            "artifact": {
                "path": relative_path,
                "sha256": actual_hash,
                "size_bytes": actual_size,
            },
        }
        validate_evidence_document(record)
        index["records"].append(record)
        self._save_index(index)
        return record
