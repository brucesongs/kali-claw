"""Evidence schema implementation and project-local evidence store."""

from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .project import load_project, utc_now, write_json
from .schemas import HIGH_RISK_STAGES, SCHEMA_VERSION, validate_evidence_document


class EvidenceError(ValueError):
    """Raised when an evidence record violates the artifact contract."""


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

    def _load_index(self) -> dict[str, Any]:
        if not self.index_path.exists():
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
        if document.get("project_id") != self.project["project_id"]:
            raise EvidenceError("evidence index project_id does not match project.json")
        return document

    def _save_index(self, document: dict[str, Any]) -> None:
        write_json(self.index_path, document)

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
    ) -> dict[str, Any]:
        started = _parse_utc(started_at, "started_at", utc_now())
        ended = _parse_utc(ended_at, "ended_at", utc_now())
        if datetime.fromisoformat(ended.replace("Z", "+00:00")) < datetime.fromisoformat(
            started.replace("Z", "+00:00")
        ):
            raise EvidenceError("ended_at must not be earlier than started_at")

        source = Path(raw_output_file).expanduser()
        if not source.is_file() or source.stat().st_size == 0:
            raise EvidenceError(f"raw output file is missing or empty: {source}")

        authorized_targets = {str(item) for item in self.project["target"]["assets"]}
        if target.strip() not in authorized_targets:
            raise EvidenceError(f"target is outside the authorized scope: {target}")

        if stage in HIGH_RISK_STAGES and (human_approval is None or not human_approval.strip()):
            raise EvidenceError("human_approval is required for exploitation and post-exploitation evidence")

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
            "hash": file_sha256(destination),
        }
        validate_evidence_document(record)
        index["records"].append(record)
        self._save_index(index)
        return record
