"""Artifact-driven project state machine."""

from __future__ import annotations

import json
import hashlib
from datetime import datetime, timezone
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .project import load_project, parse_datetime, utc_now, write_json, write_text
from .schemas import HIGH_RISK_STAGES, SCHEMA_VERSION, STAGE_REQUIREMENTS


@dataclass(frozen=True)
class ArtifactState:
    stage: str
    path: str
    exists: bool


@dataclass(frozen=True)
class ProjectStatusSnapshot:
    project_id: str
    name: str
    current_stage: str | None
    completed_stages: list[str]
    authorization_status: str
    authorization_mode: str
    authorization_reason: str | None
    blocked: bool
    blocked_reason: str | None
    human_approval_required: bool
    missing_artifacts: list[ArtifactState]
    evidence_count: int
    finding_count: int
    report_ready: bool
    next_action: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "project_id": self.project_id,
            "name": self.name,
            "current_stage": self.current_stage,
            "completed_stages": self.completed_stages,
            "authorization_status": self.authorization_status,
            "authorization_mode": self.authorization_mode,
            "authorization_reason": self.authorization_reason,
            "blocked": self.blocked,
            "blocked_reason": self.blocked_reason,
            "human_approval_required": self.human_approval_required,
            "missing_artifacts": [
                {"stage": item.stage, "path": item.path, "exists": item.exists}
                for item in self.missing_artifacts
            ],
            "evidence_count": self.evidence_count,
            "finding_count": self.finding_count,
            "report_ready": self.report_ready,
            "next_action": self.next_action,
            "updated_at": self.updated_at,
        }


def _read_json(path: Path) -> Any:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None


def _file_exists_non_empty(path: Path) -> bool:
    return path.is_file() and path.stat().st_size > 0


def authorization_state(project: dict[str, Any], project_path: Path) -> tuple[str, str | None]:
    record = project["authorization"]
    try:
        start_time = parse_datetime(str(record["start_time"]), "authorization.start_time")
        end_time = parse_datetime(str(record["end_time"]), "authorization.end_time")
    except ValueError as exc:
        return "invalid-window", str(exc)
    if end_time <= start_time:
        return "invalid-window", "authorization end_time must be later than start_time"

    authorization_file = Path(str(record["document"])).expanduser()
    if not authorization_file.is_file():
        return "missing", f"authorization document not found: {authorization_file}"
    if not _file_exists_non_empty(authorization_file):
        return "invalid", "authorization document is empty"

    digest = hashlib.sha256(authorization_file.read_bytes()).hexdigest()
    expected = str(record["sha256"]).removeprefix("sha256:")
    if digest != expected:
        return "hash-mismatch", "authorization document hash differs from project.json"
    now = datetime.now(timezone.utc)
    if now < start_time:
        return "not-yet-valid", "authorization window has not started"
    if now >= end_time:
        return "expired", "authorization window has ended"
    return "valid", None


def artifacts_for_stage(project_path: Path, stage: str) -> list[ArtifactState]:
    return [
        ArtifactState(stage=stage, path=path, exists=_file_exists_non_empty(project_path / path))
        for path in STAGE_REQUIREMENTS[stage]
    ]


def _evidence_count(project_path: Path) -> int:
    document = _read_json(project_path / "evidence" / "evidence-index.json")
    if isinstance(document, dict) and isinstance(document.get("records"), list):
        return len(document["records"])
    return 0


def _finding_count(project_path: Path) -> int:
    document = _read_json(project_path / "vulnerabilities" / "finding-registry.json")
    if isinstance(document, dict):
        findings = document.get("findings")
        if isinstance(findings, list):
            return len(findings)
    return 0


def build_status(project_path: str | Path) -> ProjectStatusSnapshot:
    path = Path(project_path).expanduser()
    project = load_project(path)
    auth_status, auth_reason = authorization_state(project, path)
    authorization_mode = str(project["authorization"].get("mode", "external"))

    completed: list[str] = []
    current_stage: str | None = None
    missing_artifacts: list[ArtifactState] = []
    for stage in STAGE_REQUIREMENTS:
        artifacts = artifacts_for_stage(path, stage)
        if all(item.exists for item in artifacts):
            completed.append(stage)
            continue
        current_stage = stage
        missing_artifacts = [item for item in artifacts if not item.exists]
        break

    blocked = auth_status != "valid"
    blocked_reason = auth_reason if blocked else None
    human_approval_required = current_stage in HIGH_RISK_STAGES
    report_ready = _file_exists_non_empty(path / "report" / "final-report.md")
    evidence_count = _evidence_count(path)
    finding_count = _finding_count(path)

    if blocked:
        if auth_status == "not-yet-valid":
            next_action = "Wait until the authorization window starts."
        elif auth_status == "expired":
            next_action = "Obtain a new authorization record before continuing."
        else:
            next_action = "Restore the authorization document or update the authorized project record."
    elif current_stage is None:
        next_action = "All required stage artifacts exist. Review the final report and record retest results."
    else:
        required = ", ".join(f"`{item.path}`" for item in missing_artifacts)
        next_action = f"Generate the required artifacts for `{current_stage}`: {required}."
        if human_approval_required:
            next_action += " Human approval is required before execution."

    return ProjectStatusSnapshot(
        project_id=str(project["project_id"]),
        name=str(project["name"]),
        current_stage=current_stage,
        completed_stages=completed,
        authorization_status=auth_status,
        authorization_mode=authorization_mode,
        authorization_reason=auth_reason,
        blocked=blocked,
        blocked_reason=blocked_reason,
        human_approval_required=human_approval_required,
        missing_artifacts=missing_artifacts,
        evidence_count=evidence_count,
        finding_count=finding_count,
        report_ready=report_ready,
        next_action=next_action,
        updated_at=utc_now(),
    )


def render_status_markdown(snapshot: ProjectStatusSnapshot) -> str:
    completed = ", ".join(f"`{stage}`" for stage in snapshot.completed_stages) or "None"
    missing = "\n".join(
        f"- `{item.path}`" for item in snapshot.missing_artifacts
    ) or "- None"
    return f"""# Project Status — {snapshot.project_id}

| Field | Value |
|---|---|
| Project | {snapshot.name} |
| Current stage | `{snapshot.current_stage or 'complete'}` |
| Completed stages | {completed} |
| Authorization | `{snapshot.authorization_status}` |
| Blocked | {'Yes' if snapshot.blocked else 'No'} |
| Human approval required | {'Yes' if snapshot.human_approval_required else 'No'} |
| Evidence records | {snapshot.evidence_count} |
| Findings | {snapshot.finding_count} |
| Report ready | {'Yes' if snapshot.report_ready else 'No'} |

## Missing Artifacts

{missing}

## Next Action

{snapshot.next_action}
"""


def refresh_status(project_path: str | Path) -> ProjectStatusSnapshot:
    path = Path(project_path).expanduser()
    snapshot = build_status(path)
    write_json(path / "status.json", snapshot.to_dict())
    write_text(path / "status.md", render_status_markdown(snapshot))
    return snapshot


def load_status(project_path: str | Path) -> ProjectStatusSnapshot:
    return build_status(project_path)
