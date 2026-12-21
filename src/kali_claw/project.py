"""Project initialization for the kali-claw full-cycle workbench."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .schemas import SCHEMA_VERSION, TARGET_TYPES, validate_project_document
from .scope import ScopeError, validate_scope_entries
from .authorization_audit import AuthorizationAuditStore


PROJECT_DIRECTORIES = (
    "assets",
    "authorization",
    "recon",
    "threat-model",
    "vulnerabilities",
    "verification",
    "exploitation",
    "post-exploitation",
    "evidence/tool-runs",
    "report/technical-findings",
    "djcp",
    "retest",
)


class ProjectError(ValueError):
    """Raised when a project cannot be initialized or loaded."""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_datetime(value: str, field: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ProjectError(f"{field} must be ISO-8601 datetime") from exc
    if parsed.tzinfo is None:
        raise ProjectError(f"{field} must include a timezone")
    return parsed


def slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.strip().lower()).strip("-")
    if not slug:
        raise ProjectError("project name cannot be converted to a safe directory name")
    return slug


def write_json(path: Path, document: dict[str, Any]) -> None:
    path.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def write_text(path: Path, content: str) -> None:
    path.write_text(content.rstrip() + "\n", encoding="utf-8")


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


def load_scope(scope_values: list[str], scope_file: str | None) -> list[str]:
    values = [value.strip() for value in scope_values if value.strip()]
    if scope_file:
        path = Path(scope_file)
        if not path.is_file():
            raise ProjectError(f"scope file not found: {scope_file}")
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ProjectError(f"scope file is not valid JSON: {scope_file}") from exc
        if isinstance(document, list):
            file_values = document
        elif isinstance(document, dict) and isinstance(document.get("scope"), list):
            file_values = document["scope"]
        else:
            raise ProjectError("scope file must contain a JSON array or an object with a scope array")
        if not all(isinstance(value, str) for value in file_values):
            raise ProjectError("every scope entry must be a string")
        values.extend(value.strip() for value in file_values if value.strip())

    try:
        return validate_scope_entries(values)
    except ScopeError as exc:
        raise ProjectError(str(exc)) from exc


def render_scope_md(
    name: str,
    client: str,
    target_type: str,
    scope: list[str],
    prohibited_actions: list[str],
) -> str:
    scope_lines = "\n".join(f"- `{item}`" for item in scope)
    prohibited = "\n".join(f"- {item}" for item in prohibited_actions) or "- None declared"
    return f"""# Test Scope — {name}

| Field | Value |
|---|---|
| Client | {client} |
| Target type | `{target_type}` |
| International methodology | PTES |
| Domestic framework | DJCP / 等级保护测评 |

## Authorized Scope

{scope_lines}

## Prohibited Actions

{prohibited}

> Scope changes require a new written authorization record and a project status review.
"""


def render_authorization_md(
    name: str,
    authorization_file: Path,
    authorization_hash: str,
    authorization_mode: str,
    start_time: str,
    end_time: str,
    emergency_contact: str,
    prohibited_actions: list[str],
) -> str:
    prohibited = "\n".join(f"- {item}" for item in prohibited_actions) or "- None declared"
    return f"""# Authorization Record — {name}

| Field | Value |
|---|---|
| Authorization document | `{authorization_file}` |
| Authorization SHA-256 | `{authorization_hash}` |
| Authorization mode | `{authorization_mode}` |
| Window start | {start_time} |
| Window end | {end_time} |
| Emergency contact | {emergency_contact} |

## Prohibited Actions

{prohibited}

## Execution Rule

Stages after `project-scope` must not execute unless the authorization document exists and its SHA-256 matches this record. Exploitation and post-exploitation stages additionally require explicit human approval in the evidence record.
"""


def render_initial_status_md(project_id: str, current_stage: str) -> str:
    return f"""# Project Status — {project_id}

| Field | Value |
|---|---|
| Current stage | `{current_stage}` |
| Completed stages | `project-scope` |
| Blocked | No |
| Evidence records | 0 |
| Findings | 0 |
| Report ready | No |

## Next Action

Run the information collection stage and generate `recon/recon-report.md` plus `assets/asset-inventory.json`.
"""


def init_project(
    *,
    name: str,
    client: str,
    output: str,
    target_type: str,
    scope_values: list[str],
    scope_file: str | None,
    authorization_file: str,
    authorization_mode: str = "external",
    start_time: str,
    end_time: str,
    emergency_contact: str,
    prohibited_actions: list[str],
) -> Path:
    """Create a self-contained project workspace and initial status files."""
    if not name.strip():
        raise ProjectError("project name is required")
    if not client.strip():
        raise ProjectError("client is required")
    if target_type not in TARGET_TYPES:
        raise ProjectError(f"target type must be one of: {', '.join(sorted(TARGET_TYPES))}")
    if not emergency_contact.strip():
        raise ProjectError("emergency contact is required")

    scope = load_scope(scope_values, scope_file)
    authorization = Path(authorization_file).expanduser()
    if not authorization.is_file() or authorization.stat().st_size == 0:
        raise ProjectError(f"authorization file is missing or empty: {authorization}")
    authorization_hash = file_sha256(authorization)

    start_dt = parse_datetime(start_time, "start_time")
    end_dt = parse_datetime(end_time, "end_time")
    if end_dt <= start_dt:
        raise ProjectError("end_time must be later than start_time")

    prohibited = list(dict.fromkeys(item.strip() for item in prohibited_actions if item.strip()))
    if not prohibited:
        prohibited = ["Destructive or persistent changes without explicit written approval"]

    slug = slugify(name)
    output_path = Path(output).expanduser()
    if output_path.exists():
        if not output_path.is_dir():
            raise ProjectError(f"output path is not a directory: {output_path}")
        if any(output_path.iterdir()):
            raise ProjectError(f"output directory is not empty: {output_path}")
    else:
        output_path.mkdir(parents=True)

    for directory in PROJECT_DIRECTORIES:
        (output_path / directory).mkdir(parents=True, exist_ok=True)

    created_at = utc_now()
    project_id = f"{slug}-{created_at[:10].replace('-', '')}"
    project_document = {
        "schema_version": SCHEMA_VERSION,
        "project_id": project_id,
        "name": name.strip(),
        "client": client.strip(),
        "created_at": created_at,
        "updated_at": created_at,
        "methodology": {
            "international": "PTES",
            "domestic": "DJCP",
        },
        "authorization": {
            "document": str(authorization.resolve()),
            "sha256": authorization_hash,
            "mode": authorization_mode,
            "start_time": start_time,
            "end_time": end_time,
            "prohibited_actions": prohibited,
            "emergency_contact": emergency_contact.strip(),
            "status": "recorded",
        },
        "target": {
            "type": target_type,
            "assets": scope,
        },
    }
    validate_project_document(project_document)

    status_document = {
        "schema_version": SCHEMA_VERSION,
        "project_id": project_id,
        "current_stage": "recon",
        "completed_stages": ["project-scope"],
        "blocked": False,
        "blocked_reason": None,
        "human_approval_required": False,
        "findings": [],
        "evidence_count": 0,
        "report_ready": False,
        "updated_at": created_at,
    }
    current_time = datetime.now(timezone.utc)
    if current_time < start_dt:
        created_authorization_status = "not-yet-valid"
        created_expiry_warning = None
        created_remaining_seconds = None
    elif current_time >= end_dt:
        created_authorization_status = "expired"
        created_expiry_warning = None
        created_remaining_seconds = None
    else:
        created_authorization_status = "valid"
        created_remaining_seconds = max(
            0, int((end_dt - current_time).total_seconds())
        )
        created_expiry_warning = (
            "expiring-soon" if created_remaining_seconds <= 3600 else None
        )

    write_json(output_path / "project.json", project_document)
    write_text(
        output_path / "scope.md",
        render_scope_md(name.strip(), client.strip(), target_type, scope, prohibited),
    )
    write_text(
        output_path / "authorization.md",
        render_authorization_md(
            name.strip(),
            authorization.resolve(),
            authorization_hash,
            authorization_mode,
            start_time,
            end_time,
            emergency_contact.strip(),
            prohibited,
        ),
    )
    write_json(output_path / "status.json", status_document)
    write_text(output_path / "status.md", render_initial_status_md(project_id, "recon"))
    (output_path / "authorization").chmod(0o700)
    AuthorizationAuditStore(output_path).append(
        event="project-created",
        authorization_status=created_authorization_status,
        authorization_mode=authorization_mode,
        authorization_reason="authorization record created",
        authorization_expiry_warning=created_expiry_warning,
        window_start=start_time,
        window_end=end_time,
        remaining_seconds=created_remaining_seconds,
        source="project-init",
    )

    return output_path


def load_project(project_path: str | Path) -> dict[str, Any]:
    path = Path(project_path).expanduser()
    project_file = path / "project.json"
    if not project_file.is_file():
        raise ProjectError(f"project.json not found in {path}")
    try:
        document = json.loads(project_file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ProjectError(f"project.json is not valid JSON: {project_file}") from exc
    authorization = document.get("authorization")
    if isinstance(authorization, dict) and "mode" not in authorization:
        authorization["mode"] = "external"
    validate_project_document(document)
    return document


def remove_empty_project(path: Path) -> None:
    """Remove a newly-created directory only when init fails before writing files."""
    if path.is_dir() and not any(path.iterdir()):
        shutil.rmtree(path)
