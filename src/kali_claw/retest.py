"""Remediation retest runner for evidence-bound findings."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import __version__
from .evidence import EvidenceStore
from .findings import FindingRegistry
from .project import load_project, write_json, write_text
from .schemas import SCHEMA_VERSION
from .state import (
    ProjectStatusSnapshot,
    authorization_state,
    build_status,
    refresh_status,
)


class RetestError(ValueError):
    """Raised when a retest violates workflow or evidence rules."""


RETEST_VERDICTS = {"remediated", "still-vulnerable", "not-verified"}


@dataclass(frozen=True)
class RetestResult:
    retest_id: str
    finding_id: str
    verdict: str
    evidence_id: str
    result_path: Path
    stage_complete: bool
    project_status: ProjectStatusSnapshot


def _load_index(path: Path, project_id: str) -> dict[str, Any]:
    index_path = path / "retest" / "retest-index.json"
    if not index_path.exists():
        return {
            "schema_version": SCHEMA_VERSION,
            "project_id": project_id,
            "retests": [],
        }
    try:
        document = json.loads(index_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RetestError(f"retest index is not valid JSON: {index_path}") from exc
    if not isinstance(document, dict) or not isinstance(document.get("retests"), list):
        raise RetestError("retest index must be an object with a retests array")
    if document.get("project_id") != project_id:
        raise RetestError("retest index project_id does not match project.json")
    return document


def _next_retest_id(retests: list[dict[str, Any]]) -> str:
    numbers = []
    for record in retests:
        value = str(record.get("retest_id", ""))
        if value.startswith("RT-"):
            try:
                numbers.append(int(value[3:]))
            except ValueError:
                continue
    return f"RT-{max(numbers, default=0) + 1:04d}"


def _render_result(project_id: str, retests: list[dict[str, Any]]) -> str:
    rows = (
        "\n".join(
            f"| {record['retest_id']} | {record['finding_id']} | {record['verdict']} | "
            f"{record['evidence_id']} | {record['executed_at']} |"
            for record in retests
        )
        or "| — | — | — | — | — |"
    )
    return f"""# Remediation Retest Results — {project_id}

| Retest | Finding | Verdict | Evidence | Executed |
|---|---|---|---|---|
{rows}

> Verdicts are evidence-bound. `not-verified` does not mean the finding was fixed.
"""


def run_retest(
    *,
    project_path: str | Path,
    finding_id: str,
    verdict: str,
    result_summary: str,
    raw_output_file: str | Path,
    operator: str = "kali-claw",
) -> RetestResult:
    """Add retest evidence, update a finding, and complete the retest stage."""
    path = Path(project_path).expanduser()
    project = load_project(path)
    status = build_status(path)
    auth_status, auth_reason = authorization_state(project, path)
    if auth_status != "valid":
        raise RetestError(f"project is blocked by authorization: {auth_reason}")
    if status.current_stage not in {"remediation-retest", None}:
        raise RetestError(
            f"retest requires current stage remediation-retest; current stage is {status.current_stage}"
        )
    if verdict not in RETEST_VERDICTS:
        raise RetestError(
            f"verdict must be one of: {', '.join(sorted(RETEST_VERDICTS))}"
        )
    if not result_summary.strip():
        raise RetestError("result summary is required")

    registry = FindingRegistry(path)
    finding = registry.get_finding(finding_id)
    if finding.get("status") in {"false-positive", "rejected"}:
        raise RetestError(f"finding is closed as {finding['status']}: {finding_id}")

    judgement = {
        "remediated": "not-confirmed",
        "still-vulnerable": "vulnerability-confirmed",
        "not-verified": "failure",
    }[verdict]
    evidence = EvidenceStore(path).add_record(
        stage="remediation-retest",
        skill="verification-loop",
        tool="retest",
        tool_version=__version__,
        target=str(finding["asset"]),
        command=f"retest finding:{finding_id}",
        raw_output_file=raw_output_file,
        result_summary=result_summary,
        judgement=judgement,
        operator=operator,
    )

    index = _load_index(path, str(project["project_id"]))
    retest_id = _next_retest_id(index["retests"])
    executed_at = evidence["ended_at"]
    record = {
        "retest_id": retest_id,
        "finding_id": finding_id,
        "verdict": verdict,
        "evidence_id": evidence["evidence_id"],
        "result_summary": result_summary.strip(),
        "executed_at": executed_at,
    }
    index["retests"].append(record)

    finding["retests"] = finding.get("retests", [])
    finding["retests"].append(retest_id)
    finding["verification"] = {
        "module": "retest",
        "verdict": verdict,
        "evidence_id": evidence["evidence_id"],
        "retested_at": executed_at,
    }
    if verdict == "remediated":
        finding["status"] = "remediated"
    elif verdict == "still-vulnerable":
        finding["status"] = "verified"
    finding["updated_at"] = executed_at
    registry.save()

    retest_dir = path / "retest"
    retest_dir.mkdir(parents=True, exist_ok=True)
    write_json(retest_dir / "retest-index.json", index)
    result_path = retest_dir / "retest-result.md"
    write_text(
        result_path, _render_result(str(project["project_id"]), index["retests"])
    )

    after = refresh_status(path)
    return RetestResult(
        retest_id=retest_id,
        finding_id=finding_id,
        verdict=verdict,
        evidence_id=str(evidence["evidence_id"]),
        result_path=result_path,
        stage_complete=after.current_stage is None,
        project_status=after,
    )


def list_retests(project_path: str | Path) -> list[dict[str, Any]]:
    """Return the append-only remediation retest records for one project."""

    path = Path(project_path).expanduser()
    project = load_project(path)
    document = _load_index(path, str(project["project_id"]))
    return list(document["retests"])
