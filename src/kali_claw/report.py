"""Standard report generator for a kali-claw project."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .agent_evidence import generate_agent_evidence_markdown, is_agent_evidence_record
from .assets import AssetError, coverage_for_project
from .project import load_project, write_text
from .schemas import validate_evidence_document
from .state import authorization_state, build_status


class ReportError(ValueError):
    """Raised when report generation prerequisites are missing."""


@dataclass(frozen=True)
class GeneratedReport:
    project_path: Path
    final_report: Path
    executive_summary: Path
    findings_summary: Path
    evidence_index: Path
    artifact_trail: Path
    remediation_plan: Path
    retest_results: Path
    asset_coverage: Path | None = None
    agent_evidence: Path | None = None


def _load_json(path: Path) -> dict[str, Any]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ReportError(f"invalid JSON file: {path}") from exc
    if not isinstance(document, dict):
        raise ReportError(f"expected a JSON object: {path}")
    return document


def _risk_order(risk: str) -> int:
    return {"high": 0, "medium": 1, "low": 2, "info": 3}.get(risk, 4)


def _body(markdown: str) -> str:
    """Return section content without its top-level heading."""
    lines = markdown.splitlines()
    if lines and lines[0].startswith("# "):
        return "\n".join(lines[1:]).strip()
    return markdown.strip()


def _remediation(finding: dict[str, Any]) -> str:
    risk = finding.get("risk", "info")
    if risk == "high":
        return "Immediate containment and owner-approved remediation plan; verify before closure."
    if risk == "medium":
        return "Scheduled remediation with owner and deadline; retest after the fix."
    if risk == "low":
        return "Track in the normal hardening backlog and verify in the next review cycle."
    return "Record as informational guidance and review during the next assessment."


def _remediation_sections(findings: list[dict[str, Any]]) -> str:
    if not findings:
        return "No findings were recorded; no remediation items are generated."
    sections = []
    for item in findings:
        sections.append(
            f"## {item.get('finding_id')} — {item.get('title')}\n\n"
            f"- Risk: {item.get('risk')}\n"
            f"- Action: {_remediation(item)}"
        )
    return "\n\n".join(sections)


def _finding_section(finding: dict[str, Any], evidence: dict[str, dict[str, Any]]) -> str:
    evidence_lines = []
    for evidence_id in finding.get("evidence_ids", []):
        record = evidence.get(evidence_id)
        if record is None:
            evidence_lines.append(f"- {evidence_id}: MISSING")
            continue
        evidence_lines.append(
            f"- {evidence_id}: `{record.get('hash', 'unknown')}` — {record.get('result_summary', '')}"
        )
    evidence_text = "\n".join(evidence_lines) or "- No evidence linked"
    return f"""# {finding['finding_id']}：{finding['title']}

| Field | Value |
|---|---|
| Risk | {finding['risk']} |
| Status | {finding['status']} |
| Asset | `{finding['asset']}` |
| Skill | `{finding['skill']}` |

## Description

{finding.get('description') or 'No additional description was provided.'}

## Evidence

{evidence_text}

## Verification

{json.dumps(finding.get('verification'), ensure_ascii=False, indent=2) if finding.get('verification') else 'Not verified.'}

## Remediation

{_remediation(finding)}
"""


def _asset_coverage_markdown(coverage: dict[str, Any] | None, error: str | None) -> str:
    """Render the asset coverage section; never fails when no graph was recorded."""
    if coverage is None:
        reason = (
            f"The recorded asset graph could not be read: {error}"
            if error
            else "No asset graph was recorded for this project."
        )
        return (
            "# Asset Coverage\n\n"
            f"{reason}\n\n"
            "Run `kali-claw asset add` to compute endpoint coverage.\n"
        )

    percent = coverage["coverage_percent"]
    percent_text = f"{percent}%" if percent is not None else "n/a"
    untested = coverage["untested_endpoints"]
    rows = (
        "\n".join(f"| `{item['asset_id']}` | {item['value']} |" for item in untested)
        if untested
        else "| — | No untested in-scope endpoints |"
    )
    warnings = ""
    dangling = coverage["dangling_anchor_asset_ids"]
    out_of_scope = coverage["anchored_out_of_scope_asset_ids"]
    if dangling or out_of_scope:
        lines = ["", "## Anchor Warnings", ""]
        lines.extend(f"- Anchor points at an unknown asset: `{item}`" for item in dangling)
        lines.extend(
            f"- Anchor points at an out-of-scope asset: `{item}`" for item in out_of_scope
        )
        warnings = "\n".join(lines) + "\n"

    return f"""# Asset Coverage

| Metric | Value |
|---|---:|
| In-scope endpoints | {coverage['denominator']} |
| Tested endpoints | {coverage['numerator']} |
| Coverage | {percent_text} |
| Total assets | {coverage['asset_count']} |
| Out-of-scope assets | {coverage['out_of_scope_assets']} |
| Anchors | {coverage['anchor_count']} |

Coverage counts in-scope endpoints that carry at least one evidence or finding
anchor. Running a tool is not counted as testing an endpoint.

## Untested In-Scope Endpoints

| Asset ID | Endpoint |
|---|---|
{rows}
{warnings}"""


def _artifact_path(record: dict[str, Any]) -> str | None:
    artifact = record.get("artifact")
    if isinstance(artifact, dict) and isinstance(artifact.get("path"), str):
        return artifact["path"]
    path = record.get("artifact_path")
    return path if isinstance(path, str) else None


def _artifact_hash(record: dict[str, Any]) -> str:
    artifact = record.get("artifact")
    if isinstance(artifact, dict) and isinstance(artifact.get("sha256"), str):
        return artifact["sha256"]
    return str(record.get("hash", "unknown"))


def _artifact_size(record: dict[str, Any]) -> int | str:
    artifact = record.get("artifact")
    if isinstance(artifact, dict) and isinstance(artifact.get("size_bytes"), int):
        return artifact["size_bytes"]
    return "—"


def _project_link(report_dir: Path, project_path: Path, relative_path: str | None) -> str:
    if not relative_path:
        return "—"
    if relative_path.startswith("/") or ".." in relative_path.split("/"):
        return f"`UNSAFE PATH: {relative_path}`"
    target = project_path / relative_path
    href = os.path.relpath(target, report_dir)
    return f"[`{relative_path}`]({href})"


def generate_report(project_path: str | Path) -> GeneratedReport:
    path = Path(project_path).expanduser()
    project = load_project(path)
    status = build_status(path)
    auth_status, auth_reason = authorization_state(project, path)
    if auth_status not in {"valid", "expired", "not-yet-valid"}:
        raise ReportError(
            f"report generation requires a readable authorization record: {auth_reason}"
        )
    boundary = status.authorization_report_boundary
    if boundary is not None and boundary.get("report_generation_allowed") is not True:
        raise ReportError(
            "report generation is not allowed by the authorization report boundary"
        )
    if status.current_stage not in {"evidence-reporting", None}:
        raise ReportError(
            f"report generation requires current stage evidence-reporting; current stage is {status.current_stage}"
        )

    evidence_document = _load_json(path / "evidence" / "evidence-index.json")
    records = evidence_document.get("records", [])
    if not isinstance(records, list):
        raise ReportError("evidence index records must be an array")
    for record in records:
        if not isinstance(record, dict):
            raise ReportError("every evidence index record must be an object")
        try:
            validate_evidence_document(record)
        except ValueError as exc:
            raise ReportError(f"invalid evidence record: {exc}") from exc
    evidence = {str(record.get("evidence_id")): record for record in records if isinstance(record, dict)}

    finding_document = _load_json(path / "vulnerabilities" / "finding-registry.json")
    findings = finding_document.get("findings", [])
    if not isinstance(findings, list):
        raise ReportError("finding registry findings must be an array")
    findings = sorted(findings, key=lambda item: (_risk_order(str(item.get("risk", "info"))), str(item.get("finding_id"))))

    report_dir = path / "report"
    technical_dir = report_dir / "technical-findings"
    technical_dir.mkdir(parents=True, exist_ok=True)

    asset_coverage_error: str | None = None
    try:
        asset_coverage_document = coverage_for_project(path)
    except AssetError as exc:
        asset_coverage_document = None
        asset_coverage_error = str(exc)
    asset_coverage = _asset_coverage_markdown(asset_coverage_document, asset_coverage_error)
    asset_coverage_path = report_dir / "asset-coverage.md"
    write_text(asset_coverage_path, asset_coverage)

    include_agent_evidence = (
        project["target"]["type"] == "ai-agent"
        or any(is_agent_evidence_record(record) for record in records)
    )
    agent_evidence = (
        generate_agent_evidence_markdown(records) if include_agent_evidence else None
    )
    agent_evidence_path = (
        report_dir / "agentic-ai-evidence.md" if agent_evidence is not None else None
    )
    if agent_evidence is not None and agent_evidence_path is not None:
        write_text(agent_evidence_path, agent_evidence)

    high = sum(item.get("risk") == "high" for item in findings)
    medium = sum(item.get("risk") == "medium" for item in findings)
    low = sum(item.get("risk") == "low" for item in findings)
    info = sum(item.get("risk") == "info" for item in findings)

    executive = f"""# Executive Summary — {project['name']}

> Status: DRAFT — generated by kali-claw. Human review is required before client delivery.

| Metric | Value |
|---|---:|
| Findings | {len(findings)} |
| High risk | {high} |
| Medium risk | {medium} |
| Low risk | {low} |
| Informational | {info} |
| Evidence records | {len(records)} |

This report summarizes the current authorized assessment state. It does not claim that untested areas are secure.
"""

    methodology = f"""# Scope and Methodology — {project['name']}

| Field | Value |
|---|---|
| Client | {project['client']} |
| Target type | `{project['target']['type']}` |
| International methodology | PTES |
| Domestic framework | DJCP / 等级保护测评 |

## Authorized Scope

{chr(10).join(f'- `{item}`' for item in project['target']['assets'])}

## Completed Workflow Stages

{chr(10).join(f'- `{stage}`' for stage in status.completed_stages)}
"""

    findings_summary = f"""# Findings Summary

| ID | Title | Risk | Status | Asset |
|---|---|---|---|---|
{chr(10).join(f"| {item.get('finding_id')} | {item.get('title')} | {item.get('risk')} | {item.get('status')} | `{item.get('asset')}` |" for item in findings) if findings else '| — | No findings recorded | — | — | — |'}
"""

    evidence_index = f"""# Evidence Index

| ID | Stage | Tool | Target | Summary | Artifact | Approval | SHA-256 |
|---|---|---|---|---|---|---|---|
{chr(10).join(f"| {record.get('evidence_id')} | {record.get('stage')} | {record.get('tool')} | `{record.get('target')}` | {record.get('result_summary')} | {_project_link(report_dir, path, _artifact_path(record))} | {record.get('human_approval') or '—'} | `{record.get('hash')}` |" for record in records if isinstance(record, dict))}
"""

    artifact_records = [record for record in records if isinstance(record, dict) and _artifact_path(record)]
    artifact_trail = f"""# Artifact Trail

| Stage | Artifact | Size (bytes) | Artifact SHA-256 | Evidence ID | Raw Output |
|---|---|---:|---|---|---|
{chr(10).join(f"| {record.get('stage')} | {_project_link(report_dir, path, _artifact_path(record))} | {_artifact_size(record)} | `{_artifact_hash(record)}` | {record.get('evidence_id')} | {_project_link(report_dir, path, str(record.get('raw_output_path')))} |" for record in artifact_records) if artifact_records else '| — | No brokered artifacts recorded | — | — | — | — |'}
"""

    remediation = f"""# Remediation Plan

{_remediation_sections(findings)}
"""

    source_retest_path = path / "retest" / "retest-result.md"
    retest_content = (
        source_retest_path.read_text(encoding="utf-8")
        if source_retest_path.is_file()
        else "# Remediation Retest Results\n\nNot yet performed.\n"
    )

    section_paths = []
    for finding in findings:
        section = _finding_section(finding, evidence)
        section_path = technical_dir / f"{finding['finding_id']}.md"
        write_text(section_path, section)
        section_paths.append(section_path)

    agent_evidence_final = (
        f"""

## AI Agent Evidence

{_body(agent_evidence)}
"""
        if agent_evidence is not None
        else ""
    )

    final = f"""# Penetration Test Report — {project['name']}

> DRAFT — evidence-bound report generated by kali-claw.

## Executive Summary

{_body(executive)}

## Scope and Methodology

{_body(methodology)}

## Findings Summary

{_body(findings_summary)}

## Technical Findings

{chr(10).join(f'- [{path.name}]({path.relative_to(report_dir).as_posix()})' for path in section_paths) if section_paths else '- No findings recorded.'}

## Artifact Trail

{_body(artifact_trail)}

## Evidence Index

{_body(evidence_index)}
{agent_evidence_final}

## Asset Coverage

{_body(asset_coverage)}

## Remediation Plan

{_body(remediation)}

## Remediation Retest

{_body(retest_content)}

## Limitations

- This is a draft generated from project artifacts.
- Absence of a finding does not imply absence of risk.
- Findings require human technical and editorial review.
- DJCP mapping is auxiliary material and does not replace an official assessment conclusion.
"""

    executive_path = report_dir / "executive-summary.md"
    methodology_path = report_dir / "scope-and-methodology.md"
    findings_summary_path = report_dir / "findings-summary.md"
    evidence_index_path = report_dir / "evidence-index.md"
    artifact_trail_path = report_dir / "artifact-trail.md"
    remediation_path = report_dir / "remediation-plan.md"
    retest_results_path = report_dir / "retest-results.md"
    final_path = report_dir / "final-report.md"
    write_text(executive_path, executive)
    write_text(methodology_path, methodology)
    write_text(findings_summary_path, findings_summary)
    write_text(evidence_index_path, evidence_index)
    write_text(artifact_trail_path, artifact_trail)
    write_text(remediation_path, remediation)
    write_text(retest_results_path, retest_content)
    write_text(final_path, final)

    return GeneratedReport(
        project_path=path,
        final_report=final_path,
        executive_summary=executive_path,
        findings_summary=findings_summary_path,
        evidence_index=evidence_index_path,
        artifact_trail=artifact_trail_path,
        remediation_plan=remediation_path,
        retest_results=retest_results_path,
        asset_coverage=asset_coverage_path,
        agent_evidence=agent_evidence_path,
    )
