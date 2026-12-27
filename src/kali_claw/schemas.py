"""Canonical schemas and stage definitions for the kali-claw workbench."""

from __future__ import annotations

import re
from typing import Any, Mapping


SCHEMA_VERSION = "1.0"

AUTHORIZATION_MODES = {
    "external",
    "web-local",
    "ctf",
    "lab",
    "profile",
}

TARGET_TYPES = {
    "ai-agent",
    "web",
    "network",
    "cloud",
    "mobile",
    "iot",
    "internal",
    "wireless",
    "other",
}

SEQUENTIAL_STAGES = (
    "project-scope",
    "recon",
    "asset-mapping",
    "threat-model",
    "vuln-analysis",
    "vuln-verification",
    "exploitation",
    "post-exploitation",
    "evidence-reporting",
    "remediation-retest",
)

HIGH_RISK_STAGES = {"exploitation", "post-exploitation"}

STAGE_REQUIREMENTS = {
    "project-scope": (
        "project.json",
        "scope.md",
        "authorization.md",
    ),
    "recon": (
        "recon/recon-report.md",
        "assets/asset-inventory.json",
    ),
    "asset-mapping": (
        "assets/attack-surface.md",
    ),
    "threat-model": (
        "threat-model/threat-model.md",
        "threat-model/test-paths.md",
    ),
    "vuln-analysis": (
        "vulnerabilities/candidate-list.json",
        "vulnerabilities/finding-registry.json",
    ),
    "vuln-verification": (
        "verification/verification-result.json",
    ),
    "exploitation": (
        "exploitation/exploitation-evidence.md",
    ),
    "post-exploitation": (
        "post-exploitation/impact-evidence.md",
    ),
    "evidence-reporting": (
        "evidence/evidence-index.json",
        "report/final-report.md",
    ),
    "remediation-retest": (
        "retest/retest-result.md",
    ),
}

PTES_PHASES = (
    "pre-engagement",
    "intelligence-gathering",
    "threat-modeling",
    "vulnerability-analysis",
    "exploitation",
    "post-exploitation",
    "reporting",
)

DJCP_PHASES = (
    "preparation",
    "plan-development",
    "field-assessment",
    "analysis-reporting",
    "remediation-retest",
)

EVIDENCE_JUDGEMENTS = {
    "asset-confirmed",
    "vulnerability-confirmed",
    "impact-confirmed",
    "not-confirmed",
    "failure",
    "informational",
}

EVIDENCE_REQUIRED_FIELDS = (
    "evidence_id",
    "stage",
    "skill",
    "tool",
    "tool_version",
    "started_at",
    "ended_at",
    "target",
    "command",
    "raw_output_path",
    "result_summary",
    "judgement",
    "operator",
    "human_approval",
    "hash",
)

FAILURE_CLASSES = {
    "scope-violation",
    "environment-failure",
    "input-parse-failure",
    "discovery-failure",
    "threat-model-failure",
    "vulnerability-analysis-failure",
    "verification-failure",
    "exploitation-failure",
    "impact-failure",
    "evidence-failure",
    "report-failure",
    "timeout",
    "human-rejected",
}

EVIDENCE_ID_PATTERN = re.compile(r"^EV-\d{4,}$")
SHA256_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")


def ensure_non_empty_string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value.strip()


def validate_project_document(document: Mapping[str, Any]) -> None:
    """Validate the minimum project document contract."""
    required = (
        "schema_version",
        "project_id",
        "name",
        "client",
        "created_at",
        "authorization",
        "target",
        "methodology",
    )
    missing = [field for field in required if field not in document]
    if missing:
        raise ValueError(f"project.json is missing fields: {', '.join(missing)}")
    if document["schema_version"] != SCHEMA_VERSION:
        raise ValueError("unsupported project schema_version")

    authorization = document["authorization"]
    if not isinstance(authorization, Mapping):
        raise ValueError("authorization must be an object")
    for field in (
        "document",
        "sha256",
        "start_time",
        "end_time",
        "emergency_contact",
    ):
        if field not in authorization:
            raise ValueError(f"authorization is missing {field}")
    if not SHA256_PATTERN.fullmatch(str(authorization["sha256"])):
        raise ValueError("authorization.sha256 must be sha256:<64 lowercase hex>")
    mode = authorization.get("mode")
    if mode is not None and mode not in AUTHORIZATION_MODES:
        raise ValueError(
            "authorization.mode must be one of: "
            + ", ".join(sorted(AUTHORIZATION_MODES))
        )

    target = document["target"]
    if not isinstance(target, Mapping):
        raise ValueError("target must be an object")
    if target.get("type") not in TARGET_TYPES:
        raise ValueError(f"target.type must be one of: {', '.join(sorted(TARGET_TYPES))}")
    assets = target.get("assets")
    if not isinstance(assets, list) or not assets:
        raise ValueError("target.assets must be a non-empty list")

    methodology = document["methodology"]
    if not isinstance(methodology, Mapping):
        raise ValueError("methodology must be an object")
    if methodology.get("international") != "PTES":
        raise ValueError("methodology.international must be PTES")
    if methodology.get("domestic") != "DJCP":
        raise ValueError("methodology.domestic must be DJCP")


def validate_evidence_document(document: Mapping[str, Any]) -> None:
    """Validate one evidence record against the artifact contract."""
    missing = [field for field in EVIDENCE_REQUIRED_FIELDS if field not in document]
    if missing:
        raise ValueError(f"evidence record is missing fields: {', '.join(missing)}")

    evidence_id = ensure_non_empty_string(document["evidence_id"], "evidence_id")
    if not EVIDENCE_ID_PATTERN.fullmatch(evidence_id):
        raise ValueError("evidence_id must match EV-0000")
    if document["stage"] not in STAGE_REQUIREMENTS:
        raise ValueError(f"unknown evidence stage: {document['stage']}")

    ensure_non_empty_string(document["skill"], "skill")
    ensure_non_empty_string(document["tool"], "tool")
    ensure_non_empty_string(document["tool_version"], "tool_version")
    ensure_non_empty_string(document["target"], "target")
    ensure_non_empty_string(document["command"], "command")
    ensure_non_empty_string(document["raw_output_path"], "raw_output_path")
    ensure_non_empty_string(document["result_summary"], "result_summary")
    ensure_non_empty_string(document["operator"], "operator")

    if document["judgement"] not in EVIDENCE_JUDGEMENTS:
        raise ValueError(f"unknown evidence judgement: {document['judgement']}")
    if not SHA256_PATTERN.fullmatch(str(document["hash"])):
        raise ValueError("hash must be sha256:<64 lowercase hex>")

    raw_path = str(document["raw_output_path"])
    if raw_path.startswith("/") or ".." in _path_parts(raw_path):
        raise ValueError("raw_output_path must be a project-relative path")

    artifact = document.get("artifact")
    if artifact is not None:
        if not isinstance(artifact, Mapping):
            raise ValueError("artifact binding must be an object")
        artifact_path = ensure_non_empty_string(artifact.get("path"), "artifact.path")
        if artifact_path.startswith("/") or ".." in _path_parts(artifact_path):
            raise ValueError("artifact.path must be a project-relative path")
        if not SHA256_PATTERN.fullmatch(str(artifact.get("sha256"))):
            raise ValueError("artifact.sha256 must be sha256:<64 lowercase hex>")
        if artifact["sha256"] != document["hash"]:
            raise ValueError("artifact.sha256 must match the evidence hash")
        if not isinstance(artifact.get("size_bytes"), int) or artifact["size_bytes"] <= 0:
            raise ValueError("artifact.size_bytes must be a positive integer")
        if str(document.get("source", "")) == "artifact-submit" and artifact_path != raw_path:
            raise ValueError("artifact-submit evidence must use the artifact as raw_output_path")

    human_approval = document["human_approval"]
    if human_approval is not None and not isinstance(human_approval, str):
        raise ValueError("human_approval must be a string or null")
    if (
        document["stage"] in HIGH_RISK_STAGES
        and (not isinstance(human_approval, str) or not human_approval.strip())
    ):
        raise ValueError("human_approval is required for exploitation and post-exploitation evidence")


def _path_parts(path: str) -> tuple[str, ...]:
    return tuple(part for part in path.split("/") if part)
