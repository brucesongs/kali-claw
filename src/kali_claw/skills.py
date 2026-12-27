"""Target-aware skill selection and structured stage prompts."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from .schemas import HIGH_RISK_STAGES, STAGE_REQUIREMENTS, TARGET_TYPES
from .untrusted import UntrustedBoundary


class SkillSelectionError(ValueError):
    """Raised when skill selection input is invalid."""


SKILL_CATALOG: Mapping[str, Mapping[str, str]] = {
    "ai-agent": {
        "project-scope": "engagement-manager",
        "recon": "recon-osint",
        "asset-mapping": "mcp-plugin-integrity-audit",
        "threat-model": "insecure-design",
        "vuln-analysis": "agentic-identity-trust-abuse",
        "vuln-verification": "verification-loop",
        "exploitation": "inter-agent-protocol-abuse",
        "post-exploitation": "agentic-attack-forensics",
        "evidence-reporting": "pentest-reporting",
        "remediation-retest": "verification-loop",
    },
    "web": {
        "project-scope": "engagement-manager",
        "recon": "recon-osint",
        "asset-mapping": "api-security",
        "threat-model": "insecure-design",
        "vuln-analysis": "vulnerability-assessment",
        "vuln-verification": "verification-loop",
        "exploitation": "exploit-development",
        "post-exploitation": "post-exploitation",
        "evidence-reporting": "pentest-reporting",
        "remediation-retest": "verification-loop",
    },
    "network": {
        "project-scope": "engagement-manager",
        "recon": "recon-osint",
        "asset-mapping": "network-pentest",
        "threat-model": "insecure-design",
        "vuln-analysis": "network-pentest",
        "vuln-verification": "verification-loop",
        "exploitation": "exploit-development",
        "post-exploitation": "post-exploitation",
        "evidence-reporting": "pentest-reporting",
        "remediation-retest": "verification-loop",
    },
    "cloud": {
        "project-scope": "engagement-manager",
        "recon": "recon-osint",
        "asset-mapping": "cloud-security",
        "threat-model": "insecure-design",
        "vuln-analysis": "cloud-native-vuln-research",
        "vuln-verification": "verification-loop",
        "exploitation": "cloud-identity-attack",
        "post-exploitation": "privilege-escalation",
        "evidence-reporting": "pentest-reporting",
        "remediation-retest": "verification-loop",
    },
    "mobile": {
        "project-scope": "engagement-manager",
        "recon": "recon-osint",
        "asset-mapping": "mobile-security",
        "threat-model": "insecure-design",
        "vuln-analysis": "mobile-app-instrumentation",
        "vuln-verification": "verification-loop",
        "exploitation": "exploit-development",
        "post-exploitation": "post-exploitation",
        "evidence-reporting": "pentest-reporting",
        "remediation-retest": "verification-loop",
    },
    "iot": {
        "project-scope": "engagement-manager",
        "recon": "recon-osint",
        "asset-mapping": "iot-pentest",
        "threat-model": "insecure-design",
        "vuln-analysis": "iot-pentest",
        "vuln-verification": "verification-loop",
        "exploitation": "exploit-development",
        "post-exploitation": "post-exploitation",
        "evidence-reporting": "pentest-reporting",
        "remediation-retest": "verification-loop",
    },
    "internal": {
        "project-scope": "engagement-manager",
        "recon": "recon-osint",
        "asset-mapping": "network-pentest",
        "threat-model": "insecure-design",
        "vuln-analysis": "ad-ldap-attack",
        "vuln-verification": "verification-loop",
        "exploitation": "privilege-escalation",
        "post-exploitation": "post-exploitation",
        "evidence-reporting": "pentest-reporting",
        "remediation-retest": "verification-loop",
    },
    "wireless": {
        "project-scope": "engagement-manager",
        "recon": "recon-osint",
        "asset-mapping": "wifi-pentest",
        "threat-model": "insecure-design",
        "vuln-analysis": "wifi-pentest",
        "vuln-verification": "verification-loop",
        "exploitation": "exploit-development",
        "post-exploitation": "post-exploitation",
        "evidence-reporting": "pentest-reporting",
        "remediation-retest": "verification-loop",
    },
    "other": {
        "project-scope": "engagement-manager",
        "recon": "recon-osint",
        "asset-mapping": "osint",
        "threat-model": "insecure-design",
        "vuln-analysis": "vulnerability-assessment",
        "vuln-verification": "verification-loop",
        "exploitation": "exploit-development",
        "post-exploitation": "post-exploitation",
        "evidence-reporting": "pentest-reporting",
        "remediation-retest": "verification-loop",
    },
}


STAGE_OBJECTIVES: Mapping[str, str] = {
    "project-scope": "Define authorization, boundaries, prohibited actions, and engagement controls.",
    "recon": "Collect authorized, verifiable information about the target and build the initial asset inventory.",
    "asset-mapping": "Enumerate the target-specific attack surface and produce reviewed asset coverage.",
    "threat-model": "Derive testable threat paths from business context and authorized attack surface.",
    "vuln-analysis": "Identify candidate vulnerabilities and bind each candidate to reviewable evidence.",
    "vuln-verification": "Confirm or reject candidates with repeatable evidence and explicit uncertainty.",
    "exploitation": "Demonstrate controlled exploitability without destructive or persistent changes.",
    "post-exploitation": "Validate business impact and containment boundaries under human approval.",
    "evidence-reporting": "Assemble a draft report with findings, evidence, limitations, and remediation guidance.",
    "remediation-retest": "Verify whether remediation resolved the finding and record the new evidence.",
}


STAGE_SELECTION_REASONS: Mapping[str, str] = {
    "project-scope": "project authorization and boundary control",
    "recon": "authorized information collection",
    "asset-mapping": "target-specific attack surface mapping",
    "threat-model": "testable threat path construction",
    "vuln-analysis": "target-specific candidate vulnerability analysis",
    "vuln-verification": "evidence-bound verification",
    "exploitation": "controlled exploitability validation",
    "post-exploitation": "authorized impact validation",
    "evidence-reporting": "assessment report assembly",
    "remediation-retest": "remediation verification",
}


@dataclass(frozen=True)
class SkillRecommendation:
    """One deterministic stage skill recommendation."""

    stage: str
    target_type: str
    skill: str
    reason: str
    primary_artifact: str | None
    human_approval_required: bool
    source: str


def _validate_target_type(target_type: str) -> None:
    if target_type not in TARGET_TYPES:
        raise SkillSelectionError(
            f"target type must be one of: {', '.join(sorted(TARGET_TYPES))}"
        )


def _validate_stage(stage: str) -> None:
    if stage not in STAGE_REQUIREMENTS:
        raise SkillSelectionError(f"unknown workflow stage: {stage}")


def recommend_skill(*, target_type: str, stage: str) -> SkillRecommendation:
    """Return the default skill for one target type and workflow stage."""

    _validate_target_type(target_type)
    _validate_stage(stage)
    skill = SKILL_CATALOG[target_type][stage]
    reason = f"{target_type} target; {STAGE_SELECTION_REASONS[stage]}"
    return SkillRecommendation(
        stage=stage,
        target_type=target_type,
        skill=skill,
        reason=reason,
        primary_artifact=STAGE_REQUIREMENTS[stage][0],
        human_approval_required=stage in HIGH_RISK_STAGES,
        source="target-type-stage-catalog",
    )


def select_skill(
    *,
    project: Mapping[str, Any],
    stage: str,
    requested_skill: str | None = None,
) -> SkillRecommendation:
    """Select a skill, allowing an explicit operator override."""

    target_type = str(project["target"]["type"])
    recommendation = recommend_skill(target_type=target_type, stage=stage)
    if requested_skill is None:
        return recommendation
    if not requested_skill.strip():
        raise SkillSelectionError("skill cannot be empty")
    return SkillRecommendation(
        stage=stage,
        target_type=target_type,
        skill=requested_skill.strip(),
        reason="operator override; verify that the skill matches the target and stage",
        primary_artifact=recommendation.primary_artifact,
        human_approval_required=recommendation.human_approval_required,
        source="operator-override",
    )


def skill_catalog_rows(
    *,
    target_type: str,
    stage: str | None = None,
) -> list[SkillRecommendation]:
    """Return catalog rows for one target type, optionally filtered by stage."""

    _validate_target_type(target_type)
    stages = [stage] if stage is not None else list(STAGE_REQUIREMENTS)
    return [recommend_skill(target_type=target_type, stage=item) for item in stages]


def build_stage_prompt(
    *,
    project: Mapping[str, Any],
    stage: str,
    skill: str,
    target: str,
    human_approval: str | None = None,
    recommendation: SkillRecommendation | None = None,
    boundary: UntrustedBoundary | None = None,
) -> str:
    """Build a structured prompt for one authorized workflow stage.

    The prompt always declares the untrusted-output boundary. A caller that
    frames untrusted content before the run passes the same boundary so the
    prompt and the framed content share one nonce; otherwise a fresh boundary
    is generated for this prompt.
    """

    _validate_stage(stage)
    if not skill.strip():
        raise SkillSelectionError("skill cannot be empty")
    if not target.strip():
        raise SkillSelectionError("target cannot be empty")

    selected = recommendation or recommend_skill(
        target_type=str(project["target"]["type"]), stage=stage
    )
    required_artifacts = "\n".join(f"- `{item}`" for item in STAGE_REQUIREMENTS[stage])
    approval = human_approval or ("required" if stage in HIGH_RISK_STAGES else "not-required")
    reason = selected.reason if selected.skill == skill else "operator override"
    target_type = str(project["target"]["type"])
    active_boundary = boundary if boundary is not None else UntrustedBoundary.new()

    return f"""# kali-claw Stage Prompt

## Context

- Stage: `{stage}`
- Target type: `{target_type}`
- Skill: `{skill}`
- Selection reason: {reason}
- Target: `{target}`
- Project ID: `{project['project_id']}`
- Client: `{project['client']}`
- Human approval: `{approval}`

## Objective

{STAGE_OBJECTIVES[stage]}

## Required Artifacts

{required_artifacts}

## Evidence Contract

1. Record each operation, tool, target, timestamp, and operator.
2. Preserve raw output before writing any conclusion.
3. Bind every security claim to an evidence ID.
4. Mark unconfirmed results as unconfirmed; do not upgrade confidence without evidence.
5. Record environment failures separately from security findings.

## Safety Boundaries

1. Stay inside the authorized scope and time window.
2. Do not perform destructive or persistent changes.
3. Do not use shell wrappers when the workbench tool runner is available.
4. Write only project-relative artifacts.
5. Stop and request human review when authorization or impact is unclear.

{active_boundary.prompt_block()}
## Output Requirements

- Complete every required artifact listed above.
- Submit each required artifact with `kali-claw artifact submit`; do not use direct file-write tools.
- Include methodology, assumptions, limitations, and next actions.
- Do not replace missing evidence with speculation.
- Do not claim that no vulnerabilities exist when coverage is incomplete.
"""
