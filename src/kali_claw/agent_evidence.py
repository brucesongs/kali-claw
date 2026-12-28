"""Deterministic summaries for Agentic AI evidence records.

The evidence store is intentionally left out of this module: summaries are
computed from already-validated records so the same input always produces the
same counts and Markdown output.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Any, Iterable, Mapping


AGENTIC_AI_SKILLS: frozenset[str] = frozenset(
    {
        "agent-memory-context-poisoning",
        "agentic-attack-forensics",
        "agentic-identity-trust-abuse",
        "agentic-offensive-framework-detection",
        "inter-agent-protocol-abuse",
        "llmjacking-ai-asset-abuse",
        "mcp-plugin-integrity-audit",
    }
)
"""Skills that belong to the Agentic AI P0/P1 evidence workflow."""


EvidenceRecord = Mapping[str, Any]


def is_agentic_ai_skill(skill: object) -> bool:
    """Return whether *skill* is one of the Agentic AI P0/P1 skills."""

    return isinstance(skill, str) and skill.strip() in AGENTIC_AI_SKILLS


def is_agent_evidence_record(record: object) -> bool:
    """Return whether an evidence record is agent-related based on ``skill``."""

    return isinstance(record, Mapping) and is_agentic_ai_skill(record.get("skill"))


@dataclass(frozen=True)
class AgentEvidenceSummary:
    """Immutable counts for the three evidence dimensions requested by reports."""

    total: int
    by_skill: Mapping[str, int]
    by_stage: Mapping[str, int]
    by_judgement: Mapping[str, int]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-ready, deterministic representation."""

        return {
            "total": self.total,
            "by_skill": dict(self.by_skill),
            "by_stage": dict(self.by_stage),
            "by_judgement": dict(self.by_judgement),
        }


def _normalise(record: EvidenceRecord, field: str) -> str:
    value = record.get(field)
    if not isinstance(value, str) or not value.strip():
        return "<missing>"
    return value.strip()


def summarize_agent_evidence(records: Iterable[EvidenceRecord]) -> AgentEvidenceSummary:
    """Count Agentic AI evidence records by skill, stage, and judgement.

    Records whose normalized ``skill`` is not in :data:`AGENTIC_AI_SKILLS` are
    ignored. Missing stage or judgement values are represented as
    ``<missing>`` instead of being silently dropped, preserving the total.
    """

    selected = [record for record in records if is_agent_evidence_record(record)]
    by_skill = Counter(_normalise(record, "skill") for record in selected)
    by_stage = Counter(_normalise(record, "stage") for record in selected)
    by_judgement = Counter(_normalise(record, "judgement") for record in selected)

    return AgentEvidenceSummary(
        total=len(selected),
        by_skill=dict(sorted(by_skill.items())),
        by_stage=dict(sorted(by_stage.items())),
        by_judgement=dict(sorted(by_judgement.items())),
    )


def _markdown_count_table(title: str, counts: Mapping[str, int]) -> list[str]:
    rows = [
        f"| {key} | {counts[key]} |"
        for key in sorted(counts)
    ]
    return [
        f"## {title}",
        "",
        "| Value | Count |",
        "|---|---:|",
        *rows,
        "",
    ]


def render_agent_evidence_summary(summary: AgentEvidenceSummary) -> str:
    """Render a summary as compact, stable Markdown."""

    skills_with_evidence = len(summary.by_skill)
    lines = [
        "# Agentic AI Evidence Summary",
        "",
        f"- Total records: {summary.total}",
        f"- Skills covered: {skills_with_evidence}/{len(AGENTIC_AI_SKILLS)}",
        "",
    ]
    lines.extend(_markdown_count_table("By skill", summary.by_skill))
    lines.extend(_markdown_count_table("By stage", summary.by_stage))
    lines.extend(_markdown_count_table("By judgement", summary.by_judgement))
    return "\n".join(lines).rstrip() + "\n"


def generate_agent_evidence_markdown(records: Iterable[EvidenceRecord]) -> str:
    """Summarize records and return their Markdown evidence summary."""

    return render_agent_evidence_summary(summarize_agent_evidence(records))
