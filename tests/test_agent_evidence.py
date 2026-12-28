import unittest

from kali_claw.agent_evidence import (
    AGENTIC_AI_SKILLS,
    AgentEvidenceSummary,
    generate_agent_evidence_markdown,
    is_agent_evidence_record,
    is_agentic_ai_skill,
    render_agent_evidence_summary,
    summarize_agent_evidence,
)


class AgentEvidenceSkillDetectionTests(unittest.TestCase):
    def test_defines_the_agentic_ai_p0_p1_skill_set(self):
        self.assertEqual(
            AGENTIC_AI_SKILLS,
            frozenset(
                {
                    "agent-memory-context-poisoning",
                    "agentic-attack-forensics",
                    "agentic-identity-trust-abuse",
                    "agentic-offensive-framework-detection",
                    "inter-agent-protocol-abuse",
                    "llmjacking-ai-asset-abuse",
                    "mcp-plugin-integrity-audit",
                }
            ),
        )

    def test_skill_detection_normalizes_whitespace_and_rejects_other_skills(self):
        self.assertTrue(is_agentic_ai_skill("  mcp-plugin-integrity-audit  "))
        self.assertFalse(is_agentic_ai_skill("agentic-pentest"))
        self.assertFalse(is_agentic_ai_skill(None))

    def test_agent_evidence_detection_uses_the_skill_field(self):
        self.assertTrue(
            is_agent_evidence_record(
                {"stage": "recon", "skill": "llmjacking-ai-asset-abuse"}
            )
        )
        self.assertFalse(is_agent_evidence_record({"skill": "recon-osint"}))
        self.assertFalse(is_agent_evidence_record("not-a-record"))


class AgentEvidenceSummaryTests(unittest.TestCase):
    def test_summarizes_only_agentic_ai_records_by_three_dimensions(self):
        records = [
            {
                "skill": "mcp-plugin-integrity-audit",
                "stage": "asset-mapping",
                "judgement": "vulnerability-confirmed",
            },
            {
                "skill": "agentic-identity-trust-abuse",
                "stage": "vuln-analysis",
                "judgement": "vulnerability-confirmed",
            },
            {
                "skill": "agentic-identity-trust-abuse",
                "stage": "vuln-verification",
                "judgement": "not-confirmed",
            },
            {"skill": "recon-osint", "stage": "recon", "judgement": "informational"},
        ]

        summary = summarize_agent_evidence(records)

        self.assertEqual(summary.total, 3)
        self.assertEqual(
            summary.by_skill,
            {
                "agentic-identity-trust-abuse": 2,
                "mcp-plugin-integrity-audit": 1,
            },
        )
        self.assertEqual(
            summary.by_stage,
            {
                "asset-mapping": 1,
                "vuln-analysis": 1,
                "vuln-verification": 1,
            },
        )
        self.assertEqual(
            summary.by_judgement,
            {"not-confirmed": 1, "vulnerability-confirmed": 2},
        )

    def test_summary_counts_missing_dimensions_without_losing_the_total(self):
        summary = summarize_agent_evidence(
            [{"skill": "agentic-attack-forensics"}]
        )

        self.assertEqual(summary.total, 1)
        self.assertEqual(summary.by_skill, {"agentic-attack-forensics": 1})
        self.assertEqual(summary.by_stage, {"<missing>": 1})
        self.assertEqual(summary.by_judgement, {"<missing>": 1})

    def test_empty_input_produces_zero_counts(self):
        summary = summarize_agent_evidence([])

        self.assertEqual(
            summary,
            AgentEvidenceSummary(
                total=0,
                by_skill={},
                by_stage={},
                by_judgement={},
            ),
        )

    def test_summary_has_a_deterministic_dictionary_representation(self):
        records = [
            {
                "skill": "inter-agent-protocol-abuse",
                "stage": "exploitation",
                "judgement": "impact-confirmed",
            }
        ]

        self.assertEqual(
            summarize_agent_evidence(records).to_dict(),
            {
                "total": 1,
                "by_skill": {"inter-agent-protocol-abuse": 1},
                "by_stage": {"exploitation": 1},
                "by_judgement": {"impact-confirmed": 1},
            },
        )


class AgentEvidenceMarkdownTests(unittest.TestCase):
    def test_generates_compact_markdown_with_sorted_counts(self):
        records = [
            {
                "skill": "agentic-identity-trust-abuse",
                "stage": "vuln-analysis",
                "judgement": "vulnerability-confirmed",
            },
            {
                "skill": "mcp-plugin-integrity-audit",
                "stage": "asset-mapping",
                "judgement": "informational",
            },
        ]

        markdown = generate_agent_evidence_markdown(records)

        self.assertIn("# Agentic AI Evidence Summary", markdown)
        self.assertIn("- Total records: 2", markdown)
        self.assertIn("- Skills covered: 2/7", markdown)
        self.assertIn("## By skill", markdown)
        self.assertIn("## By stage", markdown)
        self.assertIn("## By judgement", markdown)
        self.assertIn("| agentic-identity-trust-abuse | 1 |", markdown)
        self.assertIn("| asset-mapping | 1 |", markdown)
        self.assertIn("| vulnerability-confirmed | 1 |", markdown)

    def test_markdown_is_stable_for_repeated_calls(self):
        records = [
            {
                "skill": "agent-memory-context-poisoning",
                "stage": "vuln-analysis",
                "judgement": "failure",
            }
        ]

        first = generate_agent_evidence_markdown(records)
        second = generate_agent_evidence_markdown(records)

        self.assertEqual(first, second)

    def test_empty_summary_renders_zero_totals_and_no_data_rows(self):
        summary = summarize_agent_evidence([])
        markdown = render_agent_evidence_summary(summary)

        self.assertIn("- Total records: 0", markdown)
        self.assertIn("- Skills covered: 0/7", markdown)
        self.assertNotIn("| <missing> |", markdown)


if __name__ == "__main__":
    unittest.main()
