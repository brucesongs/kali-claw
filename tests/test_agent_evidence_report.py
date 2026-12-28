import json
import tempfile
import unittest
from pathlib import Path

from kali_claw.project import init_project
from kali_claw.report import generate_report
from kali_claw.stage_runner import run_stage
from tests.authorization_windows import active_authorization_window


class AgentEvidenceReportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.authorization = self.root / "authorization.txt"
        self.authorization.write_text("signed authorization\n", encoding="utf-8")
        self.project = self.root / "project"
        start, end = active_authorization_window()
        init_project(
            name="AI Agent Evidence",
            client="Client",
            output=str(self.project),
            target_type="ai-agent",
            scope_values=["finance-assistant.example.com"],
            scope_file=None,
            authorization_file=str(self.authorization),
            start_time=start,
            end_time=end,
            emergency_contact="Duty desk",
            prohibited_actions=[],
        )

    def tearDown(self):
        self.temp.cleanup()

    def _run_stage(self, stage: str, approval: str | None = None):
        return run_stage(
            project_path=self.project,
            stage=stage,
            agent_name="stub",
            skill=None,
            target="finance-assistant.example.com",
            timeout_seconds=60,
            human_approval=approval,
        )

    def test_ai_agent_project_report_includes_agent_evidence_section(self):
        self._complete_workflow()
        generated = generate_report(self.project)

        self.assertIsNotNone(generated.agent_evidence)
        assert generated.agent_evidence is not None
        self.assertTrue(generated.agent_evidence.is_file())
        standalone = generated.agent_evidence.read_text(encoding="utf-8")
        self.assertIn("# Agentic AI Evidence Summary", standalone)
        self.assertIn("- Total records: 4", standalone)
        self.assertIn("- Skills covered: 4/7", standalone)
        self.assertIn("| agentic-identity-trust-abuse | 1 |", standalone)
        self.assertIn("| inter-agent-protocol-abuse | 1 |", standalone)
        self.assertIn("| agentic-attack-forensics | 1 |", standalone)

        final = generated.final_report.read_text(encoding="utf-8")
        self.assertIn("## AI Agent Evidence", final)
        self.assertIn("- Total records: 4", final)

    def test_non_agent_report_is_conditional_on_agentic_evidence(self):
        self._complete_workflow()
        project_document = json.loads(
            (self.project / "project.json").read_text(encoding="utf-8")
        )
        project_document["target"]["type"] = "web"
        (self.project / "project.json").write_text(
            json.dumps(project_document, ensure_ascii=False, indent=2), encoding="utf-8"
        )

        evidence_path = self.project / "evidence" / "evidence-index.json"
        evidence_document = json.loads(evidence_path.read_text(encoding="utf-8"))
        for record in evidence_document["records"]:
            record["skill"] = "web-sqli"
        evidence_path.write_text(
            json.dumps(evidence_document, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

        without_agent_evidence = generate_report(self.project)
        self.assertIsNone(without_agent_evidence.agent_evidence)
        self.assertNotIn(
            "## AI Agent Evidence",
            without_agent_evidence.final_report.read_text(encoding="utf-8"),
        )

        without_agent_evidence.final_report.unlink()
        status_path = self.project / "status.json"
        status_document = json.loads(status_path.read_text(encoding="utf-8"))
        status_document["current_stage"] = "evidence-reporting"
        status_path.write_text(
            json.dumps(status_document, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

        evidence_document["records"][0]["skill"] = "agent-memory-context-poisoning"
        evidence_path.write_text(
            json.dumps(evidence_document, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        with_agent_evidence = generate_report(self.project)

        self.assertIsNotNone(with_agent_evidence.agent_evidence)
        assert with_agent_evidence.agent_evidence is not None
        standalone = with_agent_evidence.agent_evidence.read_text(encoding="utf-8")
        self.assertIn("- Total records: 1", standalone)
        self.assertIn("- Skills covered: 1/7", standalone)
        self.assertIn("| agent-memory-context-poisoning | 1 |", standalone)
        self.assertIn(
            "## AI Agent Evidence",
            with_agent_evidence.final_report.read_text(encoding="utf-8"),
        )

    def _complete_workflow(self):
        for stage in (
            "recon",
            "asset-mapping",
            "threat-model",
            "vuln-analysis",
            "vuln-verification",
        ):
            self._run_stage(stage)
        self._run_stage("exploitation", approval="APPROVAL-001")
        self._run_stage("post-exploitation", approval="APPROVAL-002")


if __name__ == "__main__":
    unittest.main()
