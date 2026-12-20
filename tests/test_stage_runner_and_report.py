import tempfile
import unittest
from pathlib import Path

from kali_claw.findings import FindingError, FindingRegistry
from kali_claw.project import init_project
from kali_claw.report import ReportError, generate_report
from kali_claw.stage_runner import StageRunError, run_stage
from kali_claw.state import build_status
from tests.authorization_windows import active_authorization_window


class StageRunnerAndReportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.authorization = self.root / "authorization.txt"
        self.authorization.write_text("signed authorization\n", encoding="utf-8")
        self.project = self.root / "project"
        init_project(
            name="Increment Two",
            client="Client",
            output=str(self.project),
            target_type="web",
            scope_values=["example.com"],
            scope_file=None,
            authorization_file=str(self.authorization),
            start_time=active_authorization_window()[0],
            end_time=active_authorization_window()[1],
            emergency_contact="Duty desk",
            prohibited_actions=[],
        )

    def tearDown(self):
        self.temp.cleanup()

    def _run_stub(self, stage: str, approval: str | None = None):
        return run_stage(
            project_path=self.project,
            stage=stage,
            agent_name="stub",
            skill=None,
            target="example.com",
            timeout_seconds=60,
            human_approval=approval,
        )

    def test_stub_agent_completes_recon_and_records_evidence(self):
        result = self._run_stub("recon")
        self.assertEqual(result.status, "success")
        self.assertTrue(result.stage_complete)
        self.assertEqual(result.evidence_id, "EV-0001")
        self.assertTrue((self.project / "recon" / "recon-report.md").is_file())
        self.assertTrue((self.project / "assets" / "asset-inventory.json").is_file())
        self.assertEqual(build_status(self.project).current_stage, "asset-mapping")

    def test_manual_agent_leaves_required_artifacts_incomplete(self):
        result = run_stage(
            project_path=self.project,
            stage="recon",
            agent_name="manual",
            skill=None,
            target="example.com",
            timeout_seconds=60,
            human_approval=None,
        )
        self.assertEqual(result.status, "pending-human-action")
        self.assertFalse(result.stage_complete)
        self.assertTrue((self.project / "stages" / "recon" / "manual-task.md").is_file())
        self.assertFalse((self.project / "recon" / "recon-report.md").exists())
        self.assertEqual(build_status(self.project).current_stage, "recon")

    def test_stage_order_is_enforced(self):
        with self.assertRaises(StageRunError):
            self._run_stub("threat-model")

    def test_target_outside_scope_is_rejected(self):
        with self.assertRaises(StageRunError):
            run_stage(
                project_path=self.project,
                stage="recon",
                agent_name="stub",
                skill=None,
                target="outside-scope.example",
                timeout_seconds=60,
                human_approval=None,
            )

    def test_high_risk_stage_requires_human_approval(self):
        self._run_stub("recon")
        self._run_stub("asset-mapping")
        self._run_stub("threat-model")
        self._run_stub("vuln-analysis")
        self._run_stub("vuln-verification")
        with self.assertRaises(StageRunError):
            self._run_stub("exploitation")

    def test_finding_requires_existing_evidence(self):
        self._run_stub("recon")
        self._run_stub("asset-mapping")
        self._run_stub("threat-model")
        self._run_stub("vuln-analysis")
        registry = FindingRegistry(self.project)
        with self.assertRaises(FindingError):
            registry.add_finding(
                title="Missing evidence",
                risk="high",
                asset="example.com",
                skill="web-sqli",
                evidence_ids=["EV-9999"],
            )

    def test_full_stub_flow_generates_report_with_finding_and_evidence(self):
        for stage in ("recon", "asset-mapping", "threat-model", "vuln-analysis", "vuln-verification"):
            self._run_stub(stage)

        evidence_id = "EV-0001"
        registry = FindingRegistry(self.project)
        finding = registry.add_finding(
            title="Example evidence-bound finding",
            risk="high",
            asset="example.com",
            skill="web-sqli",
            evidence_ids=[evidence_id],
            description="A finding used to validate report generation.",
        )
        self.assertEqual(finding["finding_id"], "F-0001")

        self._run_stub("exploitation", approval="APPROVAL-001")
        self._run_stub("post-exploitation", approval="APPROVAL-002")
        self.assertEqual(build_status(self.project).current_stage, "evidence-reporting")

        generated = generate_report(self.project)
        self.assertTrue(generated.final_report.is_file())
        final_report = generated.final_report.read_text(encoding="utf-8")
        self.assertIn("F-0001", final_report)
        self.assertIn("Example evidence-bound finding", final_report)
        self.assertIn("EV-0001", final_report)
        self.assertIn("DRAFT", final_report)
        self.assertIn("does not imply absence of risk", final_report)

    def test_report_rejects_early_generation(self):
        with self.assertRaises(ReportError):
            generate_report(self.project)

    def test_report_stage_is_not_agent_executable(self):
        with self.assertRaises(StageRunError):
            self._run_stub("evidence-reporting")
