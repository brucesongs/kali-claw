import tempfile
import unittest
from pathlib import Path

from kali_claw.evidence import EvidenceError, EvidenceStore
from kali_claw.findings import FindingRegistry
from kali_claw.project import init_project
from kali_claw.retest import RetestError, run_retest
from kali_claw.stage_runner import StageRunError, run_stage
from kali_claw.state import build_status
from tests.authorization_windows import active_authorization_window


class ScopeWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.authorization = self.root / "authorization.txt"
        self.authorization.write_text("signed authorization\n", encoding="utf-8")
        self.project = self.root / "project"
        init_project(
            name="Scope Workflow",
            client="Client",
            output=str(self.project),
            target_type="web",
            scope_values=["*.example.com", "10.0.0.0/24", "!10.0.0.1"],
            scope_file=None,
            authorization_file=str(self.authorization),
            start_time=active_authorization_window()[0],
            end_time=active_authorization_window()[1],
            emergency_contact="Duty desk",
            prohibited_actions=[],
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_stage_runner_accepts_wildcard_subdomain(self):
        result = run_stage(
            project_path=self.project,
            stage="recon",
            agent_name="stub",
            skill=None,
            target="https://www.example.com",
            timeout_seconds=60,
            human_approval=None,
        )
        self.assertTrue(result.stage_complete)

    def test_stage_runner_rejects_excluded_address(self):
        with self.assertRaises(StageRunError):
            run_stage(
                project_path=self.project,
                stage="recon",
                agent_name="stub",
                skill=None,
                target="10.0.0.1",
                timeout_seconds=60,
                human_approval=None,
            )

    def test_finding_accepts_cidr_target(self):
        for stage in ("recon", "asset-mapping", "threat-model", "vuln-analysis"):
            run_stage(
                project_path=self.project,
                stage=stage,
                agent_name="stub",
                skill=None,
                target="10.0.0.10",
                timeout_seconds=60,
                human_approval=None,
            )
        registry = FindingRegistry(self.project)
        finding = registry.add_finding(
            title="CIDR finding",
            risk="medium",
            asset="10.0.0.10",
            skill="network-pentest",
            evidence_ids=["EV-0001"],
        )
        self.assertEqual(finding["finding_id"], "F-0001")

    def test_evidence_rejects_out_of_scope_url(self):
        with self.assertRaises(EvidenceError):
            EvidenceStore(self.project).add_record(
                stage="recon",
                skill="recon-osint",
                tool="none",
                tool_version="none",
                target="https://outside.example.net",
                command="manual",
                raw_output_file=self.authorization,
                result_summary="out of scope",
                judgement="failure",
            )


class RetestWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.authorization = self.root / "authorization.txt"
        self.authorization.write_text("signed authorization\n", encoding="utf-8")
        self.raw_output = self.root / "retest.txt"
        self.raw_output.write_text("patched behavior\n", encoding="utf-8")
        self.project = self.root / "project"
        init_project(
            name="Retest Workflow",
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
        for stage in (
            "recon",
            "asset-mapping",
            "threat-model",
            "vuln-analysis",
            "vuln-verification",
        ):
            run_stage(
                project_path=self.project,
                stage=stage,
                agent_name="stub",
                skill=None,
                target="example.com",
                timeout_seconds=60,
                human_approval=None,
            )
        FindingRegistry(self.project).add_finding(
            title="Retest finding",
            risk="high",
            asset="example.com",
            skill="web-sqli",
            evidence_ids=["EV-0001"],
        )
        run_stage(
            project_path=self.project,
            stage="exploitation",
            agent_name="stub",
            skill=None,
            target="example.com",
            timeout_seconds=60,
            human_approval="APPROVAL-001",
        )
        run_stage(
            project_path=self.project,
            stage="post-exploitation",
            agent_name="stub",
            skill=None,
            target="example.com",
            timeout_seconds=60,
            human_approval="APPROVAL-002",
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_retest_requires_report_stage(self):
        with self.assertRaises(RetestError):
            run_retest(
                project_path=self.project,
                finding_id="F-0001",
                verdict="remediated",
                result_summary="patched",
                raw_output_file=self.raw_output,
            )

    def test_retest_completes_stage_and_updates_finding(self):
        from kali_claw.report import generate_report

        generate_report(self.project)
        result = run_retest(
            project_path=self.project,
            finding_id="F-0001",
            verdict="remediated",
            result_summary="Patch blocks the previous trigger",
            raw_output_file=self.raw_output,
        )
        self.assertEqual(result.verdict, "remediated")
        self.assertTrue(result.stage_complete)
        self.assertTrue((self.project / "retest" / "retest-result.md").is_file())
        self.assertTrue((self.project / "retest" / "retest-index.json").is_file())

        registry = FindingRegistry(self.project)
        finding = registry.get_finding("F-0001")
        self.assertEqual(finding["status"], "remediated")
        self.assertEqual(finding["verification"]["evidence_id"], result.evidence_id)
        self.assertIsNone(build_status(self.project).current_stage)

    def test_retest_allows_second_finding_after_stage_complete(self):
        from kali_claw.report import generate_report

        generate_report(self.project)
        FindingRegistry(self.project).add_finding(
            title="Second finding",
            risk="medium",
            asset="example.com",
            skill="web-xss",
            evidence_ids=["EV-0002"],
        )
        run_retest(
            project_path=self.project,
            finding_id="F-0001",
            verdict="remediated",
            result_summary="first fixed",
            raw_output_file=self.raw_output,
        )
        second = run_retest(
            project_path=self.project,
            finding_id="F-0002",
            verdict="still-vulnerable",
            result_summary="second still reproduces",
            raw_output_file=self.raw_output,
        )
        self.assertEqual(second.verdict, "still-vulnerable")
        self.assertEqual(FindingRegistry(self.project).get_finding("F-0002")["status"], "verified")
