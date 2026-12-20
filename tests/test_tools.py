import json
import tempfile
import unittest
from pathlib import Path

from kali_claw.project import init_project
from kali_claw.stage_runner import run_stage
from kali_claw.tools import ToolRunError, run_tool
from tests.authorization_windows import active_authorization_window


class ToolRunTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.authorization = self.root / "authorization.txt"
        self.authorization.write_text("signed authorization\n", encoding="utf-8")
        self.project = self.root / "project"
        init_project(
            name="Tool Wrapper",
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

    def test_successful_tool_run_records_evidence(self):
        result = run_tool(
            project_path=self.project,
            stage="recon",
            skill="recon-osint",
            tool="printf",
            tool_version="system",
            target="example.com",
            command="printf tool-output",
            timeout_seconds=10,
        )
        self.assertEqual(result.status, "success")
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.evidence_id, "EV-0001")

        raw_path = self.project / result.raw_output_path
        self.assertTrue(raw_path.is_file())
        raw = raw_path.read_text(encoding="utf-8")
        self.assertIn("command: printf tool-output", raw)
        self.assertIn("exit_code: 0", raw)
        self.assertIn("tool-output", raw)

        index = json.loads(
            (self.project / "evidence" / "evidence-index.json").read_text(encoding="utf-8")
        )
        self.assertEqual(index["records"][0]["tool"], "printf")
        self.assertEqual(index["records"][0]["target"], "example.com")

    def test_failed_tool_run_still_records_evidence(self):
        result = run_tool(
            project_path=self.project,
            stage="recon",
            skill="recon-osint",
            tool="false",
            tool_version="system",
            target="example.com",
            command="false",
            timeout_seconds=10,
            result_summary="controlled failure",
        )
        self.assertEqual(result.status, "failure")
        self.assertNotEqual(result.exit_code, 0)
        self.assertEqual(result.evidence_id, "EV-0001")

        evidence = json.loads(
            (self.project / "evidence" / "evidence-index.json").read_text(encoding="utf-8")
        )["records"][0]
        self.assertEqual(evidence["judgement"], "failure")
        self.assertEqual(evidence["result_summary"], "controlled failure")

    def test_tool_name_must_match_executable(self):
        with self.assertRaises(ToolRunError):
            run_tool(
                project_path=self.project,
                stage="recon",
                skill="recon-osint",
                tool="nmap",
                tool_version="7.94",
                target="example.com",
                command="printf mismatch",
                timeout_seconds=10,
            )

    def test_shell_wrapper_is_rejected(self):
        with self.assertRaises(ToolRunError):
            run_tool(
                project_path=self.project,
                stage="recon",
                skill="recon-osint",
                tool="bash",
                tool_version="system",
                target="example.com",
                command="bash -c 'printf output'",
                timeout_seconds=10,
            )

    def test_out_of_scope_target_is_rejected(self):
        with self.assertRaises(ToolRunError):
            run_tool(
                project_path=self.project,
                stage="recon",
                skill="recon-osint",
                tool="printf",
                tool_version="system",
                target="outside.example.net",
                command="printf output",
                timeout_seconds=10,
            )

    def test_stage_order_is_enforced(self):
        with self.assertRaises(ToolRunError):
            run_tool(
                project_path=self.project,
                stage="exploitation",
                skill="exploit-development",
                tool="printf",
                tool_version="system",
                target="example.com",
                command="printf output",
                timeout_seconds=10,
                human_approval="APPROVAL-001",
            )

    def test_high_risk_tool_requires_approval(self):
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
                timeout_seconds=10,
                human_approval=None,
            )
        with self.assertRaises(ToolRunError):
            run_tool(
                project_path=self.project,
                stage="exploitation",
                skill="exploit-development",
                tool="printf",
                tool_version="system",
                target="example.com",
                command="printf output",
                timeout_seconds=10,
            )
