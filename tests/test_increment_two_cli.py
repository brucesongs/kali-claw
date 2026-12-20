import tempfile
import unittest
from pathlib import Path

from kali_claw.cli import run_cli
from tests.authorization_windows import active_authorization_window


class IncrementTwoCLITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.authorization = self.root / "authorization.txt"
        self.authorization.write_text("signed authorization\n", encoding="utf-8")
        self.project = self.root / "project"
        run_cli(
            [
                "project",
                "init",
                "--name",
                "Increment Two CLI",
                "--client",
                "Client",
                "--output",
                str(self.project),
                "--target-type",
                "web",
                "--scope",
                "example.com",
                "--authorization-file",
                str(self.authorization),
                "--start-time",
                active_authorization_window()[0],
                "--end-time",
                active_authorization_window()[1],
                "--emergency-contact",
                "Duty desk",
            ]
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_manual_run_creates_task_and_evidence(self):
        code = run_cli(
            [
                "run",
                "recon",
                "--project",
                str(self.project),
                "--agent",
                "manual",
            ]
        )
        self.assertEqual(code, 0)
        self.assertTrue((self.project / "stages" / "recon" / "manual-task.md").is_file())
        status = (self.project / "status.json").read_text(encoding="utf-8")
        self.assertIn('"evidence_count": 1', status)

    def test_stub_run_advances_recon_stage(self):
        code = run_cli(
            [
                "run",
                "recon",
                "--project",
                str(self.project),
                "--agent",
                "stub",
            ]
        )
        self.assertEqual(code, 0)
        self.assertTrue((self.project / "recon" / "recon-report.md").is_file())
        status = (self.project / "status.json").read_text(encoding="utf-8")
        self.assertIn('"current_stage": "asset-mapping"', status)

    def test_finding_add_requires_real_evidence(self):
        code = run_cli(
            [
                "finding",
                "add",
                "--project",
                str(self.project),
                "--title",
                "Missing evidence",
                "--risk",
                "high",
                "--asset",
                "example.com",
                "--skill",
                "web-sqli",
                "--evidence",
                "EV-9999",
            ]
        )
        self.assertEqual(code, 2)

    def test_report_generate_rejects_early_project(self):
        code = run_cli(["report", "generate", "--project", str(self.project)])
        self.assertEqual(code, 2)

    def test_scope_check_accepts_authorized_target(self):
        code = run_cli(
            [
                "scope",
                "check",
                "--project",
                str(self.project),
                "--target",
                "https://example.com",
            ]
        )
        self.assertEqual(code, 0)

    def test_scope_check_rejects_out_of_scope_target(self):
        code = run_cli(
            [
                "scope",
                "check",
                "--project",
                str(self.project),
                "--target",
                "outside.example.net",
            ]
        )
        self.assertEqual(code, 1)

    def test_retest_run_rejects_early_project(self):
        raw_output = self.root / "retest.txt"
        raw_output.write_text("retest output\n", encoding="utf-8")
        code = run_cli(
            [
                "retest",
                "run",
                "--project",
                str(self.project),
                "--finding",
                "F-0001",
                "--verdict",
                "remediated",
                "--result-summary",
                "fixed",
                "--raw-output",
                str(raw_output),
            ]
        )
        self.assertEqual(code, 2)
