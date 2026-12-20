import tempfile
import unittest
from pathlib import Path

from kali_claw.cli import run_cli
from tests.authorization_windows import active_authorization_window


class ToolCLITests(unittest.TestCase):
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
                "Tool CLI",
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

    def test_tool_run_records_evidence_and_keeps_stage_open(self):
        code = run_cli(
            [
                "tool",
                "run",
                "--project",
                str(self.project),
                "--stage",
                "recon",
                "--skill",
                "recon-osint",
                "--tool",
                "printf",
                "--tool-version",
                "system",
                "--target",
                "example.com",
                "--command",
                "printf tool-output",
                "--timeout",
                "10",
            ]
        )
        self.assertEqual(code, 0)
        status = (self.project / "status.json").read_text(encoding="utf-8")
        self.assertIn('"evidence_count": 1', status)
        self.assertIn('"current_stage": "recon"', status)

    def test_tool_run_failure_returns_error_code(self):
        code = run_cli(
            [
                "tool",
                "run",
                "--project",
                str(self.project),
                "--stage",
                "recon",
                "--skill",
                "recon-osint",
                "--tool",
                "false",
                "--tool-version",
                "system",
                "--target",
                "example.com",
                "--command",
                "false",
                "--timeout",
                "10",
                "--result-summary",
                "controlled failure",
            ]
        )
        self.assertEqual(code, 2)
        status = (self.project / "status.json").read_text(encoding="utf-8")
        self.assertIn('"evidence_count": 1', status)
