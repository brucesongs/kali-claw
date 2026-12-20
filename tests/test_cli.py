import tempfile
import unittest
import json
import os
from pathlib import Path

from kali_claw.cli import run_cli
from tests.authorization_windows import active_authorization_window


class WorkbenchCLITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.authorization = self.root / "authorization.txt"
        self.authorization.write_text("signed authorization\n", encoding="utf-8")
        self.project = self.root / "project"

    def tearDown(self):
        self.temp.cleanup()

    def test_project_init_and_status(self):
        init_code = run_cli(
            [
                "project",
                "init",
                "--name",
                "CLI Project",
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
        self.assertEqual(init_code, 0)
        self.assertTrue(self.project.is_dir())

        status_code = run_cli(["project", "status", "--project", str(self.project)])
        self.assertEqual(status_code, 0)

    def test_project_init_uses_authorization_profile(self):
        profile_path = self.root / ".kali-claw" / "authorization-profile.json"
        profile_path.parent.mkdir(parents=True, exist_ok=True)
        profile_path.write_text(
            "\n".join(
                [
                    "{",
                    '  "authorization_file": ' + json.dumps(str(self.authorization)) + ",",
                    '  "start_time": "2026-12-05T09:00:00+08:00",',
                    '  "end_time": "2026-12-05T18:00:00+08:00",',
                    '  "emergency_contact": "Duty desk"',
                    "}",
                ]
            ),
            encoding="utf-8",
        )

        code = run_cli(
            [
                "project",
                "init",
                "--name",
                "Profile Project",
                "--client",
                "Client",
                "--output",
                str(self.root / "profile-project"),
                "--target-type",
                "web",
                "--scope",
                "example.com",
                "--authorization-profile",
                str(profile_path),
            ]
        )
        self.assertEqual(code, 0)
        self.assertTrue((self.root / "profile-project").is_dir())

    def test_project_init_ctf_mode_generates_authorization(self):
        previous_cwd = Path.cwd()
        os.chdir(self.root)
        try:
            code = run_cli(
                [
                    "project",
                    "init",
                    "--name",
                    "CTF Project",
                    "--client",
                    "CTF",
                    "--output",
                    "ctf-project",
                    "--target-type",
                    "web",
                    "--scope",
                    "example.com",
                    "--ctf",
                ]
            )
        finally:
            os.chdir(previous_cwd)
        self.assertEqual(code, 0)
        self.assertTrue((self.root / "ctf-project").is_dir())
        self.assertTrue(list((self.root / ".kali-claw").glob("ctf-authorization-*.txt")))

    def test_project_init_lab_mode_generates_authorization(self):
        previous_cwd = Path.cwd()
        os.chdir(self.root)
        try:
            code = run_cli(
                [
                    "project",
                    "init",
                    "--name",
                    "Lab Project",
                    "--client",
                    "Lab",
                    "--output",
                    "lab-project",
                    "--target-type",
                    "web",
                    "--scope",
                    "example.com",
                    "--lab",
                ]
            )
        finally:
            os.chdir(previous_cwd)
        self.assertEqual(code, 0)
        self.assertTrue((self.root / "lab-project").is_dir())
        self.assertTrue(list((self.root / ".kali-claw").glob("lab-authorization-*.txt")))

    def test_project_status_returns_error_without_project(self):
        code = run_cli(["project", "status", "--project", str(self.root / "missing")])
        self.assertEqual(code, 2)

    def test_stage_list_outputs_all_stages(self):
        code = run_cli(["stage", "list"])
        self.assertEqual(code, 0)

    def test_evidence_add_updates_status(self):
        run_cli(
            [
                "project",
                "init",
                "--name",
                "Evidence CLI",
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
        raw_output = self.root / "tool.txt"
        raw_output.write_text("raw output\n", encoding="utf-8")
        code = run_cli(
            [
                "evidence",
                "add",
                "--project",
                str(self.project),
                "--stage",
                "recon",
                "--skill",
                "recon-osint",
                "--tool",
                "nmap",
                "--tool-version",
                "7.94",
                "--target",
                "example.com",
                "--command",
                "nmap example.com",
                "--raw-output",
                str(raw_output),
                "--result-summary",
                "Host confirmed",
                "--judgement",
                "asset-confirmed",
            ]
        )
        self.assertEqual(code, 0)
        status = (self.project / "status.json").read_text(encoding="utf-8")
        self.assertIn('"evidence_count": 1', status)
