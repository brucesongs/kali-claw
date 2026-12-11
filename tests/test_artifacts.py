import tempfile
import unittest
from unittest import mock
from pathlib import Path

from kali_claw.artifacts import ArtifactError, submit_artifact
from kali_claw.agents.base import AgentResult
from kali_claw.cli import run_cli
from kali_claw.project import init_project
from kali_claw.stage_runner import StageRunError, run_stage


class ArtifactBrokerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.authorization = self.root / "authorization.txt"
        self.authorization.write_text("signed authorization\n", encoding="utf-8")
        self.project = self.root / "project"
        init_project(
            name="Artifact Broker",
            client="Client",
            output=str(self.project),
            target_type="web",
            scope_values=["example.com"],
            scope_file=None,
            authorization_file=str(self.authorization),
            start_time="2026-12-12T09:00:00+08:00",
            end_time="2026-12-12T18:00:00+08:00",
            emergency_contact="Duty desk",
            prohibited_actions=[],
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_submit_content_creates_required_artifact(self):
        result = submit_artifact(
            project_path=self.project,
            stage="recon",
            destination="recon/recon-report.md",
            content="# Recon Report\n\nBrokered artifact.\n",
        )
        target = self.project / "recon" / "recon-report.md"
        self.assertTrue(target.is_file())
        self.assertIn("Brokered artifact.", target.read_text(encoding="utf-8"))
        self.assertEqual(result.size_bytes, target.stat().st_size)
        self.assertTrue(result.sha256.startswith("sha256:"))

    def test_submit_file_creates_required_artifact(self):
        source = self.root / "asset-inventory.json"
        source.write_text('{"assets": []}\n', encoding="utf-8")
        result = submit_artifact(
            project_path=self.project,
            stage="recon",
            destination="assets/asset-inventory.json",
            content_file=source,
        )
        self.assertTrue((self.project / "assets" / "asset-inventory.json").is_file())
        self.assertTrue(result.sha256.startswith("sha256:"))

    def test_destination_must_be_a_required_stage_artifact(self):
        with self.assertRaises(ArtifactError):
            submit_artifact(
                project_path=self.project,
                stage="recon",
                destination="evidence/unexpected.txt",
                content="unexpected",
            )

    def test_stage_must_be_current(self):
        with self.assertRaises(ArtifactError):
            submit_artifact(
                project_path=self.project,
                stage="asset-mapping",
                destination="assets/attack-surface.md",
                content="not current",
            )

    def test_existing_artifact_is_not_replaced(self):
        submit_artifact(
            project_path=self.project,
            stage="recon",
            destination="recon/recon-report.md",
            content="first",
        )
        with self.assertRaises(ArtifactError):
            submit_artifact(
                project_path=self.project,
                stage="recon",
                destination="recon/recon-report.md",
                content="second",
            )

    def test_content_and_content_file_are_mutually_exclusive(self):
        source = self.root / "source.txt"
        source.write_text("source\n", encoding="utf-8")
        with self.assertRaises(ArtifactError):
            submit_artifact(
                project_path=self.project,
                stage="recon",
                destination="recon/recon-report.md",
                content="inline",
                content_file=source,
            )

    def test_high_risk_stage_requires_human_approval(self):
        # Move the project to exploitation by creating the earlier required artifacts.
        for stage, destination, content in (
            ("recon", "recon/recon-report.md", "# Recon"),
            ("recon", "assets/asset-inventory.json", "{}"),
            ("asset-mapping", "assets/attack-surface.md", "# Surface"),
            ("threat-model", "threat-model/threat-model.md", "# Threat"),
            ("threat-model", "threat-model/test-paths.md", "# Paths"),
            ("vuln-analysis", "vulnerabilities/candidate-list.json", "[]"),
            ("vuln-analysis", "vulnerabilities/finding-registry.json", "{}"),
            ("vuln-verification", "verification/verification-result.json", "{}"),
        ):
            submit_artifact(
                project_path=self.project,
                stage=stage,
                destination=destination,
                content=content,
            )
        with self.assertRaises(ArtifactError):
            submit_artifact(
                project_path=self.project,
                stage="exploitation",
                destination="exploitation/exploitation-evidence.md",
                content="# Impact",
            )

    def test_external_agent_cannot_return_direct_artifacts(self):
        class FakeAdapter:
            def __init__(self, policy):
                self.policy = policy

            def run(self, request):
                return AgentResult(
                    agent="claude-code",
                    status="success",
                    raw_output="direct artifact attempt\n",
                    summary="direct artifact attempt",
                    artifacts={"recon/recon-report.md": "# Direct"},
                )

        with mock.patch("kali_claw.stage_runner.get_agent_adapter", return_value=FakeAdapter):
            with self.assertRaises(StageRunError):
                run_stage(
                    project_path=self.project,
                    stage="recon",
                    agent_name="claude-code",
                    skill=None,
                    target="example.com",
                    timeout_seconds=30,
                    human_approval=None,
                )
        self.assertFalse((self.project / "recon" / "recon-report.md").exists())


class ArtifactCLITests(unittest.TestCase):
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
                "Artifact CLI",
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
                "2026-12-12T09:00:00+08:00",
                "--end-time",
                "2026-12-12T18:00:00+08:00",
                "--emergency-contact",
                "Duty desk",
            ]
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_cli_submits_artifact_and_refreshes_status(self):
        code = run_cli(
            [
                "artifact",
                "submit",
                "--project",
                str(self.project),
                "--stage",
                "recon",
                "--destination",
                "recon/recon-report.md",
                "--content",
                "# Recon Report\n",
            ]
        )
        self.assertEqual(code, 0)
        self.assertTrue((self.project / "recon" / "recon-report.md").is_file())
        status = (self.project / "status.json").read_text(encoding="utf-8")
        self.assertIn('"current_stage": "recon"', status)

    def test_cli_rejects_unexpected_destination(self):
        code = run_cli(
            [
                "artifact",
                "submit",
                "--project",
                str(self.project),
                "--stage",
                "recon",
                "--destination",
                "evidence/unexpected.txt",
                "--content",
                "unexpected",
            ]
        )
        self.assertEqual(code, 2)
