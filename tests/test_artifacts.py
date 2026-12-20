import tempfile
import unittest
from unittest import mock
from pathlib import Path
import json

from kali_claw.artifacts import ArtifactError, submit_artifact
from kali_claw.agents.base import AgentResult
from kali_claw.cli import run_cli
from kali_claw.evidence import EvidenceError, EvidenceStore
from kali_claw.project import init_project
from kali_claw.report import generate_report
from kali_claw.stage_runner import StageRunError, run_stage
from tests.authorization_windows import active_authorization_window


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
            start_time=active_authorization_window()[0],
            end_time=active_authorization_window()[1],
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

    def test_submit_content_binds_artifact_to_evidence_record(self):
        result = submit_artifact(
            project_path=self.project,
            stage="recon",
            destination="recon/recon-report.md",
            content="# Recon Report\n\nBrokered artifact.\n",
        )

        index = json.loads(
            (self.project / "evidence" / "evidence-index.json").read_text(encoding="utf-8")
        )
        record = index["records"][0]
        self.assertEqual(result.evidence_id, record["evidence_id"])
        self.assertEqual(record["source"], "artifact-submit")
        self.assertEqual(record["raw_output_path"], result.destination)
        self.assertEqual(record["hash"], result.sha256)
        self.assertEqual(record["artifact"], {
            "path": result.destination,
            "sha256": result.sha256,
            "size_bytes": result.size_bytes,
        })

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

    def test_failed_evidence_binding_rolls_back_artifact(self):
        target = self.project / "recon" / "recon-report.md"
        with mock.patch.object(
            EvidenceStore,
            "add_artifact_record",
            side_effect=EvidenceError("index write failed"),
        ):
            with self.assertRaises(ArtifactError):
                submit_artifact(
                    project_path=self.project,
                    stage="recon",
                    destination="recon/recon-report.md",
                    content="temporary artifact\n",
                )

        self.assertFalse(target.exists())
        self.assertFalse(list((self.project / "recon").glob(".*.pending")))
        self.assertFalse((self.project / "evidence" / "evidence-index.json").exists())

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

    def test_high_risk_artifact_evidence_keeps_human_approval(self):
        for stage, destination, content, approval in (
            ("recon", "recon/recon-report.md", "# Recon", None),
            ("recon", "assets/asset-inventory.json", "{}", None),
            ("asset-mapping", "assets/attack-surface.md", "# Surface", None),
            ("threat-model", "threat-model/threat-model.md", "# Threat", None),
            ("threat-model", "threat-model/test-paths.md", "# Paths", None),
            ("vuln-analysis", "vulnerabilities/candidate-list.json", "[]", None),
            ("vuln-analysis", "vulnerabilities/finding-registry.json", "{}", None),
            ("vuln-verification", "verification/verification-result.json", "{}", None),
            ("exploitation", "exploitation/exploitation-evidence.md", "# Exploit", "APPROVAL-001"),
        ):
            submit_artifact(
                project_path=self.project,
                stage=stage,
                destination=destination,
                content=content,
                human_approval=approval,
            )

        index = json.loads(
            (self.project / "evidence" / "evidence-index.json").read_text(encoding="utf-8")
        )
        record = index["records"][-1]
        self.assertEqual(record["stage"], "exploitation")
        self.assertEqual(record["human_approval"], "APPROVAL-001")
        self.assertEqual(record["artifact"]["path"], "exploitation/exploitation-evidence.md")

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
                active_authorization_window()[0],
                "--end-time",
                active_authorization_window()[1],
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
        self.assertIn('"evidence_count": 1', status)

    def test_cli_reports_bound_evidence_id(self):
        import contextlib
        import io

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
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
        self.assertIn("Evidence: EV-0001", output.getvalue())


class ArtifactEvidenceReportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.authorization = self.root / "authorization.txt"
        self.authorization.write_text("signed authorization\n", encoding="utf-8")
        self.project = self.root / "project"
        init_project(
            name="Artifact Evidence Report",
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

    def test_report_includes_artifact_evidence_traceability(self):
        submissions = []
        for stage, destination, content, approval in (
            ("recon", "recon/recon-report.md", "# Recon", None),
            ("recon", "assets/asset-inventory.json", "{}", None),
            ("asset-mapping", "assets/attack-surface.md", "# Surface", None),
            ("threat-model", "threat-model/threat-model.md", "# Threat", None),
            ("threat-model", "threat-model/test-paths.md", "# Paths", None),
            ("vuln-analysis", "vulnerabilities/candidate-list.json", "[]", None),
            ("vuln-analysis", "vulnerabilities/finding-registry.json", "{}", None),
            ("vuln-verification", "verification/verification-result.json", "{}", None),
            ("exploitation", "exploitation/exploitation-evidence.md", "# Exploit", "APPROVAL-001"),
            ("post-exploitation", "post-exploitation/impact-evidence.md", "# Impact", "APPROVAL-002"),
        ):
            submissions.append(
                submit_artifact(
                    project_path=self.project,
                    stage=stage,
                    destination=destination,
                    content=content,
                    human_approval=approval,
                )
            )

        generated = generate_report(self.project)
        final_report = generated.final_report.read_text(encoding="utf-8")
        artifact_trail = generated.artifact_trail.read_text(encoding="utf-8")
        self.assertIn("## Artifact Trail", final_report)
        self.assertIn("recon/recon-report.md", final_report)
        self.assertIn("EV-0001", final_report)
        self.assertIn(submissions[0].sha256, final_report)
        self.assertIn("exploitation/exploitation-evidence.md", artifact_trail)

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
