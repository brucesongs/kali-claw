import tempfile
import unittest
from pathlib import Path

from kali_claw.project import init_project
from kali_claw.state import build_status, refresh_status
from tests.authorization_windows import active_authorization_window


class ProjectStateMachineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.authorization = self.root / "authorization.txt"
        self.authorization.write_text("signed authorization\n", encoding="utf-8")
        self.project = self.root / "project"
        init_project(
            name="State Machine",
            client="Client",
            output=str(self.project),
            target_type="web",
            scope_values=["example.com"],
            scope_file=None,
            authorization_file=str(self.authorization),
            start_time=active_authorization_window()[0],
            end_time=active_authorization_window()[1],
            emergency_contact="Contact",
            prohibited_actions=[],
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_initial_state_is_recon_after_project_scope(self):
        snapshot = build_status(self.project)
        self.assertEqual(snapshot.current_stage, "recon")
        self.assertEqual(snapshot.completed_stages, ["project-scope"])
        self.assertFalse(snapshot.blocked)
        self.assertEqual(
            [item.path for item in snapshot.missing_artifacts],
            ["recon/recon-report.md", "assets/asset-inventory.json"],
        )

    def test_missing_authorization_blocks_workflow(self):
        self.authorization.unlink()
        snapshot = build_status(self.project)
        self.assertEqual(snapshot.authorization_status, "missing")
        self.assertTrue(snapshot.blocked)
        self.assertIn("authorization document not found", snapshot.blocked_reason)

    def test_authorization_hash_mismatch_blocks_workflow(self):
        self.authorization.write_text("changed authorization\n", encoding="utf-8")
        snapshot = build_status(self.project)
        self.assertEqual(snapshot.authorization_status, "hash-mismatch")
        self.assertTrue(snapshot.blocked)

    def test_refresh_status_writes_json_and_markdown(self):
        snapshot = refresh_status(self.project)
        self.assertTrue((self.project / "status.json").is_file())
        self.assertTrue((self.project / "status.md").is_file())
        document = (self.project / "status.json").read_text(encoding="utf-8")
        self.assertIn('"current_stage": "recon"', document)
        self.assertEqual(snapshot.evidence_count, 0)

    def test_stage_completion_is_artifact_driven(self):
        (self.project / "recon").mkdir(exist_ok=True)
        (self.project / "recon" / "recon-report.md").write_text("report\n", encoding="utf-8")
        (self.project / "assets").mkdir(exist_ok=True)
        (self.project / "assets" / "asset-inventory.json").write_text('{"assets": []}\n', encoding="utf-8")
        snapshot = build_status(self.project)
        self.assertIn("recon", snapshot.completed_stages)
        self.assertEqual(snapshot.current_stage, "asset-mapping")
