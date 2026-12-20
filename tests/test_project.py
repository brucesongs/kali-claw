import json
import tempfile
import unittest
from pathlib import Path

from kali_claw.project import ProjectError, init_project, load_project
from kali_claw.schemas import STAGE_REQUIREMENTS, validate_project_document
from tests.authorization_windows import active_authorization_window


class ProjectInitializationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.authorization = self.root / "authorization.txt"
        self.authorization.write_text("signed authorization\n", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def test_init_creates_workspace_and_required_files(self):
        output = self.root / "project"
        result = init_project(
            name="Example Web Test",
            client="Example Client",
            output=str(output),
            target_type="web",
            scope_values=["example.com", "example.com"],
            scope_file=None,
            authorization_file=str(self.authorization),
            start_time=active_authorization_window()[0],
            end_time=active_authorization_window()[1],
            emergency_contact="Security duty desk",
            prohibited_actions=["destructive testing"],
        )

        self.assertEqual(result, output)
        for relative_path in (
            "project.json",
            "scope.md",
            "authorization.md",
            "status.json",
            "status.md",
            "assets",
            "recon",
            "threat-model",
            "vulnerabilities",
            "verification",
            "exploitation",
            "post-exploitation",
            "evidence/tool-runs",
            "report/technical-findings",
            "djcp",
            "retest",
        ):
            self.assertTrue((output / relative_path).exists(), relative_path)

        document = load_project(output)
        validate_project_document(document)
        self.assertEqual(document["target"]["assets"], ["example.com"])
        self.assertEqual(document["methodology"], {"international": "PTES", "domestic": "DJCP"})

    def test_init_rejects_empty_scope(self):
        with self.assertRaises(ProjectError):
            init_project(
                name="No Scope",
                client="Client",
                output=str(self.root / "empty"),
                target_type="web",
                scope_values=[],
                scope_file=None,
                authorization_file=str(self.authorization),
                start_time=active_authorization_window()[0],
                end_time=active_authorization_window()[1],
                emergency_contact="Contact",
                prohibited_actions=[],
            )

    def test_init_rejects_bad_time_window(self):
        start_time, end_time = active_authorization_window()
        with self.assertRaises(ProjectError):
            init_project(
                name="Bad Window",
                client="Client",
                output=str(self.root / "bad-window"),
                target_type="web",
                scope_values=["example.com"],
                scope_file=None,
                authorization_file=str(self.authorization),
                start_time=end_time,
                end_time=start_time,
                emergency_contact="Contact",
                prohibited_actions=[],
            )

    def test_scope_file_supports_object_with_scope_array(self):
        scope_file = self.root / "scope.json"
        scope_file.write_text(json.dumps({"scope": ["example.com", "api.example.com"]}), encoding="utf-8")
        output = self.root / "project"
        init_project(
            name="Scope File",
            client="Client",
            output=str(output),
            target_type="web",
            scope_values=[],
            scope_file=str(scope_file),
            authorization_file=str(self.authorization),
            start_time=active_authorization_window()[0],
            end_time=active_authorization_window()[1],
            emergency_contact="Contact",
            prohibited_actions=[],
        )
        document = load_project(output)
        self.assertEqual(document["target"]["assets"], ["example.com", "api.example.com"])


class SchemaTests(unittest.TestCase):
    def test_all_workflow_stages_have_required_artifacts(self):
        self.assertEqual(len(STAGE_REQUIREMENTS), 10)
        for stage, artifacts in STAGE_REQUIREMENTS.items():
            with self.subTest(stage=stage):
                self.assertTrue(artifacts)
