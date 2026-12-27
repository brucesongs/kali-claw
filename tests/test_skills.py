import tempfile
import unittest
import json
from pathlib import Path

from kali_claw.cli import run_cli
from kali_claw.project import init_project
from kali_claw.schemas import STAGE_REQUIREMENTS, TARGET_TYPES
from kali_claw.skills import (
    SkillSelectionError,
    build_stage_prompt,
    recommend_skill,
    select_skill,
    skill_catalog_rows,
)
from kali_claw.stage_runner import run_stage
from tests.authorization_windows import active_authorization_window


class SkillSelectionTests(unittest.TestCase):
    def test_every_target_type_and_stage_has_a_recommendation(self):
        for target_type in TARGET_TYPES:
            for stage in STAGE_REQUIREMENTS:
                with self.subTest(target_type=target_type, stage=stage):
                    recommendation = recommend_skill(target_type=target_type, stage=stage)
                    self.assertEqual(recommendation.target_type, target_type)
                    self.assertEqual(recommendation.stage, stage)
                    self.assertTrue(recommendation.skill)
                    self.assertIn(recommendation.primary_artifact, STAGE_REQUIREMENTS[stage])

    def test_target_type_changes_recommended_skill(self):
        web = recommend_skill(target_type="web", stage="asset-mapping")
        cloud = recommend_skill(target_type="cloud", stage="asset-mapping")
        self.assertEqual(web.skill, "api-security")
        self.assertEqual(cloud.skill, "cloud-security")

    def test_ai_agent_target_uses_agentic_workflow_skills(self):
        expected = {
            "asset-mapping": "mcp-plugin-integrity-audit",
            "vuln-analysis": "agentic-identity-trust-abuse",
            "exploitation": "inter-agent-protocol-abuse",
            "post-exploitation": "agentic-attack-forensics",
        }
        for stage, skill in expected.items():
            recommendation = recommend_skill(target_type="ai-agent", stage=stage)
            self.assertEqual(recommendation.skill, skill)

    def test_ai_agent_stage_prompt_contains_target_and_skill(self):
        project = {
            "project_id": "P-AGENT",
            "client": "Client",
            "target": {"type": "ai-agent", "assets": ["agent://finance-assistant"]},
        }
        recommendation = recommend_skill(target_type="ai-agent", stage="asset-mapping")
        prompt = build_stage_prompt(
            project=project,
            stage="asset-mapping",
            skill=recommendation.skill,
            target="agent://finance-assistant",
            recommendation=recommendation,
        )
        self.assertIn("Target type: `ai-agent`", prompt)
        self.assertIn("mcp-plugin-integrity-audit", prompt)
        self.assertIn("assets/attack-surface.md", prompt)

    def test_catalog_rows_can_filter_one_stage(self):
        rows = skill_catalog_rows(target_type="network", stage="vuln-analysis")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].skill, "network-pentest")

    def test_operator_override_is_preserved_and_marked(self):
        project = {
            "project_id": "P-TEST",
            "client": "Client",
            "target": {"type": "web", "assets": ["example.com"]},
        }
        recommendation = select_skill(
            project=project, stage="recon", requested_skill="custom-skill"
        )
        self.assertEqual(recommendation.skill, "custom-skill")
        self.assertEqual(recommendation.source, "operator-override")

    def test_empty_operator_override_is_rejected(self):
        project = {
            "project_id": "P-TEST",
            "client": "Client",
            "target": {"type": "web", "assets": ["example.com"]},
        }
        with self.assertRaises(SkillSelectionError):
            select_skill(project=project, stage="recon", requested_skill="   ")

    def test_stage_prompt_contains_evidence_and_safety_contract(self):
        project = {
            "project_id": "P-TEST",
            "client": "Client",
            "target": {"type": "cloud", "assets": ["example.com"]},
        }
        recommendation = recommend_skill(target_type="cloud", stage="asset-mapping")
        prompt = build_stage_prompt(
            project=project,
            stage="asset-mapping",
            skill=recommendation.skill,
            target="example.com",
            recommendation=recommendation,
        )
        self.assertIn("# kali-claw Stage Prompt", prompt)
        self.assertIn("cloud-security", prompt)
        self.assertIn("assets/attack-surface.md", prompt)
        self.assertIn("Evidence Contract", prompt)
        self.assertIn("Safety Boundaries", prompt)
        self.assertIn("kali-claw artifact submit", prompt)
        self.assertIn("Do not claim that no vulnerabilities exist", prompt)


class SkillCLITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.authorization = self.root / "authorization.txt"
        self.authorization.write_text("signed authorization\n", encoding="utf-8")
        self.project = self.root / "project"
        init_project(
            name="Skill CLI",
            client="Client",
            output=str(self.project),
            target_type="cloud",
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

    def test_skill_recommend_uses_project_target_type(self):
        code = run_cli(
            [
                "skill",
                "recommend",
                "--project",
                str(self.project),
                "--stage",
                "asset-mapping",
            ]
        )
        self.assertEqual(code, 0)

    def test_skill_list_target_type_does_not_require_project(self):
        code = run_cli(
            [
                "skill",
                "list",
                "--target-type",
                "cloud",
                "--stage",
                "asset-mapping",
            ]
        )
        self.assertEqual(code, 0)

    def test_skill_prompt_generates_target_aware_prompt(self):
        code = run_cli(
            [
                "skill",
                "prompt",
                "--project",
                str(self.project),
                "--stage",
                "asset-mapping",
                "--target",
                "example.com",
            ]
        )
        self.assertEqual(code, 0)

    def test_skill_prompt_rejects_out_of_scope_target(self):
        code = run_cli(
            [
                "skill",
                "prompt",
                "--project",
                str(self.project),
                "--stage",
                "asset-mapping",
                "--target",
                "outside.example.net",
            ]
        )
        self.assertEqual(code, 2)

    def test_stage_runner_records_target_aware_skill(self):
        run_stage(
            project_path=self.project,
            stage="recon",
            agent_name="stub",
            skill=None,
            target="example.com",
            timeout_seconds=60,
            human_approval=None,
        )
        result = run_stage(
            project_path=self.project,
            stage="asset-mapping",
            agent_name="stub",
            skill=None,
            target="example.com",
            timeout_seconds=60,
            human_approval=None,
        )
        self.assertEqual(result.skill, "cloud-security")
        evidence = json.loads(
            (self.project / "evidence" / "evidence-index.json").read_text(encoding="utf-8")
        )
        self.assertEqual(evidence["records"][-1]["skill"], "cloud-security")


if __name__ == "__main__":
    unittest.main()
