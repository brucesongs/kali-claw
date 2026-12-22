import tempfile
import unittest
import hashlib
from pathlib import Path

from kali_claw.authorization_audit import AuthorizationAuditStore
from kali_claw.authorization_renewal import (
    AuthorizationRenewalError,
    renew_authorization,
)
from kali_claw.evidence import EvidenceError, EvidenceStore
from kali_claw.findings import FindingRegistry
from kali_claw.project import init_project, load_project
from kali_claw.report import generate_report
from kali_claw.retest import RetestError, run_retest
from kali_claw.stage_runner import run_stage
from tests.authorization_windows import (
    active_authorization_window,
    expired_authorization_window,
)


class AuthorizationRenewalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.authorization = self.root / "authorization.txt"
        self.authorization.write_text("signed authorization\n", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def _project(self, name: str, mode: str = "external", window=None):
        start_time, end_time = window or active_authorization_window()
        return init_project(
            name=name,
            client="Client",
            output=str(self.root / name.lower().replace(" ", "-")),
            target_type="web",
            scope_values=["example.com"],
            scope_file=None,
            authorization_file=str(self.authorization),
            authorization_mode=mode,
            start_time=start_time,
            end_time=end_time,
            emergency_contact="Duty desk",
            prohibited_actions=[],
        )

    def test_renewal_preserves_old_record_and_extends_audit_chain(self):
        project = self._project("Renewal")
        old_document = load_project(project)
        old_authorization = Path(old_document["authorization"]["document"])
        old_hash = old_document["authorization"]["sha256"]

        start_time, end_time = active_authorization_window()
        result = renew_authorization(
            project_path=project,
            start_time=start_time,
            end_time=end_time,
            authorization_content="renewed signed authorization\n",
        )

        self.assertTrue(old_authorization.is_file())
        current_old_hash = f"sha256:{hashlib.sha256(old_authorization.read_bytes()).hexdigest()}"
        self.assertEqual(old_hash, current_old_hash)
        self.assertNotEqual(result.authorization_file, old_authorization)
        self.assertTrue(result.authorization_file.is_file())
        self.assertEqual(result.mode, "external")

        document = load_project(project)
        self.assertEqual(document["authorization"]["document"], str(result.authorization_file))
        self.assertEqual(document["authorization"]["sha256"], result.authorization_hash)
        self.assertEqual(document["authorization"]["mode"], "external")

        records = AuthorizationAuditStore(project).read()
        self.assertGreaterEqual(len(records), 2)
        self.assertEqual(records[-1]["event"], "authorization-renewed")
        self.assertEqual(records[-1]["event_id"], result.audit_event_id)

    def test_renewal_supports_all_authorization_modes(self):
        for mode in ("external", "web-local", "ctf", "lab", "profile"):
            with self.subTest(mode=mode):
                project = self._project(f"Mode {mode}", mode=mode)
                start_time, end_time = active_authorization_window()
                result = renew_authorization(
                    project_path=project,
                    start_time=start_time,
                    end_time=end_time,
                    authorization_content=f"renewed {mode} authorization\n",
                )
                self.assertEqual(result.mode, mode)
                self.assertEqual(load_project(project)["authorization"]["mode"], mode)

    def test_renewal_rejects_invalid_time_window(self):
        project = self._project("Invalid Renewal")
        start_time, end_time = active_authorization_window()
        with self.assertRaises(AuthorizationRenewalError):
            renew_authorization(
                project_path=project,
                start_time=end_time,
                end_time=start_time,
                authorization_content="invalid renewal\n",
            )

    def test_audit_export_reports_hash_chain_result(self):
        project = self._project("Audit Export")
        store = AuthorizationAuditStore(project)
        export = store.export()
        self.assertTrue(export["hash_chain_valid"])
        self.assertGreaterEqual(export["event_count"], 1)
        self.assertIsInstance(export["records"], list)

    def test_expired_authorization_still_allows_report_but_blocks_execution(self):
        project = self._project("Report Boundary")
        for stage in (
            "recon",
            "asset-mapping",
            "threat-model",
            "vuln-analysis",
            "vuln-verification",
        ):
            run_stage(
                project_path=project,
                stage=stage,
                agent_name="stub",
                skill=None,
                target="example.com",
                timeout_seconds=60,
                human_approval=None,
            )
        FindingRegistry(project).add_finding(
            title="Boundary finding",
            risk="high",
            asset="example.com",
            skill="web-sqli",
            evidence_ids=["EV-0001"],
        )
        run_stage(
            project_path=project,
            stage="exploitation",
            agent_name="stub",
            skill=None,
            target="example.com",
            timeout_seconds=60,
            human_approval="APPROVAL-001",
        )
        run_stage(
            project_path=project,
            stage="post-exploitation",
            agent_name="stub",
            skill=None,
            target="example.com",
            timeout_seconds=60,
            human_approval="APPROVAL-002",
        )
        generate_report(project)
        run_retest(
            project_path=project,
            finding_id="F-0001",
            verdict="remediated",
            result_summary="patched",
            raw_output_file=self.authorization,
        )

        expired_start, expired_end = expired_authorization_window()
        renew_authorization(
            project_path=project,
            start_time=expired_start,
            end_time=expired_end,
            authorization_content="expired renewal authorization\n",
        )

        generated = generate_report(project)
        self.assertTrue(generated.final_report.is_file())

        with self.assertRaises(EvidenceError):
            EvidenceStore(project).add_record(
                stage="recon",
                skill="recon-osint",
                tool="none",
                tool_version="none",
                target="example.com",
                command="manual",
                raw_output_file=self.authorization,
                result_summary="blocked after expiry",
                judgement="failure",
            )
        with self.assertRaises(RetestError):
            run_retest(
                project_path=project,
                finding_id="F-0001",
                verdict="remediated",
                result_summary="blocked after expiry",
                raw_output_file=self.authorization,
            )


if __name__ == "__main__":
    unittest.main()
