import contextlib
import copy
import getpass
import hashlib
import io
import tempfile
import unittest
from pathlib import Path

from kali_claw.authorization_audit import AuthorizationAuditStore
from kali_claw.authorization_renewal import (
    AuthorizationRenewalError,
    AuthorizationRenewalRequestStore,
    approve_authorization_renewal,
    list_authorization_renewal_requests,
    request_authorization_renewal,
)
from kali_claw.cli import _print_status
from kali_claw.evidence import EvidenceError, EvidenceStore
from kali_claw.findings import FindingRegistry
from kali_claw.project import init_project, load_project, write_json
from kali_claw.report import ReportError, generate_report
from kali_claw.retest import RetestError, run_retest
from kali_claw.stage_runner import run_stage
from kali_claw.state import build_status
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

    def test_request_stays_pending_and_does_not_change_authorization(self):
        project = self._project("Pending Request")
        before = load_project(project)
        old_authorization = Path(before["authorization"]["document"])
        old_hash = before["authorization"]["sha256"]
        old_end_time = before["authorization"]["end_time"]
        audit_count_before = AuthorizationAuditStore(project).summary()["event_count"]

        start_time, end_time = active_authorization_window()
        request = request_authorization_renewal(
            project_path=project,
            start_time=start_time,
            end_time=end_time,
            authorization_content="renewed signed authorization\n",
        )

        self.assertEqual(request.status, "pending")
        self.assertTrue(old_authorization.is_file())
        current = load_project(project)
        self.assertEqual(current["authorization"]["document"], str(old_authorization))
        self.assertEqual(current["authorization"]["sha256"], old_hash)
        self.assertEqual(current["authorization"]["end_time"], old_end_time)
        self.assertEqual(
            AuthorizationAuditStore(project).summary()["event_count"],
            audit_count_before + 1,
        )
        self.assertEqual(
            AuthorizationAuditStore(project).read()[-1]["event"],
            "authorization-renewal-requested",
        )
        requests = list_authorization_renewal_requests(project)
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0]["request_id"], request.request_id)
        self.assertEqual(requests[0]["status"], "pending")
        self.assertNotIn("authorization_content", requests[0])

    def test_approval_preserves_old_record_and_extends_audit_chain(self):
        project = self._project("Approved Renewal")
        old_document = load_project(project)
        old_authorization = Path(old_document["authorization"]["document"])
        old_hash = old_document["authorization"]["sha256"]

        start_time, end_time = active_authorization_window()
        request = request_authorization_renewal(
            project_path=project,
            start_time=start_time,
            end_time=end_time,
            authorization_content="renewed signed authorization\n",
        )
        approval = approve_authorization_renewal(
            project_path=project,
            request_id=request.request_id,
            approved_by=getpass.getuser(),
            approval_note="Approved after human review",
        )

        self.assertEqual(approval.status, "approved")
        self.assertTrue(old_authorization.is_file())
        current_old_hash = (
            f"sha256:{hashlib.sha256(old_authorization.read_bytes()).hexdigest()}"
        )
        self.assertEqual(old_hash, current_old_hash)
        self.assertNotEqual(approval.renewal.authorization_file, old_authorization)
        self.assertTrue(approval.renewal.authorization_file.is_file())
        self.assertEqual(approval.renewal.mode, "external")

        document = load_project(project)
        self.assertEqual(
            document["authorization"]["document"],
            str(approval.renewal.authorization_file),
        )
        self.assertEqual(
            document["authorization"]["sha256"],
            approval.renewal.authorization_hash,
        )
        self.assertEqual(document["authorization"]["mode"], "external")

        requests = AuthorizationRenewalRequestStore(project).requests()
        self.assertEqual(requests[0]["status"], "approved")
        self.assertEqual(requests[0]["approved_by"], getpass.getuser())
        self.assertEqual(requests[0]["approved_by_type"], "system-user")
        self.assertIsInstance(requests[0]["approved_by_uid"], int)

        records = AuthorizationAuditStore(project).read()
        events = [record["event"] for record in records]
        self.assertIn("authorization-renewed", events)
        self.assertIn("authorization-renewal-approved", events)
        self.assertEqual(records[-1]["event_id"], approval.approval_audit_event_id)

    def test_approval_supports_all_authorization_modes(self):
        for mode in ("external", "web-local", "ctf", "lab", "profile"):
            with self.subTest(mode=mode):
                project = self._project(f"Mode {mode}", mode=mode)
                start_time, end_time = active_authorization_window()
                request = request_authorization_renewal(
                    project_path=project,
                    start_time=start_time,
                    end_time=end_time,
                    authorization_content=f"renewed {mode} authorization\n",
                )
                approval = approve_authorization_renewal(
                    project_path=project,
                    request_id=request.request_id,
                    approved_by=getpass.getuser(),
                )
                self.assertEqual(approval.renewal.mode, mode)
                self.assertEqual(load_project(project)["authorization"]["mode"], mode)

    def test_request_rejects_invalid_time_window(self):
        project = self._project("Invalid Renewal")
        start_time, end_time = active_authorization_window()
        with self.assertRaises(AuthorizationRenewalError):
            request_authorization_renewal(
                project_path=project,
                start_time=end_time,
                end_time=start_time,
                authorization_content="invalid renewal\n",
            )
        self.assertFalse(
            (project / "authorization" / "renewal-requests.jsonl").exists()
        )

    def test_approval_is_rejected_twice_and_cannot_directly_apply(self):
        project = self._project("Idempotent Approval")
        start_time, end_time = active_authorization_window()
        request = request_authorization_renewal(
            project_path=project,
            start_time=start_time,
            end_time=end_time,
            authorization_content="renewed authorization\n",
        )
        approve_authorization_renewal(
            project_path=project,
            request_id=request.request_id,
            approved_by=getpass.getuser(),
        )
        with self.assertRaises(AuthorizationRenewalError):
            approve_authorization_renewal(
                project_path=project,
                request_id=request.request_id,
            approved_by=getpass.getuser(),
            )

    def test_tampered_pending_payload_fails_closed(self):
        project = self._project("Tampered Payload")
        before = load_project(project)
        start_time, end_time = active_authorization_window()
        request = request_authorization_renewal(
            project_path=project,
            start_time=start_time,
            end_time=end_time,
            authorization_content="renewed authorization\n",
        )
        staged = (
            project
            / "authorization"
            / "renewal-requests"
            / f"{request.request_id}.txt"
        )
        staged.write_text("tampered authorization\n", encoding="utf-8")

        with self.assertRaises(AuthorizationRenewalError):
            approve_authorization_renewal(
                project_path=project,
                request_id=request.request_id,
                approved_by=getpass.getuser(),
            )
        after = load_project(project)
        self.assertEqual(
            after["authorization"]["sha256"],
            before["authorization"]["sha256"],
        )

    def test_audit_export_is_signed_and_tamper_detectable(self):
        project = self._project("Audit Export")
        store = AuthorizationAuditStore(project)
        export = store.export()

        self.assertTrue(export["hash_chain_valid"])
        self.assertGreaterEqual(export["event_count"], 1)
        self.assertEqual(export["integrity"]["algorithm"], "hmac-sha256")
        verification = store.verify_export(export)
        self.assertTrue(verification["valid"])
        self.assertIsNone(verification["error"])

        tampered = copy.deepcopy(export)
        tampered["event_count"] += 1
        self.assertFalse(store.verify_export(tampered)["valid"])

        tampered_record = copy.deepcopy(export)
        tampered_record["records"][0]["authorization_mode"] = "not-a-mode"
        self.assertFalse(store.verify_export(tampered_record)["valid"])

    def test_expired_authorization_enters_report_read_only_mode(self):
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
        document = load_project(project)
        document["authorization"]["start_time"] = expired_start
        document["authorization"]["end_time"] = expired_end
        write_json(project / "project.json", document)

        status = build_status(project)
        self.assertEqual(status.authorization_status, "expired")
        self.assertTrue(status.report_read_only)
        boundary = status.authorization_report_boundary
        self.assertIsNotNone(boundary)
        self.assertEqual(boundary["mode"], "report-read-only")
        self.assertFalse(boundary["report_generation_allowed"])
        self.assertTrue(boundary["report_export_allowed"])
        self.assertFalse(boundary["target_interaction_allowed"])
        self.assertFalse(boundary["new_execution_evidence_allowed"])
        self.assertFalse(boundary["retest_allowed"])

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            _print_status(status)
        console = output.getvalue()
        self.assertIn("Report mode: read-only", console)
        self.assertIn("Target interaction allowed: no", console)

        self.assertTrue((project / "report" / "final-report.md").is_file())
        with self.assertRaises(ReportError):
            generate_report(project)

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
