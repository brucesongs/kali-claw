import contextlib
import copy
import getpass
import hashlib
import io
import json
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, Request, build_opener

from kali_claw.authorization_audit import (
    AuthorizationAuditStore,
    render_audit_export_markdown,
    verify_audit_export_file,
)
from kali_claw.authorization_delivery import (
    AuthorizationDeliveryError,
    build_read_only_delivery,
    verify_read_only_delivery,
)
from kali_claw.authorization_renewal import (
    AuthorizationRenewalError,
    AuthorizationRenewalRequestStore,
    _request_event_hash,
    approve_authorization_renewal,
    request_authorization_renewal,
)
from kali_claw.cli import run_cli
from kali_claw.evidence import EvidenceStore
from kali_claw.project import init_project, load_project, write_json
from kali_claw.web import WebServer
from tests.authorization_windows import (
    active_authorization_window,
    expired_authorization_window,
)


class _Response:
    def __init__(self, status: int, body: bytes, headers):
        self.status = status
        self.body = body
        self.headers = headers

    def json(self):
        return json.loads(self.body.decode("utf-8"))


class WebV0512BackendTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.authorization = self.root / "authorization.txt"
        self.authorization.write_text("signed authorization\n", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def _project(self, name: str) -> Path:
        start_time, end_time = active_authorization_window()
        return init_project(
            name=name,
            client="Client",
            output=str(self.root / name.lower().replace(" ", "-")),
            target_type="web",
            scope_values=["example.com"],
            scope_file=None,
            authorization_file=str(self.authorization),
            authorization_mode="external",
            start_time=start_time,
            end_time=end_time,
            emergency_contact="Duty desk",
            prohibited_actions=[],
        )

    def _add_evidence_and_report(self, project: Path) -> None:
        raw_output = self.root / "raw-output.txt"
        raw_output.write_text("host up\n", encoding="utf-8")
        EvidenceStore(project).add_record(
            stage="recon",
            skill="recon-osint",
            tool="nmap",
            tool_version="7.94",
            target="example.com",
            command="nmap -sV example.com",
            raw_output_file=raw_output,
            result_summary="One host confirmed",
            judgement="asset-confirmed",
        )
        report_dir = project / "report"
        report_dir.mkdir(parents=True, exist_ok=True)
        (report_dir / "final-report.md").write_text(
            "# Final report\n\nRead-only delivery.\n",
            encoding="utf-8",
        )

    def test_renewal_approval_rejects_unbound_identity(self):
        project = self._project("Identity Binding")
        before = load_project(project)["authorization"]["sha256"]
        start_time, end_time = active_authorization_window()
        request = request_authorization_renewal(
            project_path=project,
            start_time=start_time,
            end_time=end_time,
            authorization_content="renewed authorization\n",
        )

        with self.assertRaises(AuthorizationRenewalError):
            approve_authorization_renewal(
                project_path=project,
                request_id=request.request_id,
                approved_by="Security duty manager",
            )
        self.assertEqual(
            load_project(project)["authorization"]["sha256"],
            before,
        )

        approval = approve_authorization_renewal(
            project_path=project,
            request_id=request.request_id,
            approved_by=getpass.getuser(),
        )
        self.assertEqual(approval.approved_by, getpass.getuser())
        self.assertEqual(approval.approved_by_type, "system-user")
        self.assertGreaterEqual(approval.approved_by_uid, 0)

    def test_legacy_schema_v1_renewal_log_remains_readable(self):
        project = self._project("Legacy Renewal Log")
        payload = b"legacy renewal authorization\n"
        request_dir = project / "authorization" / "renewal-requests"
        request_dir.mkdir(parents=True, exist_ok=True)
        (request_dir / "AR-0001.txt").write_bytes(payload)
        record = {
            "schema_version": 1,
            "event_id": "AR-0001",
            "event": "requested",
            "request_id": "AR-0001",
            "observed_at": "2026-01-01T00:00:00Z",
            "start_time": active_authorization_window()[0],
            "end_time": active_authorization_window()[1],
            "emergency_contact": "Duty desk",
            "authorization_mode": "external",
            "authorization_sha256": f"sha256:{hashlib.sha256(payload).hexdigest()}",
            "previous_hash": None,
        }
        record["event_hash"] = _request_event_hash(record)
        log_path = project / "authorization" / "renewal-requests.jsonl"
        log_path.write_text(json.dumps(record) + "\n", encoding="utf-8")

        requests = AuthorizationRenewalRequestStore(project).requests()
        self.assertEqual(requests[0]["status"], "pending")
        approval = approve_authorization_renewal(
            project_path=project,
            request_id="AR-0001",
            approved_by=getpass.getuser(),
        )
        self.assertEqual(approval.status, "approved")
        records = AuthorizationRenewalRequestStore(project).read()
        self.assertEqual(records[0]["schema_version"], 1)
        self.assertEqual(records[1]["schema_version"], 2)
        self.assertEqual(records[1]["approved_by_type"], "system-user")

    def test_offline_audit_verification_supports_json_and_markdown(self):
        project = self._project("Offline Audit")
        store = AuthorizationAuditStore(project)
        export = store.export()
        key_path = project / "authorization" / "audit-export.key"
        json_path = self.root / "authorization-audit.json"
        markdown_path = self.root / "authorization-audit.md"
        json_path.write_text(json.dumps(export, ensure_ascii=False), encoding="utf-8")
        markdown_path.write_text(
            render_audit_export_markdown(export), encoding="utf-8"
        )

        for path in (json_path, markdown_path):
            result = verify_audit_export_file(path, key_path)
            self.assertTrue(result["valid"], result)
            self.assertTrue(result["hash_chain_valid"])
            self.assertTrue(result["signature_valid"])
            self.assertIsNone(result["error"])

        tampered = copy.deepcopy(export)
        tampered["records"][0]["event"] = "tampered"
        tampered_path = self.root / "tampered-audit.json"
        tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
        result = verify_audit_export_file(tampered_path, key_path)
        self.assertFalse(result["valid"])
        self.assertFalse(result["signature_valid"])

    def test_read_only_delivery_package_and_offline_verification(self):
        project = self._project("Read Only Delivery")
        self._add_evidence_and_report(project)
        package, summary = build_read_only_delivery(project)
        package_path = self.root / "delivery.zip"
        package_path.write_bytes(package)
        key_path = project / "authorization" / "audit-export.key"

        with zipfile.ZipFile(package_path) as archive:
            names = set(archive.namelist())
            self.assertIn("DELIVERY-MANIFEST.json", names)
            self.assertIn("authorization-audit.json", names)
            self.assertIn("evidence-index.json", names)
            self.assertIn("report/final-report.md", names)
            evidence = json.loads(archive.read("evidence-index.json"))
            self.assertEqual(len(evidence["records"]), 1)
            self.assertFalse(evidence["records"][0]["raw_output"]["included"])
            self.assertNotIn("host up", archive.read("evidence-index.json").decode())
            self.assertNotIn("host up", archive.read("report/final-report.md").decode())

        self.assertEqual(summary["report_count"], 1)
        self.assertEqual(summary["evidence_record_count"], 1)
        verified = verify_read_only_delivery(
            package_path, project_path=project
        )
        self.assertTrue(verified["valid"], verified)
        offline = verify_read_only_delivery(package_path, key_path=key_path)
        self.assertTrue(offline["valid"], offline)

        with zipfile.ZipFile(package_path) as archive:
            members = {name: archive.read(name) for name in archive.namelist()}
        members["report/final-report.md"] = b"tampered report\n"
        rewritten = io.BytesIO()
        with zipfile.ZipFile(rewritten, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, content in members.items():
                archive.writestr(name, content)
        package_path.write_bytes(rewritten.getvalue())
        tampered_result = verify_read_only_delivery(
            package_path, key_path=key_path
        )
        self.assertFalse(tampered_result["valid"])
        self.assertFalse(tampered_result["report_hashes_valid"])

    def test_read_only_delivery_rejects_local_absolute_paths(self):
        project = self._project("Delivery Privacy")
        self._add_evidence_and_report(project)
        report = project / "report" / "final-report.md"
        original = report.read_text(encoding="utf-8")
        report.write_text(f"{original}\n{project.resolve()}\n", encoding="utf-8")
        with self.assertRaises(AuthorizationDeliveryError):
            build_read_only_delivery(project)

    def test_expired_authorization_allows_only_read_only_delivery(self):
        project = self._project("Expired Delivery")
        self._add_evidence_and_report(project)
        document = load_project(project)
        expired_start, expired_end = expired_authorization_window()
        document["authorization"]["start_time"] = expired_start
        document["authorization"]["end_time"] = expired_end
        write_json(project / "project.json", document)

        package, summary = build_read_only_delivery(project)
        self.assertEqual(summary["authorization_status"], "expired")
        package_path = self.root / "expired-delivery.zip"
        package_path.write_bytes(package)
        with zipfile.ZipFile(package_path) as archive:
            manifest = json.loads(archive.read("DELIVERY-MANIFEST.json"))
        self.assertTrue(manifest["package_read_only"])
        self.assertTrue(manifest["report_export_allowed"])
        self.assertFalse(manifest["report_generation_allowed"])
        self.assertFalse(manifest["target_interaction_allowed"])
        self.assertFalse(manifest["new_execution_evidence_allowed"])
        self.assertFalse(manifest["retest_allowed"])
        verification = verify_read_only_delivery(
            package_path, project_path=project
        )
        self.assertTrue(verification["valid"], verification)

    def test_cli_exports_and_verifies_delivery_offline(self):
        project = self._project("CLI Delivery")
        self._add_evidence_and_report(project)
        package_path = self.root / "cli-delivery.zip"
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            exit_code = run_cli(
                [
                    "delivery",
                    "export",
                    "--project",
                    str(project),
                    "--output",
                    str(package_path),
                ]
            )
        self.assertEqual(exit_code, 0, output.getvalue())
        self.assertTrue(package_path.is_file())

        key_path = project / "authorization" / "audit-export.key"
        verify_output = io.StringIO()
        with contextlib.redirect_stdout(verify_output):
            exit_code = run_cli(
                [
                    "delivery",
                    "verify",
                    "--key-file",
                    str(key_path),
                    "--package",
                    str(package_path),
                ]
            )
        self.assertEqual(exit_code, 0, verify_output.getvalue())
        self.assertIn("Valid: yes", verify_output.getvalue())


class WebV0512APITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.jar = CookieJar()
        self.opener = build_opener(HTTPCookieProcessor(self.jar))
        self.server = None

    def tearDown(self):
        if self.server is not None:
            self.server.stop()
        self.temp.cleanup()

    def request(self, method, path, payload=None, headers=None):
        body = None
        request_headers = dict(headers or {})
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            request_headers["Content-Type"] = "application/json"
        request = Request(
            f"{self.base_url}{path}",
            data=body,
            headers=request_headers,
            method=method,
        )
        try:
            with self.opener.open(request, timeout=10) as response:
                return _Response(response.status, response.read(), response.headers)
        except HTTPError as exc:
            response = _Response(exc.code, exc.read(), exc.headers)
            exc.close()
            return response

    def _start(self):
        self.server = WebServer(root=self.root, host="127.0.0.1", port=0)
        self.base_url = self.server.start()

    def _create_session(self):
        response = self.request("GET", "/api/session")
        self.assertEqual(response.status, 200, response.body)
        document = response.json()
        self.session_headers = {
            "X-CSRF-Token": document["csrf_token"],
            "Origin": self.base_url,
        }

    def _create_project(self):
        now = datetime.now(timezone.utc)
        payload = {
            "name": "v0512 API project",
            "client": "Client",
            "target_type": "web",
            "scope": ["example.com"],
            "authorization_content": "signed authorization\n",
            "start_time": now.isoformat(),
            "end_time": (now + timedelta(days=1)).isoformat(),
            "emergency_contact": "Duty desk",
            "prohibited_actions": [],
            "output": "projects/v0512-api-project",
        }
        response = self.request(
            "POST", "/api/projects", payload, headers=self.session_headers
        )
        self.assertEqual(response.status, 201, response.body)
        return response.json()["project"]["project_id"]

    def test_audit_export_markdown_and_verify_api(self):
        self._start()
        self._create_session()
        project_id = self._create_project()
        export_response = self.request(
            "GET",
            f"/api/projects/{project_id}/authorization/audit/export?format=markdown",
        )
        self.assertEqual(export_response.status, 200, export_response.body)
        markdown = export_response.body.decode("utf-8")
        self.assertIn("Authorization audit export", markdown)
        self.assertIn("kali-claw-authorization-audit-export:", markdown)

        verification = self.request(
            "POST",
            f"/api/projects/{project_id}/authorization/audit/verify",
            {"markdown": markdown},
            headers=self.session_headers,
        )
        self.assertEqual(verification.status, 200, verification.body)
        self.assertTrue(verification.json()["verification"]["valid"])

        marker = "kali-claw-authorization-audit-export:"
        encoded = markdown.split(marker, 1)[1].split(" -->", 1)[0]
        replacement = "A" if encoded[0] != "A" else "B"
        tampered = markdown.replace(
            f"{marker}{encoded}",
            f"{marker}{replacement}{encoded[1:]}",
            1,
        )
        tampered_verification = self.request(
            "POST",
            f"/api/projects/{project_id}/authorization/audit/verify",
            {"markdown": tampered},
            headers=self.session_headers,
        )
        self.assertEqual(tampered_verification.status, 200, tampered_verification.body)
        self.assertFalse(tampered_verification.json()["verification"]["valid"])
        self.assertIn(
            "malformed", tampered_verification.json()["verification"]["error"]
        )

    def test_read_only_delivery_download_requires_session(self):
        self._start()
        unauthenticated = self.request(
            "GET", "/api/projects/missing/reports/read-only-package/download"
        )
        self.assertEqual(unauthenticated.status, 401, unauthenticated.body)

        self._create_session()
        project_id = self._create_project()
        project = self.server._project_path(project_id)
        report_dir = project / "report"
        report_dir.mkdir(parents=True, exist_ok=True)
        (report_dir / "final-report.md").write_text(
            "# Final report\n", encoding="utf-8"
        )
        response = self.request(
            "GET",
            f"/api/projects/{project_id}/reports/read-only-package/download",
        )
        self.assertEqual(response.status, 200, response.body)
        self.assertEqual(response.headers.get("Content-Type"), "application/zip")
        with zipfile.ZipFile(io.BytesIO(response.body)) as archive:
            self.assertIn("evidence-index.json", archive.namelist())


if __name__ == "__main__":
    unittest.main()
