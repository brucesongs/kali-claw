import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, Request, build_opener

from kali_claw.authorization_audit import AuthorizationAuditStore
from kali_claw.project import load_project
from kali_claw.web import WebServer


class _Response:
    def __init__(self, status: int, body: bytes, headers):
        self.status = status
        self.body = body
        self.headers = headers

    def json(self):
        return json.loads(self.body.decode("utf-8"))


class WebV0511BackendTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.jar = CookieJar()
        self.opener = build_opener(HTTPCookieProcessor(self.jar))
        self.server = WebServer(root=self.root, host="127.0.0.1", port=0)
        self.base_url = self.server.start()
        self.session_headers = {}

    def tearDown(self):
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

    def create_session(self):
        response = self.request("GET", "/api/session")
        self.assertEqual(response.status, 200, response.body)
        document = response.json()
        self.session_headers = {
            "X-CSRF-Token": document["csrf_token"],
            "Origin": self.base_url,
        }

    def create_project(self):
        now = datetime.now(timezone.utc)
        payload = {
            "name": "Pending Approval API Project",
            "client": "Example Client",
            "target_type": "web",
            "scope": ["example.com"],
            "authorization_content": "signed authorization document\n",
            "start_time": now.isoformat(),
            "end_time": (now + timedelta(days=1)).isoformat(),
            "emergency_contact": "Security duty desk",
            "prohibited_actions": [],
            "output": "projects/pending-approval-api-project",
        }
        response = self.request(
            "POST", "/api/projects", payload, headers=self.session_headers
        )
        self.assertEqual(response.status, 201, response.body)
        return response.json()

    def test_renewal_request_is_pending_and_requires_approval(self):
        self.create_session()
        created = self.create_project()
        project_id = created["project"]["project_id"]
        project = self.server._project_path(project_id)
        before = load_project(project)
        now = datetime.now(timezone.utc)
        payload = {
            "authorization_content": "renewed authorization\n",
            "start_time": now.isoformat(),
            "end_time": (now + timedelta(days=2)).isoformat(),
        }

        response = self.request(
            "POST",
            f"/api/projects/{project_id}/authorization/renew",
            payload,
            headers=self.session_headers,
        )
        self.assertEqual(response.status, 202, response.body)
        document = response.json()
        request_record = document["renewal_request"]
        self.assertEqual(request_record["status"], "pending")
        self.assertEqual(request_record["mode"], "web-local")
        self.assertTrue(request_record["request_id"].startswith("AR-"))
        self.assertNotIn(str(self.root), response.body.decode("utf-8"))
        self.assertNotIn("renewed authorization", response.body.decode("utf-8"))

        after_request = load_project(project)
        self.assertEqual(
            after_request["authorization"]["sha256"],
            before["authorization"]["sha256"],
        )
        self.assertEqual(
            after_request["authorization"]["end_time"],
            before["authorization"]["end_time"],
        )

        listed = self.request(
            "GET",
            f"/api/projects/{project_id}/authorization/renewal-requests",
        )
        self.assertEqual(listed.status, 200, listed.body)
        requests = listed.json()["renewal_requests"]
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0]["status"], "pending")
        self.assertNotIn("authorization_content", requests[0])
        self.assertNotIn("staged_document", requests[0])
        self.assertNotIn(str(self.root), listed.body.decode("utf-8"))

        approval = self.request(
            "POST",
            f"/api/projects/{project_id}/authorization/renew/approve",
            {
                "request_id": request_record["request_id"],
                "approved_by": "Security duty manager",
                "approval_note": "Approved after human review",
            },
            headers=self.session_headers,
        )
        self.assertEqual(approval.status, 200, approval.body)
        approved = approval.json()
        self.assertEqual(approved["renewal"]["status"], "approved")
        self.assertEqual(approved["status"]["authorization_status"], "valid")
        self.assertNotEqual(
            approved["renewal"]["authorization_hash"],
            before["authorization"]["sha256"],
        )
        self.assertNotIn(str(self.root), approval.body.decode("utf-8"))
        self.assertNotIn("renewed authorization", approval.body.decode("utf-8"))

        duplicate = self.request(
            "POST",
            f"/api/projects/{project_id}/authorization/renew/approve",
            {
                "request_id": request_record["request_id"],
                "approved_by": "Security duty manager",
            },
            headers=self.session_headers,
        )
        self.assertEqual(duplicate.status, 400, duplicate.body)
        self.assertIn("not pending", duplicate.body.decode("utf-8"))

    def test_approval_requires_csrf_and_renewal_list_requires_session(self):
        self.create_session()
        created = self.create_project()
        project_id = created["project"]["project_id"]
        now = datetime.now(timezone.utc)
        request_payload = {
            "authorization_content": "renewed authorization\n",
            "start_time": now.isoformat(),
            "end_time": (now + timedelta(days=2)).isoformat(),
        }
        response = self.request(
            "POST",
            f"/api/projects/{project_id}/authorization/renew",
            request_payload,
            headers=self.session_headers,
        )
        self.assertEqual(response.status, 202, response.body)
        request_id = response.json()["renewal_request"]["request_id"]

        without_csrf = self.request(
            "POST",
            f"/api/projects/{project_id}/authorization/renew/approve",
            {
                "request_id": request_id,
                "approved_by": "Security duty manager",
            },
            headers={"Origin": self.base_url},
        )
        self.assertEqual(without_csrf.status, 403, without_csrf.body)

        bare_opener = build_opener()
        bare_request = Request(
            f"{self.base_url}/api/projects/{project_id}/authorization/renewal-requests",
            method="GET",
        )
        try:
            with bare_opener.open(bare_request, timeout=10) as unauthenticated:
                listed = _Response(
                    unauthenticated.status,
                    unauthenticated.read(),
                    unauthenticated.headers,
                )
        except HTTPError as exc:
            listed = _Response(exc.code, exc.read(), exc.headers)
            exc.close()
        self.assertEqual(listed.status, 401, listed.body)

    def test_renewal_rejection_keeps_active_authorization_unchanged(self):
        self.create_session()
        created = self.create_project()
        project_id = created["project"]["project_id"]
        project = self.server._project_path(project_id)
        before = load_project(project)
        now = datetime.now(timezone.utc)
        request_payload = {
            "authorization_content": "rejected renewal authorization\n",
            "start_time": now.isoformat(),
            "end_time": (now + timedelta(days=2)).isoformat(),
        }
        request = self.request(
            "POST",
            f"/api/projects/{project_id}/authorization/renew",
            request_payload,
            headers=self.session_headers,
        )
        self.assertEqual(request.status, 202, request.body)
        request_id = request.json()["renewal_request"]["request_id"]

        rejected = self.request(
            "POST",
            f"/api/projects/{project_id}/authorization/renew/reject",
            {
                "request_id": request_id,
                "rejected_by": "Security duty manager",
                "rejection_reason": "Renewal window was not approved",
            },
            headers=self.session_headers,
        )
        self.assertEqual(rejected.status, 200, rejected.body)
        rejected_document = rejected.json()
        self.assertEqual(rejected_document["renewal"]["status"], "rejected")
        self.assertEqual(
            rejected_document["renewal"]["request_id"],
            request_id,
        )

        after = load_project(project)
        self.assertEqual(after["authorization"]["sha256"], before["authorization"]["sha256"])
        self.assertEqual(after["authorization"]["end_time"], before["authorization"]["end_time"])
        events = [record["event"] for record in AuthorizationAuditStore(project).read()]
        self.assertIn("authorization-renewal-requested", events)
        self.assertIn("authorization-renewal-rejected", events)

        duplicate = self.request(
            "POST",
            f"/api/projects/{project_id}/authorization/renew/reject",
            {
                "request_id": request_id,
                "rejected_by": "Security duty manager",
            },
            headers=self.session_headers,
        )
        self.assertEqual(duplicate.status, 400, duplicate.body)

        second_request = self.request(
            "POST",
            f"/api/projects/{project_id}/authorization/renew",
            {
                "authorization_content": "second renewal authorization\n",
                "start_time": now.isoformat(),
                "end_time": (now + timedelta(days=3)).isoformat(),
            },
            headers=self.session_headers,
        )
        self.assertEqual(second_request.status, 202, second_request.body)
        second_request_id = second_request.json()["renewal_request"]["request_id"]
        self.assertNotEqual(second_request_id, request_id)

        second_approval = self.request(
            "POST",
            f"/api/projects/{project_id}/authorization/renew/approve",
            {
                "request_id": second_request_id,
                "approved_by": "Security duty manager",
            },
            headers=self.session_headers,
        )
        self.assertEqual(second_approval.status, 200, second_approval.body)

    def test_audit_export_contains_verifiable_signature(self):
        self.create_session()
        created = self.create_project()
        project_id = created["project"]["project_id"]
        project = self.server._project_path(project_id)
        export = AuthorizationAuditStore(project).export()

        self.assertEqual(export["integrity"]["algorithm"], "hmac-sha256")
        verification = AuthorizationAuditStore(project).verify_export(export)
        self.assertTrue(verification["valid"])
        self.assertIsNone(verification["error"])

        api_export = self.request(
            "GET", f"/api/projects/{project_id}/authorization/audit/export"
        )
        self.assertEqual(api_export.status, 200, api_export.body)
        api_document = api_export.json()["audit_export"]
        self.assertIn("integrity", api_document)
        self.assertTrue(
            AuthorizationAuditStore(project).verify_export(api_document)["valid"]
        )
        self.assertTrue(api_document["signature_valid"])
        self.assertEqual(api_document["signature"]["algorithm"], "hmac-sha256")
        self.assertTrue(api_document["verification_checklist"])

        tampered = json.loads(json.dumps(api_document))
        tampered["event_count"] = int(tampered["event_count"]) + 1
        self.assertFalse(
            AuthorizationAuditStore(project).verify_export(tampered)["valid"]
        )


if __name__ == "__main__":
    unittest.main()
