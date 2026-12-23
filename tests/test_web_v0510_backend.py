import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, Request, build_opener

from kali_claw.web import WebServer


class _Response:
    def __init__(self, status: int, body: bytes, headers):
        self.status = status
        self.body = body
        self.headers = headers

    def json(self):
        return json.loads(self.body.decode("utf-8"))


class WebV0510BackendTests(unittest.TestCase):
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
        self.assertEqual(response.status, 200)
        document = response.json()
        self.session_headers = {
            "X-CSRF-Token": document["csrf_token"],
            "Origin": self.base_url,
        }
        return document

    def create_project(self):
        now = datetime.now(timezone.utc)
        payload = {
            "name": "Renewal API Project",
            "client": "Example Client",
            "target_type": "web",
            "scope": ["example.com"],
            "authorization_content": "signed authorization document\n",
            "start_time": now.isoformat(),
            "end_time": (now + timedelta(days=1)).isoformat(),
            "emergency_contact": "Security duty desk",
            "prohibited_actions": [],
            "output": "projects/renewal-api-project",
        }
        response = self.request(
            "POST", "/api/projects", payload, headers=self.session_headers
        )
        self.assertEqual(response.status, 201, response.body)
        return response.json()

    def test_health_reports_v0511(self):
        response = self.request("GET", "/api/health")
        self.assertEqual(response.status, 200)
        self.assertEqual(response.json()["version"], "v0.5.11-alpha")

    def test_authorization_renewal_requires_session_and_csrf(self):
        self.create_session()
        created = self.create_project()
        project_id = created["project"]["project_id"]
        now = datetime.now(timezone.utc)
        payload = {
            "authorization_content": "renewed authorization\n",
            "start_time": now.isoformat(),
            "end_time": (now + timedelta(days=2)).isoformat(),
        }

        bare_opener = build_opener()
        request = Request(
            f"{self.base_url}/api/projects/{project_id}/authorization/renew",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with bare_opener.open(request, timeout=10) as unauthenticated_response:
                unauthenticated = _Response(
                    unauthenticated_response.status,
                    unauthenticated_response.read(),
                    unauthenticated_response.headers,
                )
        except HTTPError as exc:
            unauthenticated = _Response(exc.code, exc.read(), exc.headers)
            exc.close()
        self.assertEqual(unauthenticated.status, 401, unauthenticated.body)

        without_csrf = self.request(
            "POST",
            f"/api/projects/{project_id}/authorization/renew",
            payload,
            headers={"Origin": self.base_url},
        )
        self.assertEqual(without_csrf.status, 403, without_csrf.body)

    def test_authorization_renewal_and_audit_export(self):
        self.create_session()
        created = self.create_project()
        project_id = created["project"]["project_id"]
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
        self.assertEqual(document["renewal_request"]["mode"], "web-local")
        self.assertEqual(document["renewal_request"]["status"], "pending")
        self.assertNotIn(str(self.root), response.body.decode("utf-8"))
        self.assertNotIn("renewed authorization", response.body.decode("utf-8"))

        approval = self.request(
            "POST",
            f"/api/projects/{project_id}/authorization/renew/approve",
            {
                "request_id": document["renewal_request"]["request_id"],
                "approved_by": "Security duty manager",
                "approval_note": "Approved after human review",
            },
            headers=self.session_headers,
        )
        self.assertEqual(approval.status, 200, approval.body)
        self.assertEqual(approval.json()["renewal"]["status"], "approved")
        self.assertNotIn(str(self.root), approval.body.decode("utf-8"))
        self.assertNotIn("renewed authorization", approval.body.decode("utf-8"))

        export = self.request(
            "GET", f"/api/projects/{project_id}/authorization/audit/export"
        )
        self.assertEqual(export.status, 200, export.body)
        exported = export.json()["audit_export"]
        self.assertTrue(exported["hash_chain_valid"])
        self.assertGreaterEqual(exported["event_count"], 2)
        self.assertTrue(exported["records"])


if __name__ == "__main__":
    unittest.main()
