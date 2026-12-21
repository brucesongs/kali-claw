import json
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, Request, build_opener

from kali_claw.authorization_audit import (
    AuthorizationAuditError,
    AuthorizationAuditStore,
)
from kali_claw.project import init_project
from kali_claw.cli import _print_status
from kali_claw.state import build_status, record_authorization_observation
from kali_claw.web import WebServer


class _Response:
    def __init__(self, status: int, body: bytes, headers):
        self.status = status
        self.body = body
        self.headers = headers

    def json(self):
        return json.loads(self.body.decode("utf-8"))


class AuthorizationObservabilityBackendTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.authorization = self.root / "authorization.txt"
        self.authorization.write_text("signed authorization\n", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def _project(
        self,
        name: str,
        start: datetime,
        end: datetime,
        *,
        mode: str = "external",
    ) -> Path:
        return init_project(
            name=name,
            client="Client",
            output=str(self.root / name.lower().replace(" ", "-")),
            target_type="web",
            scope_values=["example.com"],
            scope_file=None,
            authorization_file=str(self.authorization),
            authorization_mode=mode,
            start_time=start.isoformat(),
            end_time=end.isoformat(),
            emergency_contact="Duty desk",
            prohibited_actions=[],
        )

    def test_expiring_soon_is_a_non_blocking_warning(self):
        now = datetime.now(timezone.utc)
        project = self._project(
            "Expiring", now - timedelta(minutes=5), now + timedelta(minutes=30)
        )
        snapshot = build_status(project)
        self.assertEqual(snapshot.authorization_status, "valid")
        self.assertEqual(snapshot.authorization_expiry_warning, "expiring-soon")
        self.assertTrue(snapshot.expiring_soon)
        document = snapshot.to_dict()
        self.assertTrue(document["expiring_soon"])
        self.assertIsInstance(document["authorization_audit"], dict)
        self.assertGreaterEqual(document["authorization_audit"]["event_count"], 1)
        self.assertFalse(snapshot.blocked)
        self.assertGreaterEqual(snapshot.authorization_remaining_seconds, 0)
        self.assertLessEqual(snapshot.authorization_remaining_seconds, 1800)

    def test_active_authorization_has_no_expiry_warning(self):
        now = datetime.now(timezone.utc)
        project = self._project(
            "Active", now - timedelta(minutes=5), now + timedelta(days=2)
        )
        snapshot = build_status(project)
        self.assertEqual(snapshot.authorization_status, "valid")
        self.assertIsNone(snapshot.authorization_expiry_warning)
        self.assertFalse(snapshot.expiring_soon)
        self.assertFalse(snapshot.blocked)

    def test_cli_status_prints_lifecycle_and_audit_summary(self):
        now = datetime.now(timezone.utc)
        project = self._project(
            "CLI Output", now - timedelta(minutes=5), now + timedelta(minutes=30)
        )
        snapshot = build_status(project)
        output = io.StringIO()
        with redirect_stdout(output):
            _print_status(snapshot)
        text = output.getvalue()
        self.assertIn("Authorization mode: external", text)
        self.assertIn("Authorization: valid", text)
        self.assertIn("Authorization expiring soon: yes", text)
        self.assertIn("Authorization audit: 1 events; last=AL-0001", text)

    def test_all_authorization_modes_keep_the_same_fail_closed_boundary(self):
        now = datetime.now(timezone.utc)
        modes = ("external", "web-local", "ctf", "lab", "profile")
        projects = {
            mode: self._project(
                mode.replace("-", " ").title(),
                now - timedelta(minutes=5),
                now + timedelta(days=1),
                mode=mode,
            )
            for mode in modes
        }
        for mode, project in projects.items():
            snapshot = build_status(project)
            self.assertEqual(snapshot.authorization_status, "valid", mode)
            self.assertEqual(snapshot.authorization_mode, mode, mode)
            self.assertFalse(snapshot.blocked, mode)

        self.authorization.write_text("changed authorization\n", encoding="utf-8")
        for mode, project in projects.items():
            snapshot = build_status(project)
            self.assertEqual(snapshot.authorization_status, "hash-mismatch", mode)
            self.assertTrue(snapshot.blocked, mode)

    def test_project_created_audit_is_hash_chained_and_private(self):
        now = datetime.now(timezone.utc)
        project = self._project(
            "Audited", now - timedelta(minutes=5), now + timedelta(days=1)
        )
        store = AuthorizationAuditStore(project)
        records = store.read()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["event"], "project-created")
        self.assertIsNone(records[0]["previous_hash"])
        self.assertTrue(records[0]["event_hash"].startswith("sha256:"))
        raw = (project / "authorization" / "audit.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("signed authorization", raw)
        self.assertNotIn(str(self.root), raw)

    def test_status_observation_appends_without_rewriting_prior_event(self):
        now = datetime.now(timezone.utc)
        project = self._project(
            "Observed", now - timedelta(minutes=5), now + timedelta(days=1)
        )
        store = AuthorizationAuditStore(project)
        first = store.read()[0]
        first_hash = first["event_hash"]
        snapshot = build_status(project)
        observed = record_authorization_observation(project, snapshot, source="unit-test")
        records = store.read()
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["event_hash"], first_hash)
        self.assertEqual(records[1]["previous_hash"], first_hash)
        self.assertEqual(records[1]["event"], "status-observed")
        self.assertEqual(observed.authorization_audit["event_count"], 2)

    def test_tampered_audit_chain_fails_closed(self):
        now = datetime.now(timezone.utc)
        project = self._project(
            "Tampered", now - timedelta(minutes=5), now + timedelta(days=1)
        )
        path = project / "authorization" / "audit.jsonl"
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"tampered": True}) + "\n")
        with self.assertRaises(AuthorizationAuditError):
            AuthorizationAuditStore(project).read()


class AuthorizationAuditWebAPITests(unittest.TestCase):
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

    def create_project(self):
        now = datetime.now(timezone.utc)
        payload = {
            "name": "Audit API Project",
            "client": "Example Client",
            "target_type": "web",
            "scope": ["example.com"],
            "authorization_content": "signed authorization document\n",
            "start_time": now.isoformat(),
            "end_time": (now + timedelta(days=1)).isoformat(),
            "emergency_contact": "Security duty desk",
            "prohibited_actions": [],
            "output": "projects/audit-api-project",
        }
        response = self.request(
            "POST", "/api/projects", payload, headers=self.session_headers
        )
        self.assertEqual(response.status, 201, response.body)
        return response.json()

    def test_audit_endpoint_requires_session_and_returns_chained_records(self):
        self.create_session()
        created = self.create_project()
        project_id = created["project"]["project_id"]
        status = self.request("GET", f"/api/projects/{project_id}/status")
        self.assertEqual(status.status, 200)
        status_document = status.json()["status"]
        self.assertEqual(status_document["authorization_status"], "valid")
        self.assertEqual(status_document["authorization_mode"], "web-local")
        self.assertIsInstance(status_document["expiring_soon"], bool)
        self.assertIsInstance(status_document["authorization_audit"], dict)
        self.assertGreaterEqual(status_document["authorization_audit"]["event_count"], 2)

        bare = build_opener()
        try:
            with bare.open(
                Request(
                    f"{self.base_url}/api/projects/{project_id}/authorization/audit"
                ),
                timeout=10,
            ) as unauthorized_response:
                unauthorized = _Response(
                    unauthorized_response.status,
                    unauthorized_response.read(),
                    unauthorized_response.headers,
                )
        except HTTPError as exc:
            unauthorized = _Response(exc.code, exc.read(), exc.headers)
            exc.close()
        self.assertEqual(unauthorized.status, 401, unauthorized.body)

        response = self.request(
            "GET", f"/api/projects/{project_id}/authorization/audit"
        )
        self.assertEqual(response.status, 200, response.body)
        document = response.json()
        self.assertGreaterEqual(document["count"], 2)
        self.assertEqual(document["records"][-1]["event"], "status-observed")
        self.assertNotIn("signed authorization document", response.body.decode("utf-8"))
        self.assertNotIn(str(self.root), response.body.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
