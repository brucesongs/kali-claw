import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, Request, build_opener

from kali_claw.assets import AssetGraph
from kali_claw.coverage_tasks import CoverageTaskStore, task_id_for
from kali_claw.evidence import EvidenceError, EvidenceStore
from kali_claw.web import WebServer


class _Response:
    def __init__(self, status: int, body: bytes, headers):
        self.status = status
        self.body = body
        self.headers = headers

    def json(self):
        return json.loads(self.body.decode("utf-8"))


class WebV056BackendTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.jar = CookieJar()
        self.opener = build_opener(HTTPCookieProcessor(self.jar))
        self.bare_opener = build_opener()
        self.server = WebServer(root=self.root, host="127.0.0.1", port=0)
        self.base_url = self.server.start()
        self.session_headers = {}

    def tearDown(self):
        self.server.stop()
        self.temp.cleanup()

    def request(self, method, path, payload=None, headers=None, opener=None):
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
            with (opener or self.opener).open(request, timeout=10) as response:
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

    def create_project(self, name="Web V056 Project"):
        now = datetime.now(timezone.utc)
        payload = {
            "name": name,
            "client": "Example Client",
            "target_type": "web",
            "scope": ["example.com"],
            "authorization_content": "signed authorization document\n",
            "start_time": now.isoformat(),
            "end_time": (now + timedelta(days=1)).isoformat(),
            "emergency_contact": "Security duty desk",
            "prohibited_actions": ["destructive testing"],
            "output": f"projects/{name.lower().replace(' ', '-')}",
        }
        response = self.request(
            "POST", "/api/projects", payload, headers=self.session_headers
        )
        self.assertEqual(response.status, 201, response.body)
        document = response.json()
        return (
            document["project"]["project_id"],
            self.root / document["project"]["path"],
        )

    def add_evidence(self, project: Path, *, asset_id: str) -> dict:
        raw = self.root / "raw-output.txt"
        raw.write_text("HOST UP\n", encoding="utf-8")
        return EvidenceStore(project).add_record(
            stage="recon",
            skill="recon-osint",
            tool="nmap",
            tool_version="7.94",
            target="example.com",
            command="nmap -sV example.com",
            raw_output_file=raw,
            result_summary="endpoint response recorded",
            judgement="asset-confirmed",
            asset_id=asset_id,
        )

    def test_coverage_tasks_are_deterministic_append_only_and_status_updatable(self):
        self.create_session()
        project_id, project = self.create_project("Coverage Tasks")
        graph = AssetGraph(project)
        graph.add_observations(
            ["https://example.com/login", "https://example.com/admin"],
            source="recon",
        )
        endpoint = "endpoint:https://example.com/login"

        unauthorized = self.request(
            "GET",
            f"/api/projects/{project_id}/assets/coverage/tasks",
            opener=self.bare_opener,
        )
        self.assertEqual(unauthorized.status, 401, unauthorized.body)

        no_csrf = self.request(
            "POST",
            f"/api/projects/{project_id}/assets/coverage/tasks",
            {},
            headers={"Origin": self.base_url},
        )
        self.assertEqual(no_csrf.status, 403, no_csrf.body)

        created = self.request(
            "POST",
            f"/api/projects/{project_id}/assets/coverage/tasks",
            {},
            headers=self.session_headers,
        )
        self.assertEqual(created.status, 201, created.body)
        document = created.json()
        self.assertEqual(document["created_count"], 2)
        task = next(
            item
            for item in document["coverage_tasks"]
            if item["asset_id"] == endpoint
        )
        self.assertEqual(
            task["task_id"], task_id_for(project_id, endpoint)
        )
        self.assertEqual(task["value"], "https://example.com/login")
        self.assertEqual(task["status"], "open")
        self.assertTrue(task["recommended_action"])
        self.assertEqual(task["required_evidence_type"], "verified-request-response")
        self.assertIn("created_at", task)
        self.assertIn("updated_at", task)

        repeat = self.request(
            "POST",
            f"/api/projects/{project_id}/assets/coverage/tasks",
            {},
            headers=self.session_headers,
        )
        self.assertEqual(repeat.status, 200, repeat.body)
        self.assertEqual(repeat.json()["created_count"], 0)

        listing = self.request(
            "GET", f"/api/projects/{project_id}/assets/coverage/tasks"
        )
        self.assertEqual(listing.status, 200, listing.body)
        self.assertEqual(listing.json()["stats"], {"open": 2, "in_progress": 0, "blocked": 0, "completed": 0, "cancelled": 0, "total": 2})

        started = self.request(
            "POST",
            f"/api/projects/{project_id}/assets/coverage/tasks/status",
            {"task_id": task["task_id"], "status": "in_progress"},
            headers=self.session_headers,
        )
        self.assertEqual(started.status, 200, started.body)
        self.assertTrue(started.json()["updated"])
        self.assertEqual(started.json()["coverage_task"]["status"], "in_progress")

        premature = self.request(
            "POST",
            f"/api/projects/{project_id}/assets/coverage/tasks/status",
            {"task_id": task["task_id"], "status": "completed"},
            headers=self.session_headers,
        )
        self.assertEqual(premature.status, 400, premature.body)
        self.assertIn("exactly one evidence_id or finding_id", premature.json()["error"])

        evidence = self.add_evidence(project, asset_id=endpoint)
        AssetGraph(project).anchor(
            asset_id=endpoint,
            record_type="evidence",
            record_id=evidence["evidence_id"],
        )
        completed = self.request(
            "POST",
            f"/api/projects/{project_id}/assets/coverage/tasks/status",
            {
                "task_id": task["task_id"],
                "status": "completed",
                "evidence_id": evidence["evidence_id"],
                "reason": "request/response evidence is anchored",
            },
            headers=self.session_headers,
        )
        self.assertEqual(completed.status, 200, completed.body)
        completed_task = completed.json()["coverage_task"]
        self.assertEqual(completed_task["status"], "completed")
        self.assertEqual(completed_task["coverage_status"], "covered")
        self.assertEqual(len(completed_task["history"]), 3)

        stored = json.loads(
            (project / "assets" / "coverage-tasks.json").read_text(encoding="utf-8")
        )
        stored_task = next(
            item for item in stored["tasks"] if item["task_id"] == task["task_id"]
        )
        self.assertEqual(stored_task["status"], "open")
        self.assertEqual(len(stored["events"]), 4)

    def test_completed_task_rejects_unverifiable_evidence(self):
        self.create_session()
        project_id, project = self.create_project("Task Completion")
        graph = AssetGraph(project)
        graph.add_observations(["https://example.com/login"], source="recon")
        endpoint = "endpoint:https://example.com/login"
        result = CoverageTaskStore(project).generate_tasks()
        task_id = result["tasks"][0]["task_id"]
        evidence = self.add_evidence(project, asset_id=endpoint)
        AssetGraph(project).anchor(
            asset_id=endpoint,
            record_type="evidence",
            record_id=evidence["evidence_id"],
        )
        raw_path = project / evidence["raw_output_path"]
        raw_path.write_text("tampered\n", encoding="utf-8")

        response = self.request(
            "POST",
            f"/api/projects/{project_id}/assets/coverage/tasks/status",
            {
                "task_id": task_id,
                "status": "completed",
                "evidence_id": evidence["evidence_id"],
            },
            headers=self.session_headers,
        )
        self.assertEqual(response.status, 400, response.body)
        self.assertIn("completion evidence is not verifiable", response.json()["error"])
        self.assertIn("hash mismatch", response.json()["error"])

    def test_evidence_detail_failures_are_diagnosable_and_do_not_expose_raw_output(self):
        self.create_session()
        project_id, project = self.create_project("Evidence Failures")
        evidence = self.add_evidence(project, asset_id=None)
        path = f"/api/projects/{project_id}/evidence/{evidence['evidence_id']}"
        index_path = project / "evidence" / "evidence-index.json"
        original_index = index_path.read_text(encoding="utf-8")

        index_path.unlink()
        missing_index = self.request("GET", path)
        self.assertEqual(missing_index.status, 400, missing_index.body)
        self.assertIn("evidence index is missing", missing_index.json()["error"])

        index_path.write_text("{", encoding="utf-8")
        corrupted = self.request("GET", path)
        self.assertEqual(corrupted.status, 400, corrupted.body)
        self.assertIn("not valid JSON", corrupted.json()["error"])

        index_path.write_text(
            json.dumps({"schema_version": "1", "records": []}), encoding="utf-8"
        )
        unsupported = self.request("GET", path)
        self.assertEqual(unsupported.status, 400, unsupported.body)
        self.assertIn("unsupported schema_version", unsupported.json()["error"])

        index_path.write_text(original_index, encoding="utf-8")
        document = json.loads(original_index)
        document["project_id"] = "different-project"
        index_path.write_text(json.dumps(document), encoding="utf-8")
        mismatched = self.request("GET", path)
        self.assertEqual(mismatched.status, 400, mismatched.body)
        self.assertIn("project_id does not match", mismatched.json()["error"])

        index_path.write_text(original_index, encoding="utf-8")
        raw_path = project / evidence["raw_output_path"]
        raw_path.unlink()
        missing_raw = self.request("GET", path)
        self.assertEqual(missing_raw.status, 400, missing_raw.body)
        self.assertIn("raw output file is missing", missing_raw.json()["error"])

        raw_path.write_text("tampered output\n", encoding="utf-8")
        tampered = self.request("GET", path)
        self.assertEqual(tampered.status, 400, tampered.body)
        self.assertIn("hash mismatch", tampered.json()["error"])

        with self.assertRaises(EvidenceError) as context:
            EvidenceStore(project).show(
                evidence["evidence_id"], boundary_nonce="not-a-valid-nonce"
            )
        self.assertIn("boundary nonce is invalid", str(context.exception))

        for response in (
            missing_index,
            corrupted,
            unsupported,
            mismatched,
            missing_raw,
            tampered,
        ):
            self.assertNotIn("HOST UP", response.body.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
