import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, Request, build_opener

from kali_claw.assets import AssetGraph
from kali_claw.web import WebServer


class _Response:
    def __init__(self, status: int, body: bytes, headers):
        self.status = status
        self.body = body
        self.headers = headers

    def json(self):
        return json.loads(self.body.decode("utf-8"))


class WebV056BackendTests(unittest.TestCase):
    """Backend contract for coverage tasks and fail-closed evidence reads."""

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

    def create_project(self):
        now = datetime.now(timezone.utc)
        payload = {
            "name": "Web V056 Backend",
            "client": "Example Client",
            "target_type": "web",
            "scope": ["example.test"],
            "authorization_content": "signed authorization document\n",
            "start_time": now.isoformat(),
            "end_time": (now + timedelta(days=1)).isoformat(),
            "emergency_contact": "Security duty desk",
            "prohibited_actions": [],
            "output": "projects/web-v056-backend",
        }
        response = self.request(
            "POST", "/api/projects", payload, headers=self.session_headers
        )
        self.assertEqual(response.status, 201, response.body)
        document = response.json()
        return document["project"]["project_id"], self.root / document["project"]["path"]

    def add_evidence(self, project: Path) -> str:
        raw = self.root / "v056-raw.txt"
        raw.write_text("uncovered endpoint evidence\n", encoding="utf-8")
        graph = AssetGraph(project)
        graph.add_observations(
            ["https://example.test/login"], source="v056-backend-test"
        )
        endpoint = next(
            item
            for item in graph.view()
            if item["type"] == "endpoint" and item["in_scope"]
        )
        from kali_claw.evidence import EvidenceStore

        record = EvidenceStore(project).add_record(
            stage="recon",
            skill="recon-osint",
            tool="fixture",
            tool_version="1.0",
            target="example.test",
            command="fixture --uncovered",
            raw_output_file=raw,
            result_summary="fixture evidence",
            judgement="informational",
            asset_id=str(endpoint["asset_id"]),
        )
        return str(record["evidence_id"])

    def test_coverage_task_create_list_status_and_rejections(self):
        self.create_session()
        project_id, project = self.create_project()
        graph = AssetGraph(project)
        graph.add_observations(
            ["https://example.test/login"], source="v056-backend-test"
        )
        endpoint = next(
            item
            for item in graph.view()
            if item["type"] == "endpoint" and item["in_scope"]
        )
        asset_id = str(endpoint["asset_id"])

        coverage = self.request("GET", f"/api/projects/{project_id}/assets/coverage")
        self.assertEqual(coverage.status, 200, coverage.body)
        coverage_document = coverage.json()["coverage"]
        uncovered = coverage_document.get(
            "uncovered_endpoints", coverage_document.get("untested_endpoints")
        )
        self.assertEqual(
            uncovered,
            [{"asset_id": asset_id, "value": "https://example.test/login"}],
        )

        create = self.request(
            "POST",
            f"/api/projects/{project_id}/coverage/tasks",
            {
                "asset_id": asset_id,
                "reason": "uncovered in-scope endpoint",
                "action": "test and bind evidence",
            },
            headers=self.session_headers,
        )
        self.assertEqual(create.status, 201, create.body)
        created = create.json()["task"]
        task_id = created["task_id"]
        self.assertEqual(created["asset_id"], asset_id)
        self.assertEqual(created["status"], "open")

        listing = self.request("GET", f"/api/projects/{project_id}/coverage/tasks")
        self.assertEqual(listing.status, 200, listing.body)
        tasks = listing.json()["tasks"]
        self.assertEqual([item["task_id"] for item in tasks], [task_id])

        update = self.request(
            "POST",
            f"/api/projects/{project_id}/coverage/tasks/status",
            {"task_id": task_id, "status": "in_progress", "note": "started"},
            headers=self.session_headers,
        )
        self.assertEqual(update.status, 200, update.body)
        updated = update.json()["task"]
        self.assertEqual(updated["status"], "in_progress")
        self.assertEqual(
            [item["status"] for item in updated["history"]],
            ["open", "in_progress"],
        )

        invalid_status = self.request(
            "POST",
            f"/api/projects/{project_id}/coverage/tasks/status",
            {"task_id": task_id, "status": "deleted"},
            headers=self.session_headers,
        )
        self.assertIn(invalid_status.status, {400, 404, 422})

    def test_evidence_failure_paths_fail_closed(self):
        self.create_session()
        project_id, project = self.create_project()
        evidence_id = self.add_evidence(project)
        path = f"/api/projects/{project_id}/evidence/{evidence_id}"

        missing = self.request(
            "GET",
            f"/api/projects/{project_id}/evidence/EV-9999",
            headers=self.session_headers,
        )
        self.assertEqual(missing.status, 404)
        self.assertIn("not found", missing.json()["error"])
        self.assertNotIn("framed_output", missing.json())

        raw_path = project / "evidence" / "tool-runs" / f"{evidence_id}-output.txt"
        raw_path.write_text("tampered\n", encoding="utf-8")
        tampered = self.request("GET", path, headers=self.session_headers)
        self.assertIn(tampered.status, {400, 409, 422})
        self.assertIn("hash mismatch", tampered.json()["error"])
        self.assertNotIn("framed_output", tampered.json())
        self.assertNotIn("boundary_nonce", tampered.json())


if __name__ == "__main__":
    unittest.main()
