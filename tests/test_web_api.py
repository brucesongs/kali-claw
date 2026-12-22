import json
import stat
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, Request, build_opener

from kali_claw.cli import build_parser
from kali_claw.web import WebError, WebServer


class _Response:
    def __init__(self, status: int, body: bytes, headers):
        self.status = status
        self.body = body
        self.headers = headers

    def json(self):
        return json.loads(self.body.decode("utf-8"))


class WebAPITests(unittest.TestCase):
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
        cookie = next(
            cookie for cookie in self.jar if cookie.name == "kali_claw_session"
        )
        self.assertNotEqual(cookie.value, document["csrf_token"])
        self.session_headers = {
            "X-CSRF-Token": document["csrf_token"],
            "Origin": self.base_url,
        }
        return document

    def create_project(self, name="Web API Project"):
        now = datetime.now(timezone.utc)
        payload = {
            "name": name,
            "client": "Example Client",
            "target_type": "web",
            "scope": ["example.com", "api.example.com"],
            "authorization_content": "signed authorization document\n",
            "start_time": now.isoformat(),
            "end_time": (now + timedelta(days=1)).isoformat(),
            "emergency_contact": "Security duty desk",
            "prohibited_actions": ["destructive testing"],
            "output": f"projects/{name.lower().replace(' ', '-')}",
        }
        response = self.request(
            "POST",
            "/api/projects",
            payload,
            headers=self.session_headers,
        )
        self.assertEqual(response.status, 201, response.body)
        return response.json()

    def wait_for_job(self, job_id):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            response = self.request("GET", f"/api/jobs/{job_id}")
            self.assertEqual(response.status, 200, response.body)
            job = response.json()["job"]
            if job["status"] not in {"queued", "running"}:
                return job
            time.sleep(0.05)
        raise AssertionError(f"job did not finish: {job_id}")

    def submit_job(self, project_id, stage, **extra):
        payload = {"stage": stage, "agent": "stub", **extra}
        response = self.request(
            "POST",
            f"/api/projects/{project_id}/agent-runs",
            payload,
            headers=self.session_headers,
        )
        self.assertEqual(response.status, 202, response.body)
        return response.json()["job"]

    def test_health_static_and_no_cors_headers(self):
        health = self.request("GET", "/api/health")
        self.assertEqual(health.status, 200)
        self.assertEqual(health.json()["status"], "ok")
        self.assertEqual(health.json()["version"], "v0.5.10-alpha")
        self.assertIsNone(health.headers.get("Access-Control-Allow-Origin"))

        index = self.request("GET", "/")
        self.assertEqual(index.status, 200)
        self.assertIn(b'data-i18n="s.kali-claw-web-workbench"', index.body)
        stylesheet = self.request("GET", "/static/app.css")
        self.assertEqual(stylesheet.status, 200)
        self.assertEqual(stylesheet.headers["Content-Type"], "text/css")

    def test_write_requests_require_session_and_csrf_token(self):
        payload = {"name": "Rejected"}
        missing_session = self.request("POST", "/api/projects", payload)
        self.assertEqual(missing_session.status, 401)

        self.create_session()
        missing_token = self.request(
            "POST",
            "/api/projects",
            payload,
            headers={"Origin": self.base_url},
        )
        self.assertEqual(missing_token.status, 403)

        wrong_token = self.request(
            "POST",
            "/api/projects",
            payload,
            headers={
                "Origin": self.base_url,
                "X-CSRF-Token": "invalid-token",
            },
        )
        self.assertEqual(wrong_token.status, 403)

        cross_origin = self.request(
            "POST",
            "/api/projects",
            payload,
            headers={
                **self.session_headers,
                "Origin": "http://attacker.example",
            },
        )
        self.assertEqual(cross_origin.status, 403)
        self.assertFalse(list(self.root.joinpath("projects").glob("*")))

    def test_project_lifecycle_stage_and_scope_apis(self):
        self.create_session()
        created = self.create_project()
        project_id = created["project"]["project_id"]
        self.assertEqual(created["status"]["current_stage"], "recon")
        self.assertNotIn("document", created["project"]["authorization"])
        staging = self.root / ".kali-web" / "authorization"
        self.assertEqual(stat.S_IMODE(staging.stat().st_mode), 0o700)
        authorization_files = list(staging.iterdir())
        self.assertEqual(len(authorization_files), 1)
        self.assertEqual(stat.S_IMODE(authorization_files[0].stat().st_mode), 0o600)

        listing = self.request("GET", "/api/projects")
        self.assertEqual(listing.status, 200)
        self.assertEqual(
            [item["project_id"] for item in listing.json()["projects"]], [project_id]
        )

        status = self.request("GET", f"/api/projects/{project_id}/status")
        self.assertEqual(status.status, 200)
        self.assertEqual(status.json()["status"]["project_id"], project_id)

        stages = self.request("GET", "/api/stages")
        self.assertEqual(stages.status, 200)
        stage_names = [item["stage"] for item in stages.json()["stages"]]
        self.assertEqual(stage_names[0], "project-scope")
        self.assertIn("exploitation", stage_names)

        in_scope = self.request(
            "POST",
            f"/api/projects/{project_id}/scope/check",
            {"target": "api.example.com"},
            headers=self.session_headers,
        )
        self.assertEqual(in_scope.status, 200)
        self.assertTrue(in_scope.json()["in_scope"])

        out_scope = self.request(
            "POST",
            f"/api/projects/{project_id}/scope/check",
            {"target": "evil.example"},
            headers=self.session_headers,
        )
        self.assertEqual(out_scope.status, 200)
        self.assertFalse(out_scope.json()["in_scope"])

    def test_artifact_finding_agent_job_and_report_generation(self):
        self.create_session()
        created = self.create_project("Full Flow")
        project_id = created["project"]["project_id"]

        for destination, content in (
            ("recon/recon-report.md", "# Recon report\n"),
            ("assets/asset-inventory.json", '{"assets": []}\n'),
        ):
            response = self.request(
                "POST",
                f"/api/projects/{project_id}/artifacts",
                {"stage": "recon", "destination": destination, "content": content},
                headers=self.session_headers,
            )
            self.assertEqual(response.status, 201, response.body)
            self.assertTrue(
                response.json()["artifact"]["evidence_id"].startswith("EV-")
            )

        evidence = self.request("GET", f"/api/projects/{project_id}/evidence")
        self.assertEqual(evidence.status, 200)
        evidence_ids = [item["evidence_id"] for item in evidence.json()["evidence"]]
        self.assertEqual(len(evidence_ids), 2)

        for stage in (
            "asset-mapping",
            "threat-model",
            "vuln-analysis",
            "vuln-verification",
        ):
            job = self.submit_job(project_id, stage)
            finished = self.wait_for_job(job["job_id"])
            self.assertEqual(finished["status"], "succeeded", finished)

        finding = self.request(
            "POST",
            f"/api/projects/{project_id}/findings",
            {
                "title": "Example finding",
                "risk": "medium",
                "asset": "example.com",
                "skill": "recon-osint",
                "evidence_ids": evidence_ids,
                "description": "Reviewed evidence",
            },
            headers=self.session_headers,
        )
        self.assertEqual(finding.status, 201, finding.body)
        finding_id = finding.json()["finding"]["finding_id"]

        findings = self.request("GET", f"/api/projects/{project_id}/findings")
        self.assertEqual(
            [item["finding_id"] for item in findings.json()["findings"]], [finding_id]
        )

        rejected = self.request(
            "POST",
            f"/api/projects/{project_id}/agent-runs",
            {"stage": "exploitation", "agent": "stub"},
            headers=self.session_headers,
        )
        self.assertEqual(rejected.status, 400, rejected.body)
        self.assertIn("human approval is required", rejected.json()["error"])

        for stage in ("exploitation", "post-exploitation"):
            job = self.submit_job(
                project_id,
                stage,
                human_approval="APPROVAL-2026-001",
            )
            finished = self.wait_for_job(job["job_id"])
            self.assertEqual(finished["status"], "succeeded", finished)

        report = self.request(
            "POST",
            f"/api/projects/{project_id}/report/generate",
            {},
            headers=self.session_headers,
        )
        self.assertEqual(report.status, 201, report.body)
        report_document = report.json()["report"]
        self.assertEqual(report_document["project_id"], project_id)
        self.assertEqual(report_document["final_report"], "report/final-report.md")

        status = self.request("GET", f"/api/projects/{project_id}/status")
        self.assertTrue(status.json()["status"]["report_ready"])

    def test_server_rejects_non_loopback_host(self):
        with self.assertRaises(WebError):
            WebServer(root=self.root, host="0.0.0.0", port=0)

    def test_cli_web_serve_arguments(self):
        args = build_parser().parse_args(
            [
                "web",
                "serve",
                "--root",
                str(self.root),
                "--host",
                "127.0.0.1",
                "--port",
                "0",
            ]
        )
        self.assertEqual(args.web_command, "serve")
        self.assertEqual(args.root, str(self.root))
        self.assertEqual(args.host, "127.0.0.1")
        self.assertEqual(args.port, 0)


if __name__ == "__main__":
    unittest.main()
