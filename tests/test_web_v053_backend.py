import base64
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, Request, build_opener

from kali_claw.findings import FindingRegistry
from kali_claw.report import generate_report
from kali_claw.stage_runner import run_stage
from kali_claw.web import MAX_REQUEST_BYTES, WebServer


class _Response:
    def __init__(self, status: int, body: bytes, headers):
        self.status = status
        self.body = body
        self.headers = headers

    def json(self):
        return json.loads(self.body.decode("utf-8"))


class WebV053BackendTests(unittest.TestCase):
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
        self.assertEqual(response.status, 200)
        document = response.json()
        self.session_headers = {
            "X-CSRF-Token": document["csrf_token"],
            "Origin": self.base_url,
        }

    def create_project(self, name="Web V053 Project"):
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
            "POST",
            "/api/projects",
            payload,
            headers=self.session_headers,
        )
        self.assertEqual(response.status, 201, response.body)
        document = response.json()
        return document["project"]["project_id"], self.root / document["project"][
            "path"
        ]

    def test_policy_is_sanitized_and_artifact_base64_upload_is_brokered(self):
        self.create_session()
        project_id, project_path = self.create_project()

        policy = self.request("GET", f"/api/projects/{project_id}/policy")
        self.assertEqual(policy.status, 200, policy.body)
        document = policy.json()["policy"]
        self.assertEqual(document["network"], "scoped")
        self.assertEqual(document["sandbox"], "required")
        self.assertIn("ANTHROPIC_API_KEY", document["auth_env"])
        self.assertIn("exploitation", document["high_risk_stages"])
        self.assertIsInstance(document["sandbox_available"], bool)
        policy_text = policy.body.decode("utf-8")
        self.assertNotIn(str(self.root), policy_text)
        self.assertNotIn("/Users/", policy_text)
        self.assertNotIn("secret-value", policy_text)

        content = b"# Uploaded recon report\nbinary-safe: \x00\x01\n"
        upload = self.request(
            "POST",
            f"/api/projects/{project_id}/artifacts",
            {
                "stage": "recon",
                "destination": "recon/recon-report.md",
                "content_b64": base64.b64encode(content).decode("ascii"),
            },
            headers=self.session_headers,
        )
        self.assertEqual(upload.status, 201, upload.body)
        artifact = upload.json()["artifact"]
        self.assertTrue(artifact["evidence_id"].startswith("EV-"))
        self.assertEqual((project_path / "recon/recon-report.md").read_bytes(), content)

        invalid = self.request(
            "POST",
            f"/api/projects/{project_id}/artifacts",
            {
                "stage": "recon",
                "destination": "assets/asset-inventory.json",
                "content_b64": "not-base64",
            },
            headers=self.session_headers,
        )
        self.assertEqual(invalid.status, 400, invalid.body)
        self.assertIn("valid base64", invalid.json()["error"])

        both = self.request(
            "POST",
            f"/api/projects/{project_id}/artifacts",
            {
                "stage": "recon",
                "destination": "assets/asset-inventory.json",
                "content": "{}\n",
                "content_b64": base64.b64encode(b"{}\n").decode("ascii"),
            },
            headers=self.session_headers,
        )
        self.assertEqual(both.status, 400, both.body)
        self.assertIn("exactly one", both.json()["error"])

        out_of_order = self.request(
            "POST",
            f"/api/projects/{project_id}/artifacts",
            {
                "stage": "asset-mapping",
                "destination": "assets/attack-surface.md",
                "content_b64": base64.b64encode(b"# Surface\n").decode("ascii"),
            },
            headers=self.session_headers,
        )
        self.assertEqual(out_of_order.status, 400, out_of_order.body)
        self.assertIn("stage out of order", out_of_order.json()["error"])

        duplicate = self.request(
            "POST",
            f"/api/projects/{project_id}/artifacts",
            {
                "stage": "recon",
                "destination": "recon/recon-report.md",
                "content_b64": base64.b64encode(b"# Replacement\n").decode("ascii"),
            },
            headers=self.session_headers,
        )
        self.assertEqual(duplicate.status, 400, duplicate.body)
        self.assertIn("cannot be replaced", duplicate.json()["error"])
        self.assertEqual((project_path / "recon/recon-report.md").read_bytes(), content)

        boundary_content = b"A" * MAX_REQUEST_BYTES
        boundary = self.request(
            "POST",
            f"/api/projects/{project_id}/artifacts",
            {
                "stage": "recon",
                "destination": "assets/asset-inventory.json",
                "content_b64": base64.b64encode(boundary_content).decode("ascii"),
            },
            headers=self.session_headers,
        )
        self.assertEqual(boundary.status, 201, boundary.body)
        self.assertEqual(
            (project_path / "assets/asset-inventory.json").read_bytes(),
            boundary_content,
        )

        oversize_content = b"B" * (MAX_REQUEST_BYTES + 1)
        oversize = self.request(
            "POST",
            f"/api/projects/{project_id}/artifacts",
            {
                "stage": "asset-mapping",
                "destination": "assets/attack-surface.md",
                "content_b64": base64.b64encode(oversize_content).decode("ascii"),
            },
            headers=self.session_headers,
        )
        self.assertEqual(oversize.status, 400, oversize.body)
        self.assertIn("4 MiB limit", oversize.json()["error"])

    def test_report_download_and_retests_use_domain_workflow(self):
        self.create_session()
        project_id, project_path = self.create_project("Retest Flow")

        unauthorized = self.request(
            "GET",
            f"/api/projects/{project_id}/report/download",
            opener=self.bare_opener,
        )
        self.assertEqual(unauthorized.status, 401, unauthorized.body)

        cross_origin = self.request(
            "GET",
            f"/api/projects/{project_id}/report/download",
            headers={"Origin": "http://127.0.0.1:1"},
            opener=self.bare_opener,
        )
        self.assertEqual(cross_origin.status, 403, cross_origin.body)

        missing_report = self.request(
            "GET", f"/api/projects/{project_id}/report/download"
        )
        self.assertEqual(missing_report.status, 404, missing_report.body)

        for stage in (
            "recon",
            "asset-mapping",
            "threat-model",
            "vuln-analysis",
            "vuln-verification",
        ):
            result = run_stage(
                project_path=project_path,
                stage=stage,
                agent_name="stub",
                skill=None,
                target="example.com",
                timeout_seconds=60,
            )
            self.assertEqual(result.status, "success")

        finding = FindingRegistry(project_path).add_finding(
            title="Example finding",
            risk="high",
            asset="example.com",
            skill="web-sqli",
            evidence_ids=["EV-0001"],
            description="Evidence-bound finding used for retest validation.",
        )
        finding_id = finding["finding_id"]

        for stage in ("exploitation", "post-exploitation"):
            result = run_stage(
                project_path=project_path,
                stage=stage,
                agent_name="stub",
                skill=None,
                target="example.com",
                timeout_seconds=60,
                human_approval=f"APPROVAL-{stage}",
            )
            self.assertEqual(result.status, "success")

        generate_report(project_path)

        download = self.request("GET", f"/api/projects/{project_id}/report/download")
        self.assertEqual(download.status, 200, download.body)
        self.assertEqual(
            download.headers["Content-Type"], "text/markdown; charset=utf-8"
        )
        self.assertIn("attachment", download.headers["Content-Disposition"])
        self.assertIn(b"DRAFT", download.body)
        self.assertIn(finding_id.encode("utf-8"), download.body)

        traversal = self.request(
            "GET", f"/api/projects/{project_id}/report/download?path=../../project.json"
        )
        self.assertEqual(traversal.status, 200, traversal.body)
        self.assertEqual(traversal.body, download.body)

        invalid_verdict = self.request(
            "POST",
            f"/api/projects/{project_id}/retests",
            {
                "finding_id": finding_id,
                "verdict": "unexpected",
                "result_summary": "invalid verdict",
                "raw_output": "invalid retest output",
            },
            headers=self.session_headers,
        )
        self.assertEqual(invalid_verdict.status, 400, invalid_verdict.body)

        retest = self.request(
            "POST",
            f"/api/projects/{project_id}/retests",
            {
                "finding_id": finding_id,
                "verdict": "remediated",
                "result_summary": "Patch blocks the previous trigger",
                "raw_output": "curl response no longer leaks the secret",
                "operator": "web-acceptance",
            },
            headers=self.session_headers,
        )
        self.assertEqual(retest.status, 201, retest.body)
        record = retest.json()["retest"]
        self.assertTrue(record["retest_id"].startswith("RT-"))
        self.assertEqual(record["finding_id"], finding_id)
        self.assertTrue(record["stage_complete"])
        self.assertTrue((project_path / "retest/retest-result.md").is_file())

        updated_finding = FindingRegistry(project_path).get_finding(finding_id)
        self.assertEqual(updated_finding["status"], "remediated")

        listed = self.request("GET", f"/api/projects/{project_id}/retests")
        self.assertEqual(listed.status, 200, listed.body)
        self.assertEqual(
            [item["retest_id"] for item in listed.json()["retests"]],
            [record["retest_id"]],
        )


if __name__ == "__main__":
    unittest.main()
