import base64
import hashlib
import io
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from http.cookiejar import CookieJar
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, Request, build_opener
from zipfile import ZipFile

from kali_claw.artifacts import ArtifactError
from kali_claw.findings import FindingRegistry
from kali_claw.report import generate_report
from kali_claw.stage_runner import run_stage
from kali_claw import web as web_module
from kali_claw.web import WebServer


class _Response:
    def __init__(self, status: int, body: bytes, headers):
        self.status = status
        self.body = body
        self.headers = headers

    def json(self):
        return json.loads(self.body.decode("utf-8"))


class WebV054BackendTests(unittest.TestCase):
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
            with (opener or self.opener).open(request, timeout=15) as response:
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

    def create_project(self, name="Web V054 Project"):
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

    def batch_payload(self, *contents: bytes, **overrides):
        destinations = (
            "recon/recon-report.md",
            "assets/asset-inventory.json",
        )
        artifacts = [
            {
                "stage": "recon",
                "destination": destination,
                "content_base64": base64.b64encode(content).decode("ascii"),
            }
            for destination, content in zip(destinations, contents, strict=True)
        ]
        return {"artifacts": artifacts, **overrides}

    def test_batch_artifact_upload_submits_through_broker(self):
        self.create_session()
        project_id, project_path = self.create_project("Batch Success")
        report = b"# Recon report\n"
        inventory = b'{"assets": ["example.com"]}\n'

        response = self.request(
            "POST",
            f"/api/projects/{project_id}/artifacts/batch",
            self.batch_payload(report, inventory),
            headers=self.session_headers,
        )
        self.assertEqual(response.status, 201, response.body)
        batch = response.json()["batch"]
        self.assertEqual(batch["status"], "succeeded")
        self.assertEqual(batch["counts"]["submitted"], 2)
        self.assertEqual(len(batch["results"]), 2)
        self.assertEqual(
            [record["status"] for record in batch["results"]],
            ["submitted", "submitted"],
        )
        self.assertEqual((project_path / "recon/recon-report.md").read_bytes(), report)
        self.assertEqual(
            (project_path / "assets/asset-inventory.json").read_bytes(), inventory
        )
        for record in batch["results"]:
            artifact = record["artifact"]
            self.assertTrue(artifact["evidence_id"].startswith("EV-"))
            self.assertEqual(
                artifact["sha256"],
                f"sha256:{hashlib.sha256(artifact_content(record)).hexdigest()}",
            )

        status = self.request("GET", f"/api/projects/{project_id}/status")
        self.assertEqual(status.status, 200, status.body)
        self.assertEqual(status.json()["status"]["current_stage"], "asset-mapping")

        evidence = self.request("GET", f"/api/projects/{project_id}/evidence")
        self.assertEqual(evidence.status, 200, evidence.body)
        self.assertEqual(len(evidence.json()["evidence"]), 2)

    def test_invalid_batch_plan_returns_item_results_without_mutation(self):
        self.create_session()
        project_id, project_path = self.create_project("Batch Plan Failure")

        response = self.request(
            "POST",
            f"/api/projects/{project_id}/artifacts/batch",
            {
                "artifacts": [
                    {
                        "stage": "recon",
                        "destination": "recon/recon-report.md",
                        "content_base64": base64.b64encode(b"# Recon\n").decode(
                            "ascii"
                        ),
                    },
                    {
                        "stage": "asset-mapping",
                        "destination": "assets/attack-surface.md",
                        "content_base64": base64.b64encode(b"# Surface\n").decode(
                            "ascii"
                        ),
                    },
                ]
            },
            headers=self.session_headers,
        )
        self.assertEqual(response.status, 207, response.body)
        batch = response.json()["batch"]
        self.assertEqual(batch["status"], "failed")
        self.assertEqual(batch["counts"]["not_submitted"], 1)
        self.assertEqual(batch["counts"]["failed"], 1)
        self.assertEqual(batch["results"][0]["status"], "not_submitted")
        self.assertEqual(batch["results"][1]["status"], "failed")
        self.assertIn("batch skips required artifacts", batch["results"][1]["error"])
        self.assertFalse((project_path / "recon/recon-report.md").exists())
        self.assertFalse((project_path / "assets/asset-inventory.json").exists())

        status = self.request("GET", f"/api/projects/{project_id}/status")
        self.assertEqual(status.json()["status"]["current_stage"], "recon")
        evidence = self.request("GET", f"/api/projects/{project_id}/evidence")
        self.assertEqual(evidence.json()["evidence"], [])

    def test_runtime_batch_failure_rolls_back_all_committed_items(self):
        self.create_session()
        project_id, project_path = self.create_project("Batch Rollback")
        real_submit = web_module.submit_artifact
        calls = 0

        def fail_second_submission(**kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                return real_submit(**kwargs)
            raise ArtifactError("forced second-item failure")

        with patch(
            "kali_claw.web.submit_artifact",
            side_effect=fail_second_submission,
        ):
            response = self.request(
                "POST",
                f"/api/projects/{project_id}/artifacts/batch",
                self.batch_payload(b"# First\n", b'{"assets": []}\n'),
                headers=self.session_headers,
            )

        self.assertEqual(response.status, 207, response.body)
        batch = response.json()["batch"]
        self.assertEqual(batch["status"], "failed")
        self.assertEqual(batch["rollback_status"], "complete")
        self.assertEqual(batch["counts"]["rolled_back"], 1)
        self.assertEqual(batch["counts"]["failed"], 1)
        self.assertEqual(
            [record["status"] for record in batch["results"]],
            ["rolled_back", "failed"],
        )
        self.assertIn("forced second-item failure", batch["results"][1]["error"])
        self.assertFalse((project_path / "recon/recon-report.md").exists())
        self.assertFalse((project_path / "assets/asset-inventory.json").exists())
        self.assertFalse((project_path / "evidence/evidence-index.json").exists())

        status = self.request("GET", f"/api/projects/{project_id}/status")
        self.assertEqual(status.json()["status"]["current_stage"], "recon")
        evidence = self.request("GET", f"/api/projects/{project_id}/evidence")
        self.assertEqual(evidence.json()["evidence"], [])

    def test_report_catalog_single_download_and_zip_delivery(self):
        self.create_session()
        project_id, project_path = self.create_project("Report Delivery")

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
            description="Evidence-bound finding used for report delivery.",
        )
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

        unauthorized = self.request(
            "GET",
            f"/api/projects/{project_id}/reports",
            opener=self.bare_opener,
        )
        self.assertEqual(unauthorized.status, 401, unauthorized.body)

        catalog = self.request("GET", f"/api/projects/{project_id}/reports")
        self.assertEqual(catalog.status, 200, catalog.body)
        records = catalog.json()["reports"]
        self.assertEqual(catalog.json()["count"], len(records))
        self.assertGreaterEqual(len(records), 9)
        self.assertIn("report/final-report.md", {record["path"] for record in records})
        technical = next(
            record
            for record in records
            if record["path"].startswith("report/technical-findings/")
        )
        self.assertIn(finding["finding_id"], technical["path"])
        for record in records:
            path = project_path / record["path"]
            self.assertEqual(path.stat().st_size, record["size_bytes"])
            self.assertEqual(
                record["sha256"],
                f"sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}",
            )

        single = self.request(
            "GET", f"/api/projects/{project_id}/reports/final-report.md"
        )
        self.assertEqual(single.status, 200, single.body)
        self.assertEqual(single.headers["Content-Type"], "text/markdown; charset=utf-8")
        self.assertIn("attachment", single.headers["Content-Disposition"])
        self.assertEqual(
            single.body, (project_path / "report/final-report.md").read_bytes()
        )

        technical_download = self.request(
            "GET", f"/api/projects/{project_id}/reports/{technical['path']}"
        )
        self.assertEqual(technical_download.status, 200, technical_download.body)
        self.assertEqual(
            technical_download.body,
            (project_path / technical["path"]).read_bytes(),
        )

        traversal = self.request(
            "GET", f"/api/projects/{project_id}/reports/../../project.json"
        )
        self.assertEqual(traversal.status, 404, traversal.body)

        archive_response = self.request(
            "GET", f"/api/projects/{project_id}/reports/download"
        )
        self.assertEqual(archive_response.status, 200, archive_response.body)
        self.assertEqual(archive_response.headers["Content-Type"], "application/zip")
        self.assertIn(
            "kali-claw-reports.zip", archive_response.headers["Content-Disposition"]
        )
        with ZipFile(io.BytesIO(archive_response.body)) as archive:
            names = archive.namelist()
            self.assertEqual(names, [record["path"] for record in records])
            self.assertTrue(
                all("../" not in name and not name.startswith("/") for name in names)
            )
            self.assertEqual(
                archive.read("report/final-report.md"),
                (project_path / "report/final-report.md").read_bytes(),
            )


def artifact_content(record):
    if record["destination"] == "recon/recon-report.md":
        return b"# Recon report\n"
    return b'{"assets": ["example.com"]}\n'


if __name__ == "__main__":
    unittest.main()
