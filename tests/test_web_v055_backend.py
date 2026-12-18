import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, Request, build_opener

from kali_claw.assets import AssetGraph
from kali_claw.evidence import EvidenceStore
from kali_claw.untrusted import UntrustedBoundary
from kali_claw.web import WebServer


class _Response:
    def __init__(self, status: int, body: bytes, headers):
        self.status = status
        self.body = body
        self.headers = headers

    def json(self):
        return json.loads(self.body.decode("utf-8"))


class WebV055BackendTests(unittest.TestCase):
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

    def create_project(self, name="Web V055 Project"):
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
        return document["project"]["project_id"], self.root / document["project"][
            "path"
        ]

    def add_evidence(self, project: Path, *, asset_id=None) -> dict:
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
            result_summary="one host",
            judgement="asset-confirmed",
            asset_id=asset_id,
        )

    def test_asset_list_graph_and_coverage_expose_computed_boundaries(self):
        self.create_session()
        project_id, project = self.create_project("Asset APIs")
        graph = AssetGraph(project)
        graph.add_observations(
            [
                "https://example.com/login",
                "https://api.example.com/login",
            ],
            source="recon",
        )
        in_scope_endpoint = next(
            str(item["asset_id"])
            for item in graph.view()
            if item.get("type") == "endpoint" and item.get("in_scope")
        )
        out_of_scope_endpoint = "endpoint:https://api.example.com/login"
        evidence = self.add_evidence(project, asset_id=out_of_scope_endpoint)

        listing = self.request("GET", f"/api/projects/{project_id}/assets")
        self.assertEqual(listing.status, 200, listing.body)
        document = listing.json()
        self.assertGreaterEqual(document["stats"]["asset_count"], 6)
        self.assertEqual(document["stats"]["anchor_count"], 1)
        self.assertEqual(document["stats"]["out_of_scope_anchor_count"], 1)
        self.assertIn(
            out_of_scope_endpoint,
            document["stats"]["anchored_out_of_scope_asset_ids"],
        )
        self.assertNotIn(str(self.root), listing.body.decode("utf-8"))

        graph_response = self.request("GET", f"/api/projects/{project_id}/assets/graph")
        self.assertEqual(graph_response.status, 200, graph_response.body)
        graph_document = graph_response.json()
        node_ids = {node["id"] for node in graph_document["nodes"]}
        self.assertIn(in_scope_endpoint, node_ids)
        self.assertIn(out_of_scope_endpoint, node_ids)
        self.assertTrue(graph_document["edges"])
        self.assertTrue(
            all(edge["relation"] == "parent" for edge in graph_document["edges"])
        )
        self.assertEqual(
            graph_document["out_of_scope_anchors"]["asset_ids"],
            [out_of_scope_endpoint],
        )
        self.assertNotIn(str(self.root), graph_response.body.decode("utf-8"))
        self.assertEqual(graph_document["coverage"]["denominator"], 1)
        self.assertEqual(graph_document["coverage"]["numerator"], 0)

        coverage_response = self.request(
            "GET", f"/api/projects/{project_id}/assets/coverage"
        )
        self.assertEqual(coverage_response.status, 200, coverage_response.body)
        coverage = coverage_response.json()["coverage"]
        self.assertEqual(
            coverage["untested_endpoints"][0]["asset_id"], in_scope_endpoint
        )
        self.assertIn(
            out_of_scope_endpoint, coverage["anchored_out_of_scope_asset_ids"]
        )
        self.assertGreaterEqual(coverage["counts_by_type"]["endpoint"], 2)

        anchor = self.request(
            "POST",
            f"/api/projects/{project_id}/assets/anchor",
            {
                "asset_id": in_scope_endpoint,
                "evidence_id": evidence["evidence_id"],
                "note": "operator-reviewed recon evidence",
            },
            headers=self.session_headers,
        )
        self.assertEqual(anchor.status, 201, anchor.body)

        refreshed = self.request("GET", f"/api/projects/{project_id}/assets/coverage")
        self.assertEqual(
            refreshed.json()["coverage"]["tested_endpoints"], [in_scope_endpoint]
        )

    def test_asset_anchor_requires_real_ids_and_is_append_only(self):
        self.create_session()
        project_id, project = self.create_project("Asset Anchors")
        graph = AssetGraph(project)
        graph.add_observations(["https://example.com/login"], source="recon")
        endpoint = next(
            str(item["asset_id"])
            for item in graph.view()
            if item.get("type") == "endpoint" and item.get("in_scope")
        )
        evidence = self.add_evidence(project)

        unknown_asset = self.request(
            "POST",
            f"/api/projects/{project_id}/assets/anchor",
            {
                "asset_id": "endpoint:https://nope.example.com/login",
                "evidence_id": evidence["evidence_id"],
            },
            headers=self.session_headers,
        )
        self.assertEqual(unknown_asset.status, 400, unknown_asset.body)
        self.assertIn("asset not found", unknown_asset.json()["error"])

        unknown_record = self.request(
            "POST",
            f"/api/projects/{project_id}/assets/anchor",
            {"asset_id": endpoint, "evidence_id": "EV-9999"},
            headers=self.session_headers,
        )
        self.assertEqual(unknown_record.status, 400, unknown_record.body)
        self.assertIn("evidence record not found", unknown_record.json()["error"])

        ambiguous = self.request(
            "POST",
            f"/api/projects/{project_id}/assets/anchor",
            {
                "asset_id": endpoint,
                "evidence_id": evidence["evidence_id"],
                "finding_id": "F-0001",
            },
            headers=self.session_headers,
        )
        self.assertEqual(ambiguous.status, 400, ambiguous.body)
        self.assertIn("only one", ambiguous.json()["error"])

        created = self.request(
            "POST",
            f"/api/projects/{project_id}/assets/anchor",
            {
                "asset_id": endpoint,
                "record_type": "evidence",
                "record_id": evidence["evidence_id"],
            },
            headers=self.session_headers,
        )
        self.assertEqual(created.status, 201, created.body)
        self.assertTrue(created.json()["created"])
        self.assertEqual(len(AssetGraph(project).anchors()), 1)

        duplicate = self.request(
            "POST",
            f"/api/projects/{project_id}/assets/anchor",
            {
                "asset_id": endpoint,
                "record_type": "evidence",
                "record_id": evidence["evidence_id"],
            },
            headers=self.session_headers,
        )
        self.assertEqual(duplicate.status, 200, duplicate.body)
        self.assertFalse(duplicate.json()["created"])
        self.assertEqual(len(AssetGraph(project).anchors()), 1)

    def test_evidence_detail_verifies_and_frames_untrusted_output(self):
        self.create_session()
        project_id, project = self.create_project("Evidence Detail")
        graph = AssetGraph(project)
        graph.add_observations(["https://example.com/login"], source="recon")
        evidence = self.add_evidence(project)
        path = f"/api/projects/{project_id}/evidence/{evidence['evidence_id']}"

        path_like = self.request(
            "GET", f"/api/projects/{project_id}/evidence/../../project.json"
        )
        self.assertEqual(path_like.status, 400, path_like.body)
        self.assertIn("invalid evidence_id", path_like.json()["error"])

        unauthorized = self.request("GET", path, opener=self.bare_opener)
        self.assertEqual(unauthorized.status, 401, unauthorized.body)

        response = self.request("GET", path)
        self.assertEqual(response.status, 200, response.body)
        document = response.json()
        self.assertEqual(document["integrity"], "verified")
        self.assertTrue(document["untrusted_output"])
        self.assertNotIn("raw_output", document)
        boundary = UntrustedBoundary(document["boundary_nonce"])
        self.assertTrue(boundary.frames(document["framed_output"]))
        self.assertIn("HOST UP", document["framed_output"])
        self.assertNotIn(str(self.root), response.body.decode("utf-8"))

        raw_path = project / document["record"]["raw_output_path"]
        raw_path.write_text("tampered output\n", encoding="utf-8")
        tampered = self.request("GET", path)
        self.assertEqual(tampered.status, 400, tampered.body)
        self.assertIn("hash mismatch", tampered.json()["error"])


if __name__ == "__main__":
    unittest.main()
