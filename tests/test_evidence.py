import json
import tempfile
import unittest
from pathlib import Path

from kali_claw.evidence import EvidenceError, EvidenceStore, file_sha256
from kali_claw.project import init_project
from tests.authorization_windows import active_authorization_window


class EvidenceStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.authorization = self.root / "authorization.txt"
        self.authorization.write_text("signed authorization\n", encoding="utf-8")
        self.project = self.root / "project"
        init_project(
            name="Evidence",
            client="Client",
            output=str(self.project),
            target_type="web",
            scope_values=["example.com"],
            scope_file=None,
            authorization_file=str(self.authorization),
            start_time=active_authorization_window()[0],
            end_time=active_authorization_window()[1],
            emergency_contact="Contact",
            prohibited_actions=[],
        )
        self.raw_output = self.root / "nmap.txt"
        self.raw_output.write_text("HOST UP\n", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def test_add_record_copies_output_and_records_hash(self):
        store = EvidenceStore(self.project)
        record = store.add_record(
            stage="recon",
            skill="recon-osint",
            tool="nmap",
            tool_version="7.94",
            target="example.com",
            command="nmap -sV example.com",
            raw_output_file=self.raw_output,
            result_summary="One host confirmed",
            judgement="asset-confirmed",
            started_at="2026-12-05T10:00:00+00:00",
            ended_at="2026-12-05T10:05:00+00:00",
        )

        self.assertEqual(record["evidence_id"], "EV-0001")
        self.assertEqual(record["raw_output_path"], "evidence/tool-runs/EV-0001-output.txt")
        self.assertTrue((self.project / record["raw_output_path"]).is_file())
        self.assertTrue(record["hash"].startswith("sha256:"))

        index = (self.project / "evidence" / "evidence-index.json").read_text(encoding="utf-8")
        self.assertIn("EV-0001", index)

    def test_add_record_increments_evidence_ids(self):
        store = EvidenceStore(self.project)
        first = store.add_record(
            stage="recon",
            skill="recon-osint",
            tool="nmap",
            tool_version="7.94",
            target="example.com",
            command="nmap example.com",
            raw_output_file=self.raw_output,
            result_summary="One host confirmed",
            judgement="asset-confirmed",
        )
        second = store.add_record(
            stage="recon",
            skill="osint",
            tool="none",
            tool_version="none",
            target="example.com",
            command="manual review",
            raw_output_file=self.raw_output,
            result_summary="Manual review",
            judgement="informational",
        )
        self.assertEqual(first["evidence_id"], "EV-0001")
        self.assertEqual(second["evidence_id"], "EV-0002")

    def test_high_risk_evidence_requires_human_approval(self):
        store = EvidenceStore(self.project)
        with self.assertRaises(EvidenceError):
            store.add_record(
                stage="exploitation",
                skill="exploit-development",
                tool="custom",
                tool_version="1.0",
                target="example.com",
                command="controlled exploit",
                raw_output_file=self.raw_output,
                result_summary="Impact demonstrated",
                judgement="impact-confirmed",
            )

    def test_empty_raw_output_is_rejected(self):
        empty = self.root / "empty.txt"
        empty.write_text("", encoding="utf-8")
        store = EvidenceStore(self.project)
        with self.assertRaises(EvidenceError):
            store.add_record(
                stage="recon",
                skill="recon-osint",
                tool="nmap",
                tool_version="7.94",
                target="example.com",
                command="nmap example.com",
                raw_output_file=empty,
                result_summary="No output",
                judgement="failure",
            )

    def test_target_outside_scope_is_rejected(self):
        store = EvidenceStore(self.project)
        with self.assertRaises(EvidenceError):
            store.add_record(
                stage="recon",
                skill="recon-osint",
                tool="nmap",
                tool_version="7.94",
                target="outside-scope.example",
                command="nmap outside-scope.example",
                raw_output_file=self.raw_output,
                result_summary="Out-of-scope host",
                judgement="failure",
            )

    def test_artifact_binding_requires_matching_hash(self):
        artifact = self.project / "recon" / "recon-report.md"
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_text("# Recon\n", encoding="utf-8")
        store = EvidenceStore(self.project)
        with self.assertRaises(EvidenceError):
            store.add_artifact_record(
                stage="recon",
                artifact_path="recon/recon-report.md",
                sha256="sha256:" + "0" * 64,
                size_bytes=artifact.stat().st_size,
            )
        self.assertFalse((self.project / "evidence" / "evidence-index.json").exists())

    def test_artifact_binding_rejects_unexpected_path(self):
        artifact = self.project / "recon" / "unexpected.md"
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_text("unexpected\n", encoding="utf-8")
        store = EvidenceStore(self.project)
        with self.assertRaises(EvidenceError):
            store.add_artifact_record(
                stage="recon",
                artifact_path="recon/unexpected.md",
                sha256=file_sha256(artifact),
                size_bytes=artifact.stat().st_size,
            )

    def test_artifact_binding_is_append_only_per_path(self):
        artifact = self.project / "recon" / "recon-report.md"
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_text("# Recon\n", encoding="utf-8")
        store = EvidenceStore(self.project)
        first = store.add_artifact_record(
            stage="recon",
            artifact_path="recon/recon-report.md",
            sha256=file_sha256(artifact),
            size_bytes=artifact.stat().st_size,
        )
        with self.assertRaises(EvidenceError):
            store.add_artifact_record(
                stage="recon",
                artifact_path="recon/recon-report.md",
                sha256=file_sha256(artifact),
                size_bytes=artifact.stat().st_size,
            )
        index = json.loads(store.index_path.read_text(encoding="utf-8"))
        self.assertEqual(len(index["records"]), 1)
        self.assertEqual(index["records"][0]["evidence_id"], first["evidence_id"])
