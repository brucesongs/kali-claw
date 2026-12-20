import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from kali_claw.assets import (
    AssetError,
    AssetGraph,
    GRAPH_RELATIVE_PATH,
    coverage_for_project,
    derive_assets,
    registrable_domain,
    render_mermaid,
    render_tree,
)
from kali_claw.cli import run_cli
from kali_claw.evidence import EvidenceStore
from kali_claw.findings import FindingRegistry
from kali_claw.project import init_project
from kali_claw.report import generate_report
from tests.authorization_windows import active_authorization_window


SCOPE = ["example.com", "*.example.com", "10.0.0.0/24", "!excluded.example.com"]

ENDPOINT = "endpoint:https://api.example.com/login"


def _init_project(root: Path, name: str = "Assets", scope: list[str] | None = None) -> Path:
    authorization = root / "authorization.txt"
    authorization.write_text("signed authorization\n", encoding="utf-8")
    project = root / f"project-{name.lower()}"
    init_project(
        name=name,
        client="Client",
        output=str(project),
        target_type="web",
        scope_values=scope if scope is not None else SCOPE,
        scope_file=None,
        authorization_file=str(authorization),
        start_time=active_authorization_window()[0],
        end_time=active_authorization_window()[1],
        emergency_contact="Duty desk",
        prohibited_actions=[],
    )
    return project


def _add_evidence(project: Path, target: str = "example.com") -> dict:
    raw_output = project.parent / "nmap.txt"
    raw_output.write_text("HOST UP\n", encoding="utf-8")
    return EvidenceStore(project).add_record(
        stage="recon",
        skill="recon-osint",
        tool="nmap",
        tool_version="7.94",
        target=target,
        command="nmap -sV example.com",
        raw_output_file=raw_output,
        result_summary="One host confirmed",
        judgement="asset-confirmed",
    )


def _run_cli(argv: list[str]) -> tuple[int, str]:
    output = StringIO()
    try:
        with redirect_stdout(output):
            exit_code = run_cli(argv)
    except SystemExit as exc:
        exit_code = exc.code if isinstance(exc.code, int) else 1
    return exit_code, output.getvalue()


class DerivationTests(unittest.TestCase):
    def test_endpoint_derives_service_host_and_root_ancestors(self):
        specs = derive_assets("https://api.example.com/v1/users?x=1#frag")
        self.assertEqual(
            [spec.type for spec in specs],
            ["root_domain", "subdomain", "service", "endpoint"],
        )
        self.assertIsNone(specs[0].parent_key)
        self.assertEqual(specs[1].parent_key, "root_domain:example.com")
        self.assertEqual(specs[2].parent_key, "subdomain:api.example.com")
        self.assertEqual(specs[3].parent_key, "service:api.example.com:443")
        self.assertEqual(specs[3].key, "endpoint:https://api.example.com/v1/users")
        self.assertEqual(specs[3].attributes["query"], "x=1")

    def test_bare_hostname_derives_root_and_subdomain(self):
        specs = derive_assets("api.example.com")
        self.assertEqual([spec.type for spec in specs], ["root_domain", "subdomain"])
        self.assertEqual(specs[1].parent_key, specs[0].key)
        self.assertEqual(specs[0].value, "example.com")

    def test_ip_observation_has_no_parent(self):
        specs = derive_assets("10.0.0.5")
        self.assertEqual([spec.type for spec in specs], ["ip"])
        self.assertIsNone(specs[0].parent_key)
        self.assertEqual(specs[0].scope_target, "10.0.0.5")

    def test_host_port_derives_a_service(self):
        specs = derive_assets("api.example.com:8443")
        self.assertEqual(specs[-1].type, "service")
        self.assertEqual(specs[-1].key, "service:api.example.com:8443")
        self.assertEqual(specs[-1].parent_key, "subdomain:api.example.com")

    def test_default_port_and_query_are_normalized_away(self):
        first = derive_assets("https://api.example.com/a")
        second = derive_assets("https://api.example.com:443/a?x=1#frag")
        self.assertEqual([spec.key for spec in first], [spec.key for spec in second])

    def test_explicit_root_domain_hint_overrides_the_suffix_heuristic(self):
        self.assertEqual(registrable_domain("foo.example.co.uk"), "example.co.uk")
        specs = derive_assets({"value": "example.co.uk", "type": "root_domain"})
        self.assertEqual([spec.type for spec in specs], ["root_domain"])
        self.assertEqual(specs[0].key, "root_domain:example.co.uk")

    def test_app_observation_needs_a_url_or_a_host(self):
        with self.assertRaises(AssetError):
            derive_assets({"value": "jenkins", "type": "app"})
        specs = derive_assets(
            {"value": "jenkins", "type": "app", "attributes": {"host": "api.example.com"}}
        )
        self.assertEqual(specs[-1].type, "app")
        self.assertEqual(specs[-1].parent_key, "subdomain:api.example.com")

    def test_contradictory_type_hint_is_rejected(self):
        with self.assertRaises(AssetError):
            derive_assets({"value": "api.example.com", "type": "ip"})

    def test_endpoint_without_a_scheme_is_rejected(self):
        with self.assertRaises(AssetError):
            derive_assets({"value": "api.example.com/login", "type": "endpoint"})

    def test_wildcard_is_not_an_asset(self):
        with self.assertRaises(AssetError):
            derive_assets("*.example.com")


class AssetGraphTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.project = _init_project(self.root)

    def tearDown(self):
        self.temp.cleanup()

    def test_observations_are_deduplicated(self):
        graph = AssetGraph(self.project)
        first = graph.add_observations(["https://api.example.com/login"], source="recon-osint")
        second = graph.add_observations(["https://api.example.com/login"], source="manual")
        self.assertEqual(first["asset_count"], 4)
        self.assertEqual(second["asset_count"], 4)
        self.assertEqual(second["created"], [])

        stored = {item["asset_id"]: item for item in AssetGraph(self.project).view()}
        endpoint = stored[ENDPOINT]
        self.assertEqual(endpoint["observation_count"], 2)
        self.assertEqual(endpoint["sources"], ["recon-osint", "manual"])

    def test_existing_assets_are_never_rewritten(self):
        graph = AssetGraph(self.project)
        graph.add_observations(["https://api.example.com/login"])
        before = {item["asset_id"]: item for item in AssetGraph(self.project).view()}

        graph.add_observations(["https://api.example.com/login", "10.0.0.5:22"])
        after = {item["asset_id"]: item for item in AssetGraph(self.project).view()}

        self.assertTrue(set(before).issubset(set(after)))
        for asset_id, asset in before.items():
            self.assertEqual(after[asset_id]["parent_id"], asset["parent_id"])
            self.assertEqual(after[asset_id]["type"], asset["type"])
            self.assertEqual(after[asset_id]["first_seen"], asset["first_seen"])
        self.assertEqual(len(AssetGraph(self.project).document["observations"]), 3)

    def test_scope_decides_the_denominator(self):
        AssetGraph(self.project).add_observations(
            [
                "https://api.example.com/in-scope",
                "https://excluded.example.com/blocked",
                "https://evil.test/outside",
            ]
        )
        coverage = AssetGraph(self.project).coverage()
        self.assertEqual(coverage["denominator"], 1)
        self.assertEqual(coverage["out_of_scope_endpoints"], 2)
        self.assertEqual(
            coverage["untested_endpoints"],
            [
                {
                    "asset_id": "endpoint:https://api.example.com/in-scope",
                    "value": "https://api.example.com/in-scope",
                }
            ],
        )

    def test_cidr_scope_matches_ip_assets(self):
        AssetGraph(self.project).add_observations(["10.0.0.5:22", "10.9.9.9:22"])
        assets = {item["asset_id"]: item for item in AssetGraph(self.project).view()}
        self.assertTrue(assets["service:10.0.0.5:22"]["in_scope"])
        self.assertFalse(assets["service:10.9.9.9:22"]["in_scope"])

    def test_running_a_tool_is_not_coverage(self):
        record = _add_evidence(self.project)
        AssetGraph(self.project).add_observations(["https://api.example.com/login"])
        coverage = AssetGraph(self.project).coverage()
        self.assertEqual(coverage["numerator"], 0)
        self.assertEqual(coverage["denominator"], 1)
        self.assertEqual(coverage["evidence_records"], 1)
        self.assertEqual(coverage["tested_endpoints"], [])
        self.assertIsNotNone(record["evidence_id"])

    def test_anchor_marks_an_endpoint_as_tested(self):
        record = _add_evidence(self.project)
        graph = AssetGraph(self.project)
        graph.add_observations(["https://api.example.com/login"])
        result = graph.anchor(
            asset_id=ENDPOINT,
            record_type="evidence",
            record_id=record["evidence_id"],
            note="manual request/response review",
        )
        self.assertTrue(result["created"])

        coverage = AssetGraph(self.project).coverage()
        self.assertEqual(coverage["numerator"], 1)
        self.assertEqual(coverage["coverage_percent"], 100.0)
        self.assertEqual(coverage["untested_endpoints"], [])

        repeated = AssetGraph(self.project).anchor(
            asset_id=ENDPOINT,
            record_type="evidence",
            record_id=record["evidence_id"],
        )
        self.assertFalse(repeated["created"])
        self.assertEqual(AssetGraph(self.project).coverage()["anchor_count"], 1)

    def test_record_level_asset_id_counts_as_an_anchor(self):
        _add_evidence(self.project)
        AssetGraph(self.project).add_observations(["https://api.example.com/login"])
        index_path = self.project / "evidence" / "evidence-index.json"
        document = json.loads(index_path.read_text(encoding="utf-8"))
        document["records"][0]["asset_id"] = ENDPOINT
        index_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")

        coverage = AssetGraph(self.project).coverage()
        self.assertEqual(coverage["numerator"], 1)
        self.assertEqual(coverage["anchor_count"], 1)

    def test_finding_anchor_counts(self):
        record = _add_evidence(self.project)
        graph = AssetGraph(self.project)
        graph.add_observations(["https://api.example.com/login"])
        finding = FindingRegistry(self.project).add_finding(
            title="Example finding",
            risk="medium",
            asset="example.com",
            skill="web-sqli",
            evidence_ids=[record["evidence_id"]],
        )
        graph.anchor(
            asset_id=ENDPOINT,
            record_type="finding",
            record_id=finding["finding_id"],
        )
        coverage = AssetGraph(self.project).coverage()
        self.assertEqual(coverage["numerator"], 1)
        self.assertEqual(coverage["findings"], 1)

    def test_anchor_rejects_unknown_asset_record_and_type(self):
        record = _add_evidence(self.project)
        graph = AssetGraph(self.project)
        graph.add_observations(["https://api.example.com/login"])
        with self.assertRaises(AssetError):
            graph.anchor(
                asset_id="endpoint:https://ghost.example.com/x",
                record_type="evidence",
                record_id=record["evidence_id"],
            )
        with self.assertRaises(AssetError):
            graph.anchor(asset_id=ENDPOINT, record_type="evidence", record_id="EV-9999")
        with self.assertRaises(AssetError):
            graph.anchor(asset_id=ENDPOINT, record_type="note", record_id="EV-0001")

    def test_dangling_anchor_is_reported(self):
        _add_evidence(self.project)
        index_path = self.project / "evidence" / "evidence-index.json"
        document = json.loads(index_path.read_text(encoding="utf-8"))
        document["records"][0]["asset_id"] = "endpoint:https://ghost.example.com/x"
        index_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")

        coverage = AssetGraph(self.project).coverage()
        self.assertEqual(
            coverage["dangling_anchor_asset_ids"], ["endpoint:https://ghost.example.com/x"]
        )
        self.assertEqual(coverage["numerator"], 0)

    def test_project_without_a_graph_stays_backward_compatible(self):
        _add_evidence(self.project)
        self.assertIsNone(coverage_for_project(self.project))
        coverage = AssetGraph(self.project).coverage()
        self.assertEqual((coverage["numerator"], coverage["denominator"]), (0, 0))
        self.assertIsNone(coverage["coverage_percent"])
        self.assertEqual(coverage["asset_count"], 0)
        self.assertFalse((self.project / GRAPH_RELATIVE_PATH).exists())

    def test_graph_document_and_renderers(self):
        AssetGraph(self.project).add_observations(["https://api.example.com/login"])
        document = AssetGraph(self.project).graph_document()
        self.assertEqual(document["counts_by_type"]["endpoint"], 1)

        by_id = {item["asset_id"]: item for item in document["assets"]}
        self.assertEqual(by_id[ENDPOINT]["child_ids"], [])
        self.assertEqual(by_id["service:api.example.com:443"]["child_ids"], [ENDPOINT])
        self.assertTrue(by_id[ENDPOINT]["in_scope"])

        tree = render_tree(document["assets"])
        self.assertIn("endpoint https://api.example.com/login", tree)
        mermaid = render_mermaid(document["assets"])
        self.assertIn("graph TD", mermaid)
        self.assertIn("-->", mermaid)


class AssetCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.project = _init_project(self.root, name="Cli")

    def tearDown(self):
        self.temp.cleanup()

    def test_cli_add_list_graph_and_coverage(self):
        observations = self.root / "observations.json"
        observations.write_text(
            json.dumps(
                [
                    "https://api.example.com/login",
                    {"value": "10.0.0.5:22", "type": "service", "source": "nmap"},
                ]
            ),
            encoding="utf-8",
        )
        exit_code, output = _run_cli(
            [
                "asset",
                "add",
                "--project",
                str(self.project),
                "--from-file",
                str(observations),
                "--source",
                "recon-osint",
            ]
        )
        self.assertEqual(exit_code, 0)
        self.assertIn("Created assets:", output)

        exit_code, output = _run_cli(
            ["asset", "list", "--project", str(self.project), "--type", "endpoint"]
        )
        self.assertEqual(exit_code, 0)
        self.assertIn(ENDPOINT, output)

        exit_code, output = _run_cli(
            ["asset", "graph", "--project", str(self.project), "--format", "mermaid"]
        )
        self.assertEqual(exit_code, 0)
        self.assertIn("graph TD", output)

        exit_code, output = _run_cli(
            ["asset", "coverage", "--project", str(self.project), "--format", "json"]
        )
        self.assertEqual(exit_code, 0)
        coverage = json.loads(output)
        self.assertEqual(coverage["denominator"], 1)
        self.assertEqual(coverage["numerator"], 0)

    def test_cli_anchor_and_coverage_text(self):
        record = _add_evidence(self.project)
        _run_cli(
            [
                "asset",
                "add",
                "--project",
                str(self.project),
                "--observation",
                "https://api.example.com/login",
            ]
        )
        exit_code, output = _run_cli(
            [
                "asset",
                "anchor",
                "--project",
                str(self.project),
                "--asset-id",
                ENDPOINT,
                "--evidence",
                record["evidence_id"],
            ]
        )
        self.assertEqual(exit_code, 0)
        self.assertIn("Anchored evidence", output)

        exit_code, output = _run_cli(["asset", "coverage", "--project", str(self.project)])
        self.assertEqual(exit_code, 0)
        self.assertIn("Tested endpoints: 1", output)
        self.assertIn("Coverage: 100.0%", output)

    def test_cli_rejects_invalid_observations(self):
        exit_code, _ = _run_cli(
            [
                "asset",
                "add",
                "--project",
                str(self.project),
                "--observation",
                "api.example.com",
                "--type",
                "ip",
            ]
        )
        self.assertEqual(exit_code, 2)
        self.assertFalse((self.project / GRAPH_RELATIVE_PATH).exists())

        exit_code, _ = _run_cli(["asset", "add", "--project", str(self.project)])
        self.assertEqual(exit_code, 2)

    def test_cli_rejects_unknown_anchor(self):
        exit_code, _ = _run_cli(
            [
                "asset",
                "anchor",
                "--project",
                str(self.project),
                "--asset-id",
                ENDPOINT,
                "--evidence",
                "EV-0001",
            ]
        )
        self.assertEqual(exit_code, 2)


class ReportAssetCoverageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.project = _init_project(self.root, name="Report")
        self.record = _add_evidence(self.project)
        for relative in (
            "recon/recon-report.md",
            "assets/asset-inventory.json",
            "assets/attack-surface.md",
            "threat-model/threat-model.md",
            "threat-model/test-paths.md",
            "vulnerabilities/candidate-list.json",
            "vulnerabilities/finding-registry.json",
            "verification/verification-result.json",
            "exploitation/exploitation-evidence.md",
            "post-exploitation/impact-evidence.md",
        ):
            path = self.project / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('{"findings": []}\n' if relative.endswith(".json") else "# stub\n", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def test_report_contains_the_asset_coverage_section(self):
        graph = AssetGraph(self.project)
        graph.add_observations(["https://api.example.com/login", "https://api.example.com/admin"])
        graph.anchor(
            asset_id=ENDPOINT,
            record_type="evidence",
            record_id=self.record["evidence_id"],
        )

        generated = generate_report(self.project)
        self.assertTrue(generated.asset_coverage.is_file())
        final_report = generated.final_report.read_text(encoding="utf-8")
        self.assertIn("## Asset Coverage", final_report)
        self.assertIn("In-scope endpoints", final_report)

        section = generated.asset_coverage.read_text(encoding="utf-8")
        self.assertIn("| In-scope endpoints | 2 |", section)
        self.assertIn("| Tested endpoints | 1 |", section)
        self.assertIn("| Coverage | 50.0% |", section)
        self.assertIn("endpoint:https://api.example.com/admin", section)

    def test_report_without_a_graph_still_generates(self):
        generated = generate_report(self.project)
        section = generated.asset_coverage.read_text(encoding="utf-8")
        self.assertIn("No asset graph was recorded", section)
        self.assertIn("## Asset Coverage", generated.final_report.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
