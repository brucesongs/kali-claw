#!/usr/bin/env python3
"""Standalone acceptance check for the computed asset graph and coverage (R1).

The check uses isolated temporary projects and the real CLI.  It does not
contact a target, use the network, or call an external model provider.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
import traceback
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from typing import Any, Sequence


ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from kali_claw.assets import GRAPH_RELATIVE_PATH  # noqa: E402
from kali_claw.cli import run_cli  # noqa: E402
from kali_claw.project import init_project  # noqa: E402


SCOPE = ["example.com", "*.example.com", "10.0.0.0/24", "!excluded.example.com"]
ENDPOINT = "endpoint:https://api.example.com/login"
SECOND_ENDPOINT = "endpoint:https://api.example.com/admin"
OUT_OF_SCOPE_ENDPOINT = "endpoint:https://evil.test/x"
EXCLUDED_ENDPOINT = "endpoint:https://excluded.example.com/x"


class Checker:
    """Collect named assertions and report them one by one."""

    def __init__(self) -> None:
        self.results: list[tuple[str, bool, str]] = []

    def check(self, name: str, passed: bool, detail: str = "") -> bool:
        self.results.append((name, bool(passed), detail))
        return bool(passed)

    @property
    def passed(self) -> int:
        return sum(1 for _, ok, _ in self.results if ok)

    @property
    def total(self) -> int:
        return len(self.results)


def cli(argv: Sequence[str]) -> tuple[int, str]:
    """Run one real CLI command and capture its exit code and stdout."""
    output = StringIO()
    try:
        with redirect_stdout(output):
            exit_code = run_cli(list(argv))
    except SystemExit as exc:  # argparse exits land here.
        exit_code = exc.code if isinstance(exc.code, int) else 1
    return exit_code, output.getvalue()


def _init_project(root: Path, name: str) -> Path:
    authorization = root / f"{name}-authorization.txt"
    authorization.write_text("signed authorization\n", encoding="utf-8")
    project = root / name
    init_project(
        name=name,
        client="Client",
        output=str(project),
        target_type="web",
        scope_values=SCOPE,
        scope_file=None,
        authorization_file=str(authorization),
        start_time="2026-12-15T09:00:00+08:00",
        end_time="2026-12-15T18:00:00+08:00",
        emergency_contact="Duty desk",
        prohibited_actions=[],
    )
    return project


def _add_evidence(root: Path, project: Path, target: str = "example.com") -> str:
    raw_output = root / f"{project.name}-nmap.txt"
    raw_output.write_text("HOST UP\n", encoding="utf-8")
    exit_code, output = cli(
        [
            "evidence",
            "add",
            "--project",
            str(project),
            "--stage",
            "recon",
            "--skill",
            "recon-osint",
            "--tool",
            "nmap",
            "--tool-version",
            "7.94",
            "--target",
            target,
            "--command",
            "nmap -sV example.com",
            "--raw-output",
            str(raw_output),
            "--result-summary",
            "One host confirmed",
            "--judgement",
            "asset-confirmed",
        ]
    )
    if exit_code != 0:
        raise RuntimeError(f"evidence add failed: {output}")
    for line in output.splitlines():
        if line.startswith("Added evidence:"):
            return line.split(":", 1)[1].strip()
    raise RuntimeError(f"evidence id not reported: {output}")


def _coverage(project: Path) -> dict[str, Any]:
    exit_code, output = cli(["asset", "coverage", "--project", str(project), "--format", "json"])
    if exit_code != 0:
        raise RuntimeError(f"asset coverage failed: {output}")
    return json.loads(output)


def _graph(project: Path) -> dict[str, Any]:
    exit_code, output = cli(["asset", "graph", "--project", str(project), "--format", "json"])
    if exit_code != 0:
        raise RuntimeError(f"asset graph failed: {output}")
    return json.loads(output)


def _complete_stage_artifacts(project: Path) -> None:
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
        path = project / relative
        if path.is_file() and path.stat().st_size > 0:
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            '{"findings": []}\n' if relative.endswith(".json") else "# stub\n",
            encoding="utf-8",
        )


def _patch_record_asset_id(project: Path, asset_id: str, record_index: int = 0) -> None:
    index_path = project / "evidence" / "evidence-index.json"
    document = json.loads(index_path.read_text(encoding="utf-8"))
    document["records"][record_index]["asset_id"] = asset_id
    index_path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def execute(keep: bool = False, verbose: bool = False) -> int:
    root = Path(tempfile.mkdtemp(prefix="kali-claw-asset-graph-"))
    checker = Checker()
    try:
        project = _init_project(root, "asset-graph")
        evidence_id = _add_evidence(root, project)

        # 1. parent derivation from one raw observation
        exit_code, output = cli(
            [
                "asset",
                "add",
                "--project",
                str(project),
                "--observation",
                "https://api.example.com/login",
                "--observation",
                "https://api.example.com/admin",
                "--source",
                "recon-osint",
            ]
        )
        graph = _graph(project)
        by_id = {item["asset_id"]: item for item in graph["assets"]}
        checker.check(
            "endpoint observation derives service, host and root ancestors",
            exit_code == 0
            and by_id[ENDPOINT]["parent_id"] == "service:api.example.com:443"
            and by_id["service:api.example.com:443"]["parent_id"] == "subdomain:api.example.com"
            and by_id["subdomain:api.example.com"]["parent_id"] == "root_domain:example.com"
            and by_id["root_domain:example.com"]["parent_id"] is None,
            output if exit_code != 0 else "",
        )

        # 2. dedupe of a repeated observation
        before = len(graph["assets"])
        exit_code, output = cli(
            [
                "asset",
                "add",
                "--project",
                str(project),
                "--observation",
                "https://api.example.com/login",
                "--format",
                "json",
            ]
        )
        result = json.loads(output) if exit_code == 0 else {}
        after = _graph(project)
        checker.check(
            "repeated observation is deduplicated",
            exit_code == 0
            and result.get("created") == []
            and len(after["assets"]) == before
            and next(
                item["observation_count"]
                for item in after["assets"]
                if item["asset_id"] == ENDPOINT
            )
            == 2,
            output if exit_code != 0 else "",
        )

        # 3. default port, query and fragment never create a new asset
        exit_code, output = cli(
            [
                "asset",
                "add",
                "--project",
                str(project),
                "--observation",
                "https://api.example.com:443/login?next=/admin#top",
                "--format",
                "json",
            ]
        )
        result = json.loads(output) if exit_code == 0 else {}
        checker.check(
            "default port, query and fragment do not create new assets",
            exit_code == 0 and result.get("created") == [],
            output if exit_code != 0 else "",
        )

        # 4. explicit root_domain hint
        exit_code, output = cli(
            [
                "asset",
                "add",
                "--project",
                str(project),
                "--observation",
                "example.co.uk",
                "--type",
                "root_domain",
            ]
        )
        checker.check(
            "explicit root_domain hint is accepted",
            exit_code == 0
            and any(
                item["asset_id"] == "root_domain:example.co.uk"
                for item in _graph(project)["assets"]
            ),
            output if exit_code != 0 else "",
        )

        # 5. contradictory type hint is rejected and leaves the graph untouched
        snapshot = json.dumps(_graph(project)["assets"], sort_keys=True)
        exit_code, output = cli(
            [
                "asset",
                "add",
                "--project",
                str(project),
                "--observation",
                "api.example.com",
                "--type",
                "ip",
            ]
        )
        checker.check(
            "contradictory type hint is rejected without mutating the graph",
            exit_code == 2 and json.dumps(_graph(project)["assets"], sort_keys=True) == snapshot,
            output,
        )

        # 6. an endpoint observation needs a scheme
        exit_code, output = cli(
            [
                "asset",
                "add",
                "--project",
                str(project),
                "--observation",
                "api.example.com/login",
                "--type",
                "endpoint",
            ]
        )
        checker.check("endpoint observation without a scheme is rejected", exit_code == 2, output)

        # 7. out-of-scope and excluded hosts stay out of the denominator
        exit_code, output = cli(
            [
                "asset",
                "add",
                "--project",
                str(project),
                "--observation",
                "https://evil.test/x",
                "--observation",
                "https://excluded.example.com/x",
            ]
        )
        coverage = _coverage(project)
        assets_by_id = {item["asset_id"]: item for item in _graph(project)["assets"]}
        checker.check(
            "out-of-scope and excluded endpoints are stored but out of scope",
            exit_code == 0
            and assets_by_id[OUT_OF_SCOPE_ENDPOINT]["in_scope"] is False
            and assets_by_id[EXCLUDED_ENDPOINT]["in_scope"] is False,
            output if exit_code != 0 else "",
        )

        # 8. denominator counts in-scope endpoints only
        checker.check(
            "coverage denominator counts only in-scope endpoints",
            coverage["denominator"] == 2
            and coverage["out_of_scope_endpoints"] == 2
            and sorted(item["asset_id"] for item in coverage["untested_endpoints"])
            == sorted([ENDPOINT, SECOND_ENDPOINT]),
            json.dumps(coverage["untested_endpoints"]),
        )

        # 9. running a tool is not coverage
        checker.check(
            "evidence without an anchor does not count as tested",
            coverage["numerator"] == 0
            and coverage["evidence_records"] >= 1
            and coverage["tested_endpoints"] == [],
            json.dumps({"numerator": coverage["numerator"], "records": coverage["evidence_records"]}),
        )

        # 10. anchoring marks an endpoint as tested
        exit_code, output = cli(
            [
                "asset",
                "anchor",
                "--project",
                str(project),
                "--asset-id",
                ENDPOINT,
                "--evidence",
                evidence_id,
                "--note",
                "manual request review",
            ]
        )
        coverage = _coverage(project)
        checker.check(
            "anchored evidence marks the endpoint as tested",
            exit_code == 0
            and coverage["numerator"] == 1
            and coverage["tested_endpoints"] == [ENDPOINT]
            and coverage["coverage_percent"] == 50.0,
            output if exit_code != 0 else json.dumps(coverage),
        )

        # 11. anchors are idempotent
        exit_code, output = cli(
            [
                "asset",
                "anchor",
                "--project",
                str(project),
                "--asset-id",
                ENDPOINT,
                "--evidence",
                evidence_id,
            ]
        )
        checker.check(
            "repeated anchor is idempotent",
            exit_code == 0 and "no (already anchored)" in output and _coverage(project)["anchor_count"] == 1,
            output,
        )

        # 12. record-level asset_id counts as an anchor
        _patch_record_asset_id(project, SECOND_ENDPOINT)
        coverage = _coverage(project)
        checker.check(
            "record-level asset_id counts as an anchor",
            coverage["numerator"] == 2 and coverage["coverage_percent"] == 100.0,
            json.dumps(coverage["tested_endpoints"]),
        )

        # 13. finding anchors count
        exit_code, output = cli(
            [
                "finding",
                "add",
                "--project",
                str(project),
                "--title",
                "Example finding",
                "--risk",
                "medium",
                "--asset",
                "example.com",
                "--skill",
                "web-sqli",
                "--evidence",
                evidence_id,
            ]
        )
        finding_id = ""
        for line in output.splitlines():
            if line.startswith("Added finding:"):
                finding_id = line.split(":", 1)[1].strip()
        exit_code, anchor_output = cli(
            [
                "asset",
                "anchor",
                "--project",
                str(project),
                "--asset-id",
                SECOND_ENDPOINT,
                "--finding",
                finding_id or "F-0000",
            ]
        )
        coverage = _coverage(project)
        checker.check(
            "finding anchor counts and is reported",
            exit_code == 0 and coverage["anchor_count"] == 3 and coverage["findings"] == 1,
            anchor_output,
        )

        # 14. unknown asset and unknown record are rejected
        exit_code_unknown_asset, output_unknown_asset = cli(
            [
                "asset",
                "anchor",
                "--project",
                str(project),
                "--asset-id",
                "endpoint:https://ghost.example.com/x",
                "--evidence",
                evidence_id,
            ]
        )
        exit_code_unknown_record, output_unknown_record = cli(
            [
                "asset",
                "anchor",
                "--project",
                str(project),
                "--asset-id",
                ENDPOINT,
                "--evidence",
                "EV-9999",
            ]
        )
        checker.check(
            "unknown asset and unknown record are rejected",
            exit_code_unknown_asset == 2 and exit_code_unknown_record == 2,
            f"{output_unknown_asset.strip()} | {output_unknown_record.strip()}",
        )

        # 15. dangling anchors are reported, not silently dropped
        _patch_record_asset_id(project, "endpoint:https://ghost.example.com/x", record_index=0)
        coverage = _coverage(project)
        checker.check(
            "dangling anchor is reported",
            coverage["dangling_anchor_asset_ids"] == ["endpoint:https://ghost.example.com/x"],
            json.dumps(coverage["dangling_anchor_asset_ids"]),
        )

        # 16. append-only behaviour
        graph = _graph(project)
        stored_before = {
            item["asset_id"]: (item["type"], item["parent_id"], item["first_seen"])
            for item in graph["assets"]
        }
        observations_before = len(graph["observations"])
        cli(
            [
                "asset",
                "add",
                "--project",
                str(project),
                "--observation",
                "10.0.0.5:22",
            ]
        )
        graph_after = _graph(project)
        stored_after = {
            item["asset_id"]: (item["type"], item["parent_id"], item["first_seen"])
            for item in graph_after["assets"]
        }
        checker.check(
            "graph stays append-only: earlier assets are unchanged and observations grow",
            all(stored_after.get(key) == value for key, value in stored_before.items())
            and len(graph_after["observations"]) == observations_before + 1
            and "service:10.0.0.5:22" in stored_after,
            "earlier assets rewritten" if stored_after else "no assets",
        )

        # 17. renderers expose the hierarchy
        exit_code, tree = cli(["asset", "graph", "--project", str(project)])
        exit_code_mermaid, mermaid = cli(
            ["asset", "graph", "--project", str(project), "--format", "mermaid"]
        )
        checker.check(
            "text tree and Mermaid export expose the hierarchy",
            exit_code == 0
            and exit_code_mermaid == 0
            and "endpoint https://api.example.com/login" in tree
            and mermaid.startswith("graph TD")
            and "-->" in mermaid,
            tree if exit_code != 0 else "",
        )

        # 18. a project without a graph stays backward compatible
        legacy = _init_project(root, "legacy")
        legacy_evidence = _add_evidence(root, legacy)
        exit_code, output = cli(["asset", "coverage", "--project", str(legacy)])
        legacy_coverage = _coverage(legacy)
        checker.check(
            "project without an asset graph stays backward compatible",
            exit_code == 0
            and legacy_evidence.startswith("EV-")
            and (legacy_coverage["numerator"], legacy_coverage["denominator"]) == (0, 0)
            and legacy_coverage["coverage_percent"] is None
            and not (legacy / GRAPH_RELATIVE_PATH).exists(),
            output,
        )

        # 19. the report gains an asset coverage section
        _complete_stage_artifacts(project)
        exit_code, output = cli(["report", "generate", "--project", str(project)])
        final_report = (project / "report" / "final-report.md").read_text(encoding="utf-8")
        section = (project / "report" / "asset-coverage.md").read_text(encoding="utf-8")
        checker.check(
            "report gains an asset coverage section",
            exit_code == 0
            and "## Asset Coverage" in final_report
            and "| In-scope endpoints | 2 |" in section
            and "| Tested endpoints |" in section,
            output if exit_code != 0 else "",
        )

        # 20. the write side binds evidence to a computed asset
        anchor_project = _init_project(root, "anchor")
        cli(
            [
                "asset",
                "add",
                "--project",
                str(anchor_project),
                "--observation",
                "https://api.example.com/login",
                "--observation",
                "https://evil.test/x",
                "--source",
                "recon-osint",
            ]
        )
        anchor_raw = root / "anchor-nmap.txt"
        anchor_raw.write_text("HOST UP\n", encoding="utf-8")
        exit_code, output = cli(
            [
                "evidence",
                "add",
                "--project",
                str(anchor_project),
                "--stage",
                "recon",
                "--skill",
                "recon-osint",
                "--tool",
                "nmap",
                "--tool-version",
                "7.94",
                "--target",
                "example.com",
                "--command",
                "nmap -sV example.com",
                "--raw-output",
                str(anchor_raw),
                "--result-summary",
                "One host confirmed",
                "--judgement",
                "asset-confirmed",
                "--asset-id",
                ENDPOINT,
            ]
        )
        anchor_coverage = _coverage(anchor_project)
        checker.check(
            "evidence add --asset-id binds the asset and coverage counts it",
            exit_code == 0
            and "Asset: " + ENDPOINT in output
            and ENDPOINT in anchor_coverage["tested_endpoints"]
            and anchor_coverage["numerator"] == 1,
            output,
        )

        # 21. an unknown asset id is refused on the write side
        unknown_raw = root / "anchor-unknown.txt"
        unknown_raw.write_text("HOST UP\n", encoding="utf-8")
        exit_code, output = cli(
            [
                "evidence",
                "add",
                "--project",
                str(anchor_project),
                "--stage",
                "recon",
                "--skill",
                "recon-osint",
                "--tool",
                "nmap",
                "--tool-version",
                "7.94",
                "--target",
                "example.com",
                "--command",
                "nmap -sV example.com",
                "--raw-output",
                str(unknown_raw),
                "--result-summary",
                "One host confirmed",
                "--judgement",
                "asset-confirmed",
                "--asset-id",
                "endpoint:https://nope.example.com/x",
            ]
        )
        checker.check(
            "evidence add refuses an unknown asset id",
            exit_code == 2 and "asset not found" in output,
            output,
        )

        # 22. an out-of-scope anchor never enters the denominator
        out_of_scope_raw = root / "anchor-out-of-scope.txt"
        out_of_scope_raw.write_text("HOST UP\n", encoding="utf-8")
        exit_code, output = cli(
            [
                "evidence",
                "add",
                "--project",
                str(anchor_project),
                "--stage",
                "recon",
                "--skill",
                "recon-osint",
                "--tool",
                "nmap",
                "--tool-version",
                "7.94",
                "--target",
                "example.com",
                "--command",
                "nmap -sV evil.test",
                "--raw-output",
                str(out_of_scope_raw),
                "--result-summary",
                "Out-of-scope host observed",
                "--judgement",
                "informational",
                "--asset-id",
                OUT_OF_SCOPE_ENDPOINT,
            ]
        )
        out_of_scope_coverage = _coverage(anchor_project)
        checker.check(
            "an out-of-scope anchor never enters the denominator",
            exit_code == 0
            and out_of_scope_coverage["denominator"] == 1
            and out_of_scope_coverage["numerator"] == 1
            and OUT_OF_SCOPE_ENDPOINT in out_of_scope_coverage["anchored_out_of_scope_asset_ids"],
            output,
        )

        # 23. findings carry the same write-side anchor
        finding_evidence = _add_evidence(root, anchor_project)
        exit_code, output = cli(
            [
                "finding",
                "add",
                "--project",
                str(anchor_project),
                "--title",
                "Weak TLS configuration",
                "--risk",
                "medium",
                "--asset",
                "example.com",
                "--skill",
                "recon-osint",
                "--evidence",
                finding_evidence,
                "--asset-id",
                ENDPOINT,
            ]
        )
        checker.check(
            "finding add --asset-id binds the asset",
            exit_code == 0 and "Asset: " + ENDPOINT in output,
            output,
        )

        if verbose:
            for name, ok, detail in checker.results:
                print(f"[{name}] {detail}")
        for name, ok, _ in checker.results:
            print(f"{'PASS' if ok else 'FAIL'}  {name}")
        print(f"Checks: {checker.passed}/{checker.total} passed")
        if checker.total < 12:
            print("FAIL  fewer than 12 assertions were executed")
            return 1
        return 0 if checker.passed == checker.total else 1
    finally:
        if keep:
            print(f"Retained workspace: {root}")
        else:
            shutil.rmtree(root, ignore_errors=True)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--keep",
        action="store_true",
        help="retain the temporary acceptance projects for local debugging",
    )
    parser.add_argument("--verbose", action="store_true", help="print captured CLI output")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        return execute(keep=args.keep, verbose=args.verbose)
    except Exception:
        print("Asset graph acceptance: FAIL")
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
