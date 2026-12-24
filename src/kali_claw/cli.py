"""Command-line interface for the kali-claw full-cycle workbench."""

from __future__ import annotations

import argparse
import json
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Sequence

from . import __version__
from .agents import AGENT_ADAPTERS
from .artifacts import ArtifactError, submit_artifact
from .assets import ASSET_TYPES, AssetError, AssetGraph, render_mermaid, render_tree
from .authorization_audit import verify_audit_export_file
from .authorization_delivery import (
    build_read_only_delivery,
    verify_read_only_delivery,
)
from .authorization_profile import AuthorizationProfile, load_profile, save_profile
from .evidence import EvidenceStore
from .fake_model import DEFAULT_FAKE_MODEL_API_KEY, FakeModelServer
from .findings import FINDING_RISKS, FINDING_STATUSES, FindingRegistry
from .project import ProjectError, init_project, load_project
from .report import generate_report
from .retest import RETEST_VERDICTS, RetestError, run_retest
from .sandbox import NETWORK_MODES, SANDBOX_MODES, build_policy, describe_policy, sandbox_available
from .schemas import STAGE_REQUIREMENTS, TARGET_TYPES
from .skills import (
    SkillSelectionError,
    build_stage_prompt,
    select_skill,
    skill_catalog_rows,
)
from .scope import is_target_in_scope
from .stage_runner import StageRunError, run_stage
from .state import ProjectStatusSnapshot, refresh_status
from .tools import ToolRunError, run_tool
from .web import WebServer


class CLIError(RuntimeError):
    """Raised for user-facing CLI errors."""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kali-claw",
        description="Standard-driven full-cycle penetration testing workbench",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    commands = parser.add_subparsers(dest="top_command", required=True)

    project = commands.add_parser("project", help="Manage a kali-claw project")
    project_commands = project.add_subparsers(dest="project_command", required=True)

    project_init = project_commands.add_parser("init", help="Initialize a project workspace")
    project_init.add_argument("--name", required=True, help="Project name")
    project_init.add_argument("--client", required=True, help="Client or engagement owner")
    project_init.add_argument(
        "--output",
        default=None,
        help="Project output directory (default: slugified project name)",
    )
    project_init.add_argument(
        "--target-type",
        choices=sorted(TARGET_TYPES),
        default="web",
        help="Primary target type",
    )
    project_init.add_argument(
        "--scope",
        action="append",
        default=[],
        help="Authorized scope entry; repeat as needed",
    )
    project_init.add_argument(
        "--scope-file",
        help="JSON file containing a scope array or an object with a scope array",
    )
    project_init.add_argument(
        "--authorization-file",
        default=None,
        help="Path to the signed authorization document (or use an authorization profile)",
    )
    project_init.add_argument("--start-time", default=None, help="Authorization window start (ISO-8601)")
    project_init.add_argument("--end-time", default=None, help="Authorization window end (ISO-8601)")
    project_init.add_argument("--emergency-contact", default=None, help="Emergency contact")
    project_init.add_argument(
        "--authorization-profile",
        default=None,
        help="Path to a reusable local authorization profile JSON",
    )
    project_init.add_argument(
        "--save-authorization-profile",
        action="store_true",
        help="Save the authorization values to the local authorization profile",
    )
    authorization_mode_group = project_init.add_mutually_exclusive_group()
    authorization_mode_group.add_argument(
        "--ctf",
        action="store_true",
        help="Use an auto-generated local CTF authorization record",
    )
    authorization_mode_group.add_argument(
        "--lab",
        action="store_true",
        help="Use an auto-generated local lab authorization record",
    )
    project_init.add_argument(
        "--prohibited-action",
        action="append",
        default=[],
        help="Prohibited action; repeat as needed",
    )

    project_status = project_commands.add_parser("status", help="Show artifact-driven project status")
    project_status.add_argument("--project", default=".", help="Project directory")

    evidence = commands.add_parser("evidence", help="Manage project evidence")
    evidence_commands = evidence.add_subparsers(dest="evidence_command", required=True)
    evidence_add = evidence_commands.add_parser("add", help="Add a raw tool or skill output record")
    evidence_add.add_argument("--project", default=".", help="Project directory")
    evidence_add.add_argument("--stage", required=True, choices=list(STAGE_REQUIREMENTS))
    evidence_add.add_argument("--skill", required=True, help="Skill that produced the evidence")
    evidence_add.add_argument("--tool", required=True, help="Tool name, or 'none'")
    evidence_add.add_argument("--tool-version", required=True, help="Tool version, or 'none'")
    evidence_add.add_argument("--target", required=True, help="Authorized target")
    evidence_add.add_argument("--command", required=True, help="Raw command or operation description")
    evidence_add.add_argument("--raw-output", required=True, help="Path to non-empty raw output")
    evidence_add.add_argument("--result-summary", required=True, help="One-line result summary")
    evidence_add.add_argument(
        "--judgement",
        required=True,
        choices=[
            "asset-confirmed",
            "vulnerability-confirmed",
            "impact-confirmed",
            "not-confirmed",
            "failure",
            "informational",
        ],
    )
    evidence_add.add_argument("--operator", default="kali-claw", help="Operator identifier")
    evidence_add.add_argument("--started-at", help="ISO-8601 start timestamp")
    evidence_add.add_argument("--ended-at", help="ISO-8601 end timestamp")
    evidence_add.add_argument(
        "--human-approval",
        help="Approval reference; required for exploitation and post-exploitation",
    )
    evidence_add.add_argument(
        "--asset-id",
        help="Asset graph ID from `asset list`; binds this evidence to a computed asset",
    )

    evidence_show = evidence_commands.add_parser(
        "show", help="Print one evidence record with its raw output framed as untrusted data"
    )
    evidence_show.add_argument("--project", default=".", help="Project directory")
    evidence_show.add_argument(
        "--id", dest="evidence_id", required=True, help="Evidence ID, e.g. EV-0001"
    )
    evidence_show.add_argument("--format", choices=("text", "json"), default="text")

    stage = commands.add_parser("stage", help="Inspect workflow stages")
    stage_commands = stage.add_subparsers(dest="stage_command", required=True)
    stage_commands.add_parser("list", help="List stages and required artifacts")

    artifact = commands.add_parser("artifact", help="Submit controlled stage artifacts")
    artifact_commands = artifact.add_subparsers(dest="artifact_command", required=True)
    artifact_submit = artifact_commands.add_parser(
        "submit", help="Submit one required artifact through the workbench boundary"
    )
    artifact_submit.add_argument("--project", default=".", help="Project directory")
    artifact_submit.add_argument("--stage", required=True, choices=list(STAGE_REQUIREMENTS))
    artifact_submit.add_argument("--destination", required=True, help="Required artifact path")
    content_group = artifact_submit.add_mutually_exclusive_group(required=True)
    content_group.add_argument("--content", help="Artifact content")
    content_group.add_argument("--content-file", help="Path to a non-empty artifact file")
    artifact_submit.add_argument(
        "--human-approval",
        help="Approval reference; required for exploitation and post-exploitation",
    )

    skill = commands.add_parser("skill", help="Inspect target-aware skill selection")
    skill_commands = skill.add_subparsers(dest="skill_command", required=True)

    skill_list = skill_commands.add_parser("list", help="List recommended skills")
    skill_list.add_argument("--project", default=".", help="Project directory")
    skill_list.add_argument(
        "--target-type",
        choices=sorted(TARGET_TYPES),
        help="Override the project target type",
    )
    skill_list.add_argument(
        "--stage",
        choices=list(STAGE_REQUIREMENTS),
        help="Show only one workflow stage",
    )

    skill_recommend = skill_commands.add_parser(
        "recommend", help="Show the recommended skill for one stage"
    )
    skill_recommend.add_argument("--project", default=".", help="Project directory")
    skill_recommend.add_argument(
        "--target-type",
        choices=sorted(TARGET_TYPES),
        help="Override the project target type",
    )
    skill_recommend.add_argument("--stage", required=True, choices=list(STAGE_REQUIREMENTS))

    skill_prompt = skill_commands.add_parser(
        "prompt", help="Generate a structured stage prompt"
    )
    skill_prompt.add_argument("--project", default=".", help="Project directory")
    skill_prompt.add_argument("--stage", required=True, choices=list(STAGE_REQUIREMENTS))
    skill_prompt.add_argument("--skill", default=None, help="Override the recommended skill")
    skill_prompt.add_argument("--target", default=None, help="Authorized target")
    skill_prompt.add_argument(
        "--human-approval",
        help="Approval reference; required before high-risk execution",
    )

    scope = commands.add_parser("scope", help="Inspect authorization scope")
    scope_commands = scope.add_subparsers(dest="scope_command", required=True)
    scope_check = scope_commands.add_parser("check", help="Check whether a target is in scope")
    scope_check.add_argument("--project", default=".", help="Project directory")
    scope_check.add_argument("--target", required=True, help="Target host, URL, or IP address")

    run = commands.add_parser("run", help="Run one workflow stage")
    run.add_argument("stage", choices=list(STAGE_REQUIREMENTS), help="Stage to execute")
    run.add_argument("--project", default=".", help="Project directory")
    run.add_argument(
        "--agent",
        choices=sorted(AGENT_ADAPTERS),
        default="manual",
        help="Execution adapter (default: manual)",
    )
    run.add_argument(
        "--skill",
        default=None,
        help="Skill to invoke (default: target-type and stage aware)",
    )
    run.add_argument("--target", default=None, help="Authorized target for this stage")
    run.add_argument("--timeout", type=int, default=1800, help="Agent timeout in seconds")
    run.add_argument(
        "--human-approval",
        help="Approval reference; required for exploitation and post-exploitation",
    )
    run.add_argument(
        "--network",
        choices=list(NETWORK_MODES),
        default="scoped",
        help="Network boundary for external agents (default: scoped)",
    )
    run.add_argument(
        "--sandbox",
        choices=list(SANDBOX_MODES),
        default="required",
        help="OS sandbox mode for external agents (default: required)",
    )
    run.add_argument(
        "--allow-api-host",
        action="append",
        default=[],
        help="Additional host reachable in api-only mode; repeat as needed",
    )
    run.add_argument(
        "--allow-write-path",
        action="append",
        default=[],
        help="Additional writable path for the agent sandbox; repeat as needed",
    )
    run.add_argument(
        "--max-budget-usd",
        type=float,
        default=5.0,
        help="Spend cap for one external agent run (default: 5.0)",
    )

    policy = commands.add_parser("policy", help="Inspect the external agent boundary")
    policy_commands = policy.add_subparsers(dest="policy_command", required=True)
    policy_show = policy_commands.add_parser("show", help="Show the effective agent boundary policy")
    policy_show.add_argument(
        "--project",
        default=None,
        help="Project directory used to show the scope-derived egress allowlist",
    )
    policy_show.add_argument(
        "--network",
        choices=list(NETWORK_MODES),
        default="scoped",
        help="Network boundary (default: scoped)",
    )
    policy_show.add_argument(
        "--sandbox",
        choices=list(SANDBOX_MODES),
        default="required",
        help="OS sandbox mode (default: required)",
    )
    policy_show.add_argument(
        "--allow-api-host",
        action="append",
        default=[],
        help="Additional host reachable in api-only mode; repeat as needed",
    )
    policy_show.add_argument(
        "--allow-write-path",
        action="append",
        default=[],
        help="Additional writable path for the agent sandbox; repeat as needed",
    )
    policy_show.add_argument(
        "--max-budget-usd",
        type=float,
        default=5.0,
        help="Spend cap for one external agent run (default: 5.0)",
    )

    finding = commands.add_parser("finding", help="Manage evidence-bound findings")
    finding_commands = finding.add_subparsers(dest="finding_command", required=True)
    finding_add = finding_commands.add_parser("add", help="Add a finding to the registry")
    finding_add.add_argument("--project", default=".", help="Project directory")
    finding_add.add_argument("--title", required=True, help="Finding title")
    finding_add.add_argument("--risk", required=True, choices=sorted(FINDING_RISKS))
    finding_add.add_argument(
        "--status", default="candidate", choices=sorted(FINDING_STATUSES)
    )
    finding_add.add_argument("--asset", required=True, help="Affected asset")
    finding_add.add_argument("--skill", required=True, help="Skill that identified the finding")
    finding_add.add_argument(
        "--evidence",
        action="append",
        required=True,
        help="Evidence ID; repeat as needed",
    )
    finding_add.add_argument("--description", default="", help="Finding description")
    finding_add.add_argument(
        "--asset-id",
        help="Asset graph ID from `asset list`; binds this finding to a computed asset",
    )

    asset = commands.add_parser("asset", help="Manage the computed asset graph and coverage")
    asset_commands = asset.add_subparsers(dest="asset_command", required=True)

    asset_add = asset_commands.add_parser("add", help="Import raw asset observations in batch")
    asset_add.add_argument("--project", default=".", help="Project directory")
    asset_add.add_argument(
        "--observation",
        action="append",
        default=[],
        help="Raw observation value, e.g. https://api.example.com/login; repeat as needed",
    )
    asset_add.add_argument(
        "--type",
        dest="asset_type",
        choices=list(ASSET_TYPES),
        help="Type hint applied to every --observation value",
    )
    asset_add.add_argument(
        "--from-file",
        help="JSON file with an array of observations (strings or objects)",
    )
    asset_add.add_argument(
        "--source", default="operator", help="Observation source, e.g. a skill name"
    )
    asset_add.add_argument("--format", choices=("text", "json"), default="text")

    asset_list = asset_commands.add_parser("list", help="List computed assets")
    asset_list.add_argument("--project", default=".", help="Project directory")
    asset_list.add_argument(
        "--type", dest="asset_type", choices=list(ASSET_TYPES), help="Filter by asset type"
    )
    asset_list.add_argument(
        "--in-scope-only", action="store_true", help="Only list in-scope assets"
    )
    asset_list.add_argument("--format", choices=("text", "json"), default="text")

    asset_graph = asset_commands.add_parser("graph", help="Export the asset graph")
    asset_graph.add_argument("--project", default=".", help="Project directory")
    asset_graph.add_argument(
        "--format", choices=("text", "json", "mermaid"), default="text"
    )

    asset_coverage = asset_commands.add_parser("coverage", help="Show endpoint test coverage")
    asset_coverage.add_argument("--project", default=".", help="Project directory")
    asset_coverage.add_argument("--format", choices=("text", "json"), default="text")

    asset_anchor = asset_commands.add_parser(
        "anchor", help="Bind an evidence or finding record to an asset"
    )
    asset_anchor.add_argument("--project", default=".", help="Project directory")
    asset_anchor.add_argument("--asset-id", required=True, help="Asset ID from `asset list`")
    anchor_record = asset_anchor.add_mutually_exclusive_group(required=True)
    anchor_record.add_argument("--evidence", help="Evidence ID, e.g. EV-0001")
    anchor_record.add_argument("--finding", help="Finding ID, e.g. F-0001")
    asset_anchor.add_argument("--note", help="Optional anchor note")

    report = commands.add_parser("report", help="Manage project reports")
    report_commands = report.add_subparsers(dest="report_command", required=True)
    report_generate = report_commands.add_parser("generate", help="Generate a draft report")
    report_generate.add_argument("--project", default=".", help="Project directory")

    authorization_audit = commands.add_parser(
        "authorization-audit", help="Verify authorization audit exports offline"
    )
    authorization_audit_commands = authorization_audit.add_subparsers(
        dest="authorization_audit_command", required=True
    )
    authorization_audit_verify = authorization_audit_commands.add_parser(
        "verify", help="Verify a signed authorization audit JSON or Markdown export"
    )
    authorization_audit_verify.add_argument(
        "--key-file",
        default=None,
        help="Path to the 32-byte offline HMAC verification key",
    )
    authorization_audit_verify.add_argument(
        "--project",
        default=None,
        help="Project directory containing the local signing key (if --key-file is omitted)",
    )
    authorization_audit_verify.add_argument(
        "--export", required=True, help="Path to authorization-audit.json or .md"
    )
    authorization_audit_verify.add_argument(
        "--format", choices=("text", "json"), default="text"
    )

    delivery = commands.add_parser(
        "delivery", help="Export and verify read-only authorization delivery packages"
    )
    delivery_commands = delivery.add_subparsers(dest="delivery_command", required=True)
    delivery_export = delivery_commands.add_parser(
        "export", help="Export a signed read-only delivery ZIP"
    )
    delivery_export.add_argument("--project", default=".", help="Project directory")
    delivery_export.add_argument(
        "--output", required=True, help="Path for the read-only delivery ZIP"
    )
    delivery_verify = delivery_commands.add_parser(
        "verify", help="Verify a signed read-only delivery ZIP"
    )
    delivery_verify.add_argument(
        "--key-file",
        default=None,
        help="Path to the 32-byte offline HMAC verification key",
    )
    delivery_verify.add_argument(
        "--project",
        default=None,
        help="Project directory containing the local signing key (if --key-file is omitted)",
    )
    delivery_verify.add_argument(
        "--package", required=True, help="Path to kali-claw-read-only-delivery.zip"
    )
    delivery_verify.add_argument(
        "--format", choices=("text", "json"), default="text"
    )

    retest = commands.add_parser("retest", help="Manage remediation retests")
    retest_commands = retest.add_subparsers(dest="retest_command", required=True)
    retest_run = retest_commands.add_parser("run", help="Run a remediation retest")
    retest_run.add_argument("--project", default=".", help="Project directory")
    retest_run.add_argument("--finding", required=True, help="Finding ID, e.g. F-0001")
    retest_run.add_argument("--verdict", required=True, choices=sorted(RETEST_VERDICTS))
    retest_run.add_argument("--result-summary", required=True, help="One-line retest result")
    retest_run.add_argument("--raw-output", required=True, help="Path to non-empty retest output")
    retest_run.add_argument("--operator", default="kali-claw", help="Operator identifier")

    tool = commands.add_parser("tool", help="Run and record one real tool")
    tool_commands = tool.add_subparsers(dest="tool_command", required=True)
    tool_run = tool_commands.add_parser("run", help="Execute one argv command as evidence")
    tool_run.add_argument("--project", default=".", help="Project directory")
    tool_run.add_argument("--stage", required=True, choices=list(STAGE_REQUIREMENTS))
    tool_run.add_argument("--skill", required=True, help="Skill that selected the tool")
    tool_run.add_argument("--tool", required=True, help="Executable name, e.g. nmap")
    tool_run.add_argument("--tool-version", required=True, help="Tool version")
    tool_run.add_argument("--target", required=True, help="Authorized target")
    tool_run.add_argument("--command", required=True, help="Command as an argv string; no shell is used")
    tool_run.add_argument("--timeout", type=int, default=300, help="Timeout in seconds")
    tool_run.add_argument("--result-summary", help="Optional one-line result summary")
    tool_run.add_argument("--operator", default="kali-claw", help="Operator identifier")
    tool_run.add_argument(
        "--human-approval",
        help="Approval reference; required for exploitation and post-exploitation",
    )

    fake_model = commands.add_parser(
        "fake-model",
        help="Run a deterministic local Anthropic-compatible test API",
    )
    fake_model_commands = fake_model.add_subparsers(dest="fake_model_command", required=True)
    fake_model_serve = fake_model_commands.add_parser(
        "serve", help="Serve the fake model API on a loopback address"
    )
    fake_model_serve.add_argument(
        "--host", default="127.0.0.1", help="Loopback bind address (default: 127.0.0.1)"
    )
    fake_model_serve.add_argument("--port", type=int, default=8765, help="Bind port; 0 picks a port")
    fake_model_serve.add_argument(
        "--api-key",
        default=DEFAULT_FAKE_MODEL_API_KEY,
        help="Expected dummy credential for x-api-key or Authorization Bearer",
    )
    fake_model_serve.add_argument(
        "--cli-command",
        default=None,
        help="Workbench command prefix used in generated artifact submit tool calls",
    )
    fake_model_serve.add_argument(
        "--model-name", default="fake-model", help="Model name returned in fake API responses"
    )

    web = commands.add_parser("web", help="Operate the local Web workbench")
    web_commands = web.add_subparsers(dest="web_command", required=True)
    web_serve = web_commands.add_parser("serve", help="Serve the local Web workbench API")
    web_serve.add_argument("--root", default=".", help="Project workspace root")
    web_serve.add_argument(
        "--project-root",
        default=None,
        help="Alias for --root",
    )
    web_serve.add_argument(
        "--host", default="127.0.0.1", help="Loopback bind address (default: 127.0.0.1)"
    )
    web_serve.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765)")

    return parser


def _project_output(name: str, output: str | None) -> str:
    if output:
        return output
    import re

    slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")
    if not slug:
        raise CLIError("project name cannot be converted to a safe directory name")
    return f"projects/{slug}"


def _print_status(snapshot: ProjectStatusSnapshot) -> None:
    print(f"Project: {snapshot.name}")
    print(f"Project ID: {snapshot.project_id}")
    print(f"Current stage: {snapshot.current_stage or 'complete'}")
    print(f"Authorization: {snapshot.authorization_status}")
    print(f"Authorization mode: {snapshot.authorization_mode}")
    print(f"Authorization expiring soon: {'yes' if snapshot.expiring_soon else 'no'}")
    audit = snapshot.authorization_audit
    print(
        "Authorization audit: "
        f"{audit.get('event_count', 0)} events; "
        f"last={audit.get('last_event_id') or 'none'}"
    )
    boundary = snapshot.authorization_report_boundary
    print(f"Report mode: {'read-only' if snapshot.report_read_only else 'workflow'}")
    if boundary is not None:
        print(
            "Report generation allowed: "
            f"{'yes' if boundary.get('report_generation_allowed') else 'no'}"
        )
        print(
            "Report export allowed: "
            f"{'yes' if boundary.get('report_export_allowed') else 'no'}"
        )
        print(
            "Target interaction allowed: "
            f"{'yes' if boundary.get('target_interaction_allowed') else 'no'}"
        )
    print(f"Blocked: {'yes' if snapshot.blocked else 'no'}")
    if snapshot.blocked_reason:
        print(f"Blocked reason: {snapshot.blocked_reason}")
    print(f"Human approval required: {'yes' if snapshot.human_approval_required else 'no'}")
    print(f"Completed stages: {', '.join(snapshot.completed_stages) or 'none'}")
    if snapshot.missing_artifacts:
        missing = ", ".join(item.path for item in snapshot.missing_artifacts)
        print(f"Missing artifacts: {missing}")
    print(f"Evidence records: {snapshot.evidence_count}")
    print(f"Findings: {snapshot.finding_count}")
    print(f"Report ready: {'yes' if snapshot.report_ready else 'no'}")
    print(f"Next action: {snapshot.next_action}")


def _load_observation_file(path: str) -> list:
    try:
        document = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CLIError(f"observation file is not readable JSON: {path}") from exc
    if isinstance(document, dict):
        document = document.get("observations")
    if not isinstance(document, list):
        raise CLIError("observation file must contain an array of observations")
    return document


def _asset_observations(args) -> list:
    observations: list = []
    if args.from_file:
        observations.extend(_load_observation_file(args.from_file))
    for value in args.observation:
        entry = {"value": value}
        if args.asset_type:
            entry["type"] = args.asset_type
        observations.append(entry)
    if not observations:
        raise CLIError("at least one --observation or --from-file entry is required")
    return observations


def _print_asset_coverage(coverage: dict) -> None:
    percent = coverage["coverage_percent"]
    print(f"In-scope endpoints: {coverage['denominator']}")
    print(f"Tested endpoints: {coverage['numerator']}")
    print(f"Coverage: {f'{percent}%' if percent is not None else 'n/a'}")
    print(f"Total assets: {coverage['asset_count']}")
    print(f"Out-of-scope assets: {coverage['out_of_scope_assets']}")
    print(f"Anchors: {coverage['anchor_count']}")
    untested = coverage["untested_endpoints"]
    if untested:
        print("Untested in-scope endpoints:")
        for item in untested:
            print(f"  - {item['asset_id']}")
    else:
        print("Untested in-scope endpoints: none")
    for asset_id in coverage["dangling_anchor_asset_ids"]:
        print(f"warning: anchor points at an unknown asset: {asset_id}")
    for asset_id in coverage["anchored_out_of_scope_asset_ids"]:
        print(f"warning: anchor points at an out-of-scope asset: {asset_id}")


def run_cli(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.top_command == "project":
            if args.project_command == "init":
                output = _project_output(args.name, args.output)
                profile_path = (
                    Path(args.authorization_profile).expanduser()
                    if args.authorization_profile
                    else None
                )
                profile = load_profile(profile_path)
                authorization_file = args.authorization_file or (
                    profile.authorization_file if profile else None
                )
                start_time = args.start_time or (profile.start_time if profile else None)
                end_time = args.end_time or (profile.end_time if profile else None)
                emergency_contact = args.emergency_contact or (
                    profile.emergency_contact if profile else None
                )
                if args.ctf or args.lab:
                    profile = None
                    authorization_file = args.authorization_file
                if (args.ctf or args.lab) and not authorization_file:
                    mode_name = "CTF" if args.ctf else "lab"
                    authorization_token = secrets.token_hex(8)
                    authorization_record = (
                        Path.cwd()
                        / ".kali-claw"
                        / f"{'ctf' if args.ctf else 'lab'}-authorization-{authorization_token}.txt"
                    )
                    authorization_record.parent.mkdir(parents=True, exist_ok=True)
                    authorization_record.parent.chmod(0o700)
                    if not start_time:
                        start_time = datetime.now(timezone.utc).isoformat()
                    if not end_time:
                        end_time = (
                            datetime.now(timezone.utc) + timedelta(hours=24)
                        ).isoformat()
                    if not emergency_contact:
                        emergency_contact = f"{mode_name} operator"
                    with authorization_record.open(
                        "x",
                        encoding="utf-8",
                    ) as handle:
                        handle.write(
                            "\n".join(
                            [
                                f"{mode_name} authorization record",
                                f"Generated by kali-claw for a local {mode_name} environment",
                                f"Window: {start_time} to {end_time}",
                                f"Emergency contact: {emergency_contact}",
                            ]
                        ),
                        )
                    authorization_record.chmod(0o600)
                    authorization_file = str(authorization_record)
                missing = [
                    label
                    for label, value in (
                        ("--authorization-file", authorization_file),
                        ("--start-time", start_time),
                        ("--end-time", end_time),
                        ("--emergency-contact", emergency_contact),
                    )
                    if not value
                ]
                if missing:
                    raise CLIError(
                        "project init requires authorization values: "
                        + ", ".join(missing)
                        + ". Provide them directly or create an authorization profile."
                    )
                project_path = init_project(
                    name=args.name,
                    client=args.client,
                    output=output,
                    target_type=args.target_type,
                    scope_values=args.scope,
                    scope_file=args.scope_file,
                    authorization_file=str(authorization_file),
                    authorization_mode=(
                        "ctf"
                        if args.ctf
                        else "lab"
                        if args.lab
                        else "profile"
                        if profile
                        else "external"
                    ),
                    start_time=start_time,
                    end_time=end_time,
                    emergency_contact=emergency_contact,
                    prohibited_actions=args.prohibited_action,
                )
                if args.save_authorization_profile:
                    saved_profile = AuthorizationProfile(
                        authorization_file=str(authorization_file),
                        start_time=start_time,
                        end_time=end_time,
                        emergency_contact=emergency_contact,
                    )
                    profile_file = save_profile(saved_profile, profile_path)
                    print(f"Saved authorization profile: {profile_file}")
                print(f"Initialized project: {project_path}")
                print("Next: create recon/recon-report.md and assets/asset-inventory.json")
                return 0

            if args.project_command == "status":
                snapshot = refresh_status(args.project)
                _print_status(snapshot)
                return 0

        if args.top_command == "evidence":
            if args.evidence_command == "add":
                store = EvidenceStore(args.project)
                record = store.add_record(
                    stage=args.stage,
                    skill=args.skill,
                    tool=args.tool,
                    tool_version=args.tool_version,
                    target=args.target,
                    command=args.command,
                    raw_output_file=args.raw_output,
                    result_summary=args.result_summary,
                    judgement=args.judgement,
                    operator=args.operator,
                    started_at=args.started_at,
                    ended_at=args.ended_at,
                    human_approval=args.human_approval,
                    asset_id=args.asset_id,
                )
                refresh_status(args.project)
                print(f"Added evidence: {record['evidence_id']}")
                print(f"Raw output: {record['raw_output_path']}")
                print(f"SHA-256: {record['hash']}")
                if record.get("asset_id"):
                    print(f"Asset: {record['asset_id']}")
                return 0

            if args.evidence_command == "show":
                result = EvidenceStore(args.project).show(args.evidence_id)
                if args.format == "json":
                    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
                    return 0
                record = result["record"]
                print(f"Evidence: {record['evidence_id']}")
                print(f"Stage: {record['stage']}")
                print(f"Tool: {record['tool']} {record['tool_version']}")
                print(f"Command: {record['command']}")
                print(f"Raw output: {record['raw_output_path']}")
                print(f"SHA-256: {record['hash']} (verified)")
                if record.get("asset_id"):
                    print(f"Asset: {record['asset_id']}")
                print()
                print(result["framed_output"], end="")
                return 0

        if args.top_command == "stage":
            if args.stage_command == "list":
                for stage, artifacts in STAGE_REQUIREMENTS.items():
                    print(f"{stage}:")
                    for artifact in artifacts:
                        print(f"  - {artifact}")
                return 0

        if args.top_command == "artifact":
            if args.artifact_command == "submit":
                submitted = submit_artifact(
                    project_path=args.project,
                    stage=args.stage,
                    destination=args.destination,
                    content=args.content,
                    content_file=args.content_file,
                    human_approval=args.human_approval,
                )
                print(f"Submitted artifact: {submitted.destination}")
                print(f"Stage: {submitted.stage}")
                print(f"Size: {submitted.size_bytes} bytes")
                print(f"SHA-256: {submitted.sha256}")
                print(f"Evidence: {submitted.evidence_id}")
                refresh_status(args.project)
                return 0

        if args.top_command == "skill":
            if args.skill_command == "list":
                if args.target_type:
                    target_type = args.target_type
                else:
                    project = load_project(args.project)
                    target_type = str(project["target"]["type"])
                rows = skill_catalog_rows(target_type=target_type, stage=args.stage)
                print(f"Target type: {target_type}")
                for row in rows:
                    print(
                        f"{row.stage}: {row.skill} | approval="
                        f"{'required' if row.human_approval_required else 'not-required'}"
                    )
                    print(f"  Reason: {row.reason}")
                    if row.primary_artifact:
                        print(f"  Primary artifact: {row.primary_artifact}")
                return 0

            if args.skill_command == "recommend":
                if args.target_type:
                    target_type = args.target_type
                else:
                    project = load_project(args.project)
                    target_type = str(project["target"]["type"])
                row = skill_catalog_rows(target_type=target_type, stage=args.stage)[0]
                print(f"Stage: {row.stage}")
                print(f"Target type: {row.target_type}")
                print(f"Skill: {row.skill}")
                print(f"Reason: {row.reason}")
                print(f"Primary artifact: {row.primary_artifact}")
                print(
                    f"Human approval: {'required' if row.human_approval_required else 'not-required'}"
                )
                return 0

            if args.skill_command == "prompt":
                project = load_project(args.project)
                selected_target = args.target or str(project["target"]["assets"][0])
                if not is_target_in_scope(selected_target, project["target"]["assets"]):
                    raise CLIError(f"target is outside the authorized scope: {selected_target}")
                recommendation = select_skill(
                    project=project, stage=args.stage, requested_skill=args.skill
                )
                prompt = build_stage_prompt(
                    project=project,
                    stage=args.stage,
                    skill=recommendation.skill,
                    target=selected_target,
                    human_approval=args.human_approval,
                    recommendation=recommendation,
                )
                print(prompt)
                return 0

        if args.top_command == "scope":
            if args.scope_command == "check":
                project = load_project(args.project)
                matched = is_target_in_scope(args.target, project["target"]["assets"])
                print(f"Target: {args.target}")
                print(f"In scope: {'yes' if matched else 'no'}")
                return 0 if matched else 1

        if args.top_command == "run":
            policy = None
            if args.agent == "claude-code":
                policy = build_policy(
                    network=args.network,
                    sandbox=args.sandbox,
                    api_hosts=tuple(args.allow_api_host),
                    extra_write_paths=tuple(args.allow_write_path),
                    max_budget_usd=args.max_budget_usd,
                )
            result = run_stage(
                project_path=args.project,
                stage=args.stage,
                agent_name=args.agent,
                skill=args.skill,
                target=args.target,
                timeout_seconds=args.timeout,
                human_approval=args.human_approval,
                policy=policy,
            )
            print(f"Stage: {result.stage}")
            print(f"Agent: {result.agent}")
            print(f"Skill: {result.skill}")
            print(f"Status: {result.status}")
            print(f"Evidence: {result.evidence_id}")
            print(f"Stage complete: {'yes' if result.stage_complete else 'no'}")
            if result.boundary:
                print(f"Boundary: {result.boundary}")
            if result.artifacts_written:
                print("Artifacts written:")
                for artifact in result.artifacts_written:
                    print(f"  - {artifact}")
            if result.failure_class:
                print(f"Failure class: {result.failure_class}")
            print(f"Current project stage: {result.project_status.current_stage or 'complete'}")
            return 0 if result.status != "failure" else 2

        if args.top_command == "policy":
            if args.policy_command == "show":
                policy = build_policy(
                    network=args.network,
                    sandbox=args.sandbox,
                    api_hosts=tuple(args.allow_api_host),
                    extra_write_paths=tuple(args.allow_write_path),
                    max_budget_usd=args.max_budget_usd,
                )
                available, detail = sandbox_available()
                if policy.sandbox == "off":
                    mode = "disabled-by-operator"
                elif available:
                    mode = "seatbelt"
                else:
                    mode = "unavailable"
                document = describe_policy(policy, sandbox_mode=mode)
                document["sandbox_available"] = available
                document["sandbox_detail"] = detail
                if args.project:
                    project = load_project(args.project)
                    document["scope_entries"] = [
                        str(item) for item in project["target"]["assets"]
                    ]
                else:
                    document["scope_entries"] = None
                print(json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True))
                return 0 if (available or policy.sandbox == "off") else 1

        if args.top_command == "finding":
            if args.finding_command == "add":
                registry = FindingRegistry(args.project)
                finding = registry.add_finding(
                    title=args.title,
                    risk=args.risk,
                    asset=args.asset,
                    skill=args.skill,
                    evidence_ids=args.evidence,
                    status=args.status,
                    description=args.description,
                    asset_id=args.asset_id,
                )
                refresh_status(args.project)
                print(f"Added finding: {finding['finding_id']}")
                print(f"Risk: {finding['risk']}")
                print(f"Evidence: {', '.join(finding['evidence_ids'])}")
                if finding.get("asset_id"):
                    print(f"Asset: {finding['asset_id']}")
                return 0

        if args.top_command == "asset":
            if args.asset_command == "add":
                graph = AssetGraph(args.project)
                result = graph.add_observations(
                    _asset_observations(args), source=args.source
                )
                if args.format == "json":
                    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
                else:
                    print(f"Observations added: {result['observations']}")
                    print(f"Created assets: {len(result['created'])}")
                    for asset_id in result["created"]:
                        print(f"  + {asset_id}")
                    print(f"Updated assets: {len(result['updated'])}")
                    print(f"Asset count: {result['asset_count']}")
                    for conflict in result["conflicts"]:
                        print(
                            f"warning: kept parent {conflict['kept_parent_id']} "
                            f"for {conflict['asset_id']}"
                        )
                return 0

            if args.asset_command == "list":
                assets = AssetGraph(args.project).view()
                if args.asset_type:
                    assets = [item for item in assets if item.get("type") == args.asset_type]
                if args.in_scope_only:
                    assets = [item for item in assets if item.get("in_scope")]
                if args.format == "json":
                    print(json.dumps(assets, ensure_ascii=False, indent=2, sort_keys=True))
                else:
                    print(f"Assets: {len(assets)}")
                    for item in assets:
                        print(
                            f"{item['asset_id']} | {item['type']} | {item['value']} | "
                            f"parent={item.get('parent_id') or '-'} | "
                            f"in_scope={'yes' if item.get('in_scope') else 'no'} | "
                            f"anchors={len(item.get('anchors') or [])}"
                        )
                return 0

            if args.asset_command == "graph":
                graph = AssetGraph(args.project)
                if args.format == "json":
                    print(
                        json.dumps(
                            graph.graph_document(), ensure_ascii=False, indent=2, sort_keys=True
                        )
                    )
                elif args.format == "mermaid":
                    print(render_mermaid(graph.view()))
                else:
                    print(render_tree(graph.view()))
                return 0

            if args.asset_command == "coverage":
                coverage = AssetGraph(args.project).coverage()
                if args.format == "json":
                    print(json.dumps(coverage, ensure_ascii=False, indent=2, sort_keys=True))
                else:
                    _print_asset_coverage(coverage)
                return 0

            if args.asset_command == "anchor":
                record_type = "evidence" if args.evidence else "finding"
                record_id = args.evidence or args.finding
                result = AssetGraph(args.project).anchor(
                    asset_id=args.asset_id,
                    record_type=record_type,
                    record_id=record_id,
                    note=args.note,
                )
                anchor = result["anchor"]
                print(
                    f"Anchored {anchor['record_type']} {anchor['record_id']} "
                    f"-> {anchor['asset_id']}"
                )
                print(f"Created: {'yes' if result['created'] else 'no (already anchored)'}")
                return 0

        if args.top_command == "report":
            if args.report_command == "generate":
                generated = generate_report(args.project)
                refresh_status(args.project)
                print(f"Generated report: {generated.final_report}")
                print(f"Executive summary: {generated.executive_summary}")
                print(f"Findings summary: {generated.findings_summary}")
                print(f"Evidence index: {generated.evidence_index}")
                print(f"Artifact trail: {generated.artifact_trail}")
                print(f"Remediation plan: {generated.remediation_plan}")
                return 0

        if args.top_command == "authorization-audit":
            if args.authorization_audit_command == "verify":
                try:
                    if args.key_file:
                        result = verify_audit_export_file(args.export, args.key_file)
                    else:
                        if not args.project:
                            raise CLIError("provide --key-file or --project")
                        export_path = Path(args.export).expanduser()
                        key_path = (
                            Path(args.project).expanduser()
                            / "authorization"
                            / "audit-export.key"
                        )
                        result = verify_audit_export_file(export_path, key_path)
                except ValueError as exc:
                    raise CLIError(str(exc)) from exc
                if args.format == "json":
                    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
                else:
                    print(f"Valid: {'yes' if result.get('valid') else 'no'}")
                    print(f"Hash chain: {'valid' if result.get('hash_chain_valid') else 'invalid'}")
                    print(f"Signature: {'valid' if result.get('signature_valid') else 'invalid'}")
                    if result.get("error"):
                        print(f"Error: {result['error']}")
                return 0 if result.get("valid") else 2

        if args.top_command == "delivery":
            if args.delivery_command == "export":
                try:
                    package, summary = build_read_only_delivery(args.project)
                    output = Path(args.output).expanduser()
                    output.parent.mkdir(parents=True, exist_ok=True)
                    temporary = output.with_name(f".{output.name}.{secrets.token_hex(8)}.tmp")
                    temporary.write_bytes(package)
                    temporary.replace(output)
                except ValueError as exc:
                    raise CLIError(str(exc)) from exc
                except OSError as exc:
                    raise CLIError(f"read-only delivery package could not be written: {exc}") from exc
                print(f"Exported read-only delivery: {output}")
                print(f"Reports: {summary['report_count']}")
                print(f"Audit events: {summary['audit_event_count']}")
                print(f"Manifest SHA-256: {summary['manifest_sha256']}")
                print(f"Audit export SHA-256: {summary['audit_export_sha256']}")
                return 0

            if args.delivery_command == "verify":
                try:
                    result = verify_read_only_delivery(
                        args.package,
                        project_path=args.project,
                        key_path=args.key_file,
                    )
                except ValueError as exc:
                    raise CLIError(str(exc)) from exc
                if args.format == "json":
                    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
                else:
                    print(f"Valid: {'yes' if result.get('valid') else 'no'}")
                    print(f"Manifest: {'valid' if result.get('manifest_valid') else 'invalid'}")
                    print(f"Audit export: {'valid' if result.get('audit_export_valid') else 'invalid'}")
                    print(f"Report hashes: {'valid' if result.get('report_hashes_valid') else 'invalid'}")
                    print(f"Reports: {result.get('report_count') or 0}")
                    if result.get("error"):
                        print(f"Error: {result['error']}")
                return 0 if result.get("valid") else 2

        if args.top_command == "retest":
            if args.retest_command == "run":
                result = run_retest(
                    project_path=args.project,
                    finding_id=args.finding,
                    verdict=args.verdict,
                    result_summary=args.result_summary,
                    raw_output_file=args.raw_output,
                    operator=args.operator,
                )
                print(f"Retest: {result.finding_id}")
                print(f"Verdict: {result.verdict}")
                print(f"Evidence: {result.evidence_id}")
                print(f"Result: {result.result_path}")
                print(f"Stage complete: {'yes' if result.stage_complete else 'no'}")
                return 0

        if args.top_command == "tool":
            if args.tool_command == "run":
                result = run_tool(
                    project_path=args.project,
                    stage=args.stage,
                    skill=args.skill,
                    tool=args.tool,
                    tool_version=args.tool_version,
                    target=args.target,
                    command=args.command,
                    timeout_seconds=args.timeout,
                    human_approval=args.human_approval,
                    operator=args.operator,
                    result_summary=args.result_summary,
                )
                print(f"Stage: {result.stage}")
                print(f"Tool: {result.tool} {result.tool_version}")
                print(f"Command: {result.command}")
                print(f"Status: {result.status}")
                print(f"Exit code: {result.exit_code if result.exit_code is not None else 'timeout'}")
                print(f"Evidence: {result.evidence_id}")
                print(f"Raw output: {result.raw_output_path}")
                print(f"Current project stage: {result.project_status.current_stage or 'complete'}")
                return 0 if result.status == "success" else 2

        if args.top_command == "fake-model":
            if args.fake_model_command == "serve":
                if args.host not in {"127.0.0.1", "localhost", "::1"}:
                    raise CLIError("fake model API may only bind to a loopback host")
                server = FakeModelServer(
                    host=args.host,
                    port=args.port,
                    api_key=args.api_key,
                    cli_prefix=args.cli_command,
                    model_name=args.model_name,
                )
                try:
                    base_url = server.start()
                except OSError as exc:
                    raise CLIError(f"fake model API could not bind: {exc}") from exc
                print(
                    json.dumps(
                        {
                            "base_url": base_url,
                            "api_key_env": "ANTHROPIC_API_KEY",
                            "model_name": args.model_name,
                            "purpose": "local deterministic integration testing only",
                        },
                        ensure_ascii=False,
                        sort_keys=True,
                    ),
                    flush=True,
                )
                try:
                    server.wait()
                except KeyboardInterrupt:
                    pass
                finally:
                    server.stop()
                return 0

        if args.top_command == "web":
            if args.web_command == "serve":
                if args.host not in {"127.0.0.1", "localhost", "::1"}:
                    raise CLIError("Web workbench may only bind to a loopback host")
                server = WebServer(
                    root=args.project_root or args.root,
                    host=args.host,
                    port=args.port,
                )
                try:
                    base_url = server.start()
                except OSError as exc:
                    raise CLIError(f"Web workbench could not bind: {exc}") from exc
                print(
                    json.dumps(
                        {
                            "base_url": base_url,
                            "purpose": "local same-origin workbench API only",
                        },
                        ensure_ascii=False,
                        sort_keys=True,
                    ),
                    flush=True,
                )
                try:
                    server.wait()
                except KeyboardInterrupt:
                    pass
                finally:
                    server.stop()
                return 0
    except (
        CLIError,
        ArtifactError,
        AssetError,
        ProjectError,
        SkillSelectionError,
        StageRunError,
        RetestError,
        ToolRunError,
        ValueError,
    ) as exc:
        print(f"error: {exc}")
        return 2

    parser.error("unknown command")
    return 2


def main() -> int:
    return run_cli()


if __name__ == "__main__":
    raise SystemExit(main())
