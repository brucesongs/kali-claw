"""Command-line interface for the kali-claw full-cycle workbench."""

from __future__ import annotations

import argparse
from typing import Sequence

from . import __version__
from .evidence import EvidenceStore
from .project import ProjectError, init_project
from .schemas import STAGE_REQUIREMENTS, TARGET_TYPES
from .state import ProjectStatusSnapshot, refresh_status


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
        required=True,
        help="Path to the signed authorization document",
    )
    project_init.add_argument("--start-time", required=True, help="Authorization window start (ISO-8601)")
    project_init.add_argument("--end-time", required=True, help="Authorization window end (ISO-8601)")
    project_init.add_argument("--emergency-contact", required=True, help="Emergency contact")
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

    stage = commands.add_parser("stage", help="Inspect workflow stages")
    stage_commands = stage.add_subparsers(dest="stage_command", required=True)
    stage_commands.add_parser("list", help="List stages and required artifacts")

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


def run_cli(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.top_command == "project":
            if args.project_command == "init":
                output = _project_output(args.name, args.output)
                project_path = init_project(
                    name=args.name,
                    client=args.client,
                    output=output,
                    target_type=args.target_type,
                    scope_values=args.scope,
                    scope_file=args.scope_file,
                    authorization_file=args.authorization_file,
                    start_time=args.start_time,
                    end_time=args.end_time,
                    emergency_contact=args.emergency_contact,
                    prohibited_actions=args.prohibited_action,
                )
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
                )
                refresh_status(args.project)
                print(f"Added evidence: {record['evidence_id']}")
                print(f"Raw output: {record['raw_output_path']}")
                print(f"SHA-256: {record['hash']}")
                return 0

        if args.top_command == "stage":
            if args.stage_command == "list":
                for stage, artifacts in STAGE_REQUIREMENTS.items():
                    print(f"{stage}:")
                    for artifact in artifacts:
                        print(f"  - {artifact}")
                return 0
    except (CLIError, ProjectError, ValueError) as exc:
        print(f"error: {exc}")
        return 2

    parser.error("unknown command")
    return 2


def main() -> int:
    return run_cli()


if __name__ == "__main__":
    raise SystemExit(main())
