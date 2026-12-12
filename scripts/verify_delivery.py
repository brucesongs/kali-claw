#!/usr/bin/env python3
"""End-to-end acceptance check for the kali-claw v0.5.0-alpha delivery.

The check deliberately uses an isolated temporary project and the deterministic
``stub`` agent.  It does not contact a target, use the network, or call an
external model provider.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import tempfile
import traceback
from contextlib import redirect_stdout
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from typing import Sequence


ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from kali_claw.cli import run_cli  # noqa: E402
from kali_claw.schemas import (  # noqa: E402
    EVIDENCE_ID_PATTERN,
    HIGH_RISK_STAGES,
    SHA256_PATTERN,
    validate_evidence_document,
)


TARGET = "example.com"
APPROVAL = "delivery-acceptance-approval"


@dataclass(frozen=True)
class CheckResult:
    """One command or file-level acceptance result."""

    name: str
    passed: bool
    exit_code: int | None
    expected: tuple[str, ...]
    output: str
    error: str | None = None

    @property
    def status(self) -> str:
        return "PASS" if self.passed else "FAIL"


def _iso_utc(value: datetime) -> str:
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def run_command(
    name: str,
    argv: Sequence[str],
    expected: tuple[str, ...] = (),
    expected_exit_code: int = 0,
) -> CheckResult:
    """Run one real CLI command and evaluate its return code and output."""

    output = StringIO()
    exit_code: int | None = None
    error: str | None = None
    try:
        with redirect_stdout(output):
            exit_code = run_cli(list(argv))
    except SystemExit as exc:  # argparse and uncaught CLI exits land here.
        if isinstance(exc.code, int):
            exit_code = exc.code
        else:
            exit_code = 2
    except Exception as exc:  # An acceptance script must fail closed, not traceback.
        error = str(exc)

    command_output = output.getvalue().strip()
    missing = [item for item in expected if item not in command_output]
    passed = exit_code == expected_exit_code and not missing and error is None
    return CheckResult(
        name=name,
        passed=passed,
        exit_code=exit_code,
        expected=expected,
        output=command_output,
        error=error,
    )


def file_check(name: str, passed: bool, error: str | None = None) -> CheckResult:
    """Record a non-CLI acceptance assertion."""

    return CheckResult(
        name=name,
        passed=passed,
        exit_code=None,
        expected=(),
        output="",
        error=None if passed else (error or "file-level assertion failed"),
    )


def _verify_project(authorization_file: Path, project_path: Path) -> CheckResult:
    try:
        project = json.loads(
            (project_path / "project.json").read_text(encoding="utf-8")
        )
        expected_hash = str(project["authorization"]["sha256"])
        actual_hash = (
            f"sha256:{hashlib.sha256(authorization_file.read_bytes()).hexdigest()}"
        )
        if expected_hash != actual_hash:
            return file_check(
                "authorization hash",
                False,
                "authorization document hash does not match project.json",
            )
        if not SHA256_PATTERN.fullmatch(actual_hash):
            return file_check(
                "authorization hash", False, "authorization hash format is invalid"
            )
        return file_check("authorization hash", True)
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        return file_check("authorization hash", False, str(exc))


def _verify_evidence(project_path: Path) -> CheckResult:
    try:
        project = json.loads((project_path / "project.json").read_text(encoding="utf-8"))
        artifact_target = f"project:{project['project_id']}"
        evidence_path = project_path / "evidence" / "evidence-index.json"
        document = json.loads(evidence_path.read_text(encoding="utf-8"))
        records = document.get("records", [])
        if not isinstance(records, list) or len(records) < 8:
            return file_check(
                "evidence integrity",
                False,
                "expected at least eight evidence records",
            )
        for record in records:
            validate_evidence_document(record)
            if not EVIDENCE_ID_PATTERN.fullmatch(str(record.get("evidence_id", ""))):
                return file_check("evidence integrity", False, "invalid evidence ID")
            raw_relative = Path(str(record.get("raw_output_path", "")))
            raw_path = project_path / raw_relative
            project_root = project_path.resolve()
            target = str(record.get("target", ""))
            valid_target = target == TARGET or (
                record.get("source") == "artifact-submit" and target == artifact_target
            )
            if (
                raw_path.is_symlink()
                or not raw_path.resolve().is_relative_to(project_root)
                or not valid_target
            ):
                return file_check(
                    "evidence integrity",
                    False,
                    f"evidence boundary violation for {record.get('evidence_id')}",
                )
            if record["stage"] in HIGH_RISK_STAGES and not record.get("human_approval"):
                return file_check(
                    "evidence integrity",
                    False,
                    f"human approval missing for {record.get('evidence_id')}",
                )
            if not raw_path.is_file() or raw_path.stat().st_size == 0:
                return file_check(
                    "evidence integrity",
                    False,
                    f"raw output is missing or empty for {record.get('evidence_id')}",
                )
            actual_hash = f"sha256:{hashlib.sha256(raw_path.read_bytes()).hexdigest()}"
            if actual_hash != record.get("hash"):
                return file_check(
                    "evidence integrity",
                    False,
                    f"raw output hash mismatch for {record.get('evidence_id')}",
                )
        return file_check("evidence integrity", True)
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        return file_check("evidence integrity", False, str(exc))


def _verify_final_report(project_path: Path) -> CheckResult:
    try:
        final_report = (project_path / "report" / "final-report.md").read_text(
            encoding="utf-8"
        )
        required = (
            "DRAFT",
            "Evidence Index",
            "does not imply absence of risk",
            "Remediation Retest",
        )
        missing = [item for item in required if item not in final_report]
        return file_check(
            "final report integrity",
            not missing,
            "final report is missing required review safeguards" if missing else None,
        )
    except OSError as exc:
        return file_check("final report integrity", False, str(exc))


def _print_results(results: list[CheckResult], verbose: bool) -> int:
    failed = [result for result in results if not result.passed]
    for result in results:
        print(f"[{result.status}] {result.name}")
        if verbose and result.output:
            print("\n".join(f"    {line}" for line in result.output.splitlines()))
        if not result.passed:
            if result.exit_code is not None:
                print(f"    exit code: {result.exit_code}")
            if result.error:
                print(f"    error: {result.error}")
            missing = [item for item in result.expected if item not in result.output]
            if missing:
                print(
                    "    missing output: " + "; ".join(repr(item) for item in missing)
                )
            if result.output and not verbose:
                print(
                    "\n".join(f"    {line}" for line in result.output.splitlines()[-8:])
                )

    passed_count = len(results) - len(failed)
    overall = "PASS" if not failed else "FAIL"
    print(f"Delivery acceptance: {overall}")
    print(f"Checks: {passed_count}/{len(results)} passed")
    if failed:
        print("Failed checks: " + ", ".join(result.name for result in failed))
    return 0 if not failed else 1


def execute_delivery_check(*, keep: bool, verbose: bool) -> int:
    """Execute the full CLI acceptance flow in an isolated workspace."""

    root = Path(tempfile.mkdtemp(prefix="kali-claw-delivery-"))
    results: list[CheckResult] = []
    try:
        authorization_file = root / "authorization.txt"
        authorization_file.write_text(
            "kali-claw delivery acceptance authorization (stub project)\n",
            encoding="utf-8",
        )
        project_path = root / "project"

        now = datetime.now(timezone.utc)
        results.append(
            run_command(
                "temporary project init",
                [
                    "project",
                    "init",
                    "--name",
                    "Alpha Delivery Acceptance",
                    "--client",
                    "Kali Claw QA",
                    "--output",
                    str(project_path),
                    "--target-type",
                    "web",
                    "--scope",
                    TARGET,
                    "--authorization-file",
                    str(authorization_file),
                    "--start-time",
                    _iso_utc(now - timedelta(hours=1)),
                    "--end-time",
                    _iso_utc(now + timedelta(hours=2)),
                    "--emergency-contact",
                    "QA duty desk",
                    "--prohibited-action",
                    "no destructive testing",
                ],
                ("Initialized project:",),
            )
        )

        results.append(
            run_command(
                "authorization status",
                ["project", "status", "--project", str(project_path)],
                ("Authorization: valid", "Current stage: recon", "Blocked: no"),
            )
        )
        results.append(_verify_project(authorization_file, project_path))
        results.append(
            run_command(
                "authorized scope",
                ["scope", "check", "--project", str(project_path), "--target", TARGET],
                ("In scope: yes",),
            )
        )
        results.append(
            run_command(
                "out-of-scope rejection",
                [
                    "scope",
                    "check",
                    "--project",
                    str(project_path),
                    "--target",
                    "outside.example.net",
                ],
                ("In scope: no",),
                expected_exit_code=1,
            )
        )
        results.append(
            run_command(
                "skill recommend",
                [
                    "skill",
                    "recommend",
                    "--project",
                    str(project_path),
                    "--stage",
                    "recon",
                ],
                (
                    "Stage: recon",
                    "Skill: recon-osint",
                    "Primary artifact: recon/recon-report.md",
                ),
            )
        )

        results.append(
            run_command(
                "stub run recon",
                [
                    "run",
                    "recon",
                    "--project",
                    str(project_path),
                    "--agent",
                    "stub",
                    "--target",
                    TARGET,
                    "--timeout",
                    "5",
                ],
                (
                    "Stage: recon",
                    "Agent: stub",
                    "Evidence: EV-0001",
                    "Stage complete: yes",
                ),
            )
        )

        artifact_source = root / "attack-surface.md"
        artifact_source.write_text(
            "# Attack Surface (Acceptance Stub)\n\n"
            "Only the authorized host is considered. No target was contacted.\n",
            encoding="utf-8",
        )
        results.append(
            run_command(
                "artifact submit asset-mapping",
                [
                    "artifact",
                    "submit",
                    "--project",
                    str(project_path),
                    "--stage",
                    "asset-mapping",
                    "--destination",
                    "assets/attack-surface.md",
                    "--content-file",
                    str(artifact_source),
                ],
                (
                    "Submitted artifact: assets/attack-surface.md",
                    "Stage: asset-mapping",
                    "SHA-256: sha256:",
                ),
            )
        )
        brokered_artifact = project_path / "assets" / "attack-surface.md"
        results.append(
            file_check(
                "artifact broker file",
                brokered_artifact.is_file()
                and brokered_artifact.read_text(encoding="utf-8")
                == artifact_source.read_text(encoding="utf-8"),
                "brokered artifact content differs from submitted source",
            )
        )

        raw_output = root / "asset-evidence.txt"
        raw_output.write_text(
            "Manual evidence for the brokered attack-surface artifact.\n"
            "No model, network, or security claim is made.\n",
            encoding="utf-8",
        )
        results.append(
            run_command(
                "manual evidence add",
                [
                    "evidence",
                    "add",
                    "--project",
                    str(project_path),
                    "--stage",
                    "asset-mapping",
                    "--skill",
                    "asset-discovery",
                    "--tool",
                    "none",
                    "--tool-version",
                    "none",
                    "--target",
                    TARGET,
                    "--command",
                    "stub: manual attack-surface review",
                    "--raw-output",
                    str(raw_output),
                    "--result-summary",
                    "Brokered attack-surface artifact accepted",
                    "--judgement",
                    "informational",
                    "--operator",
                    "verify_delivery.py",
                ],
                ("Added evidence: EV-", "SHA-256: sha256:"),
            )
        )

        for stage in (
            "threat-model",
            "vuln-analysis",
            "vuln-verification",
        ):
            results.append(
                run_command(
                    f"stub run {stage}",
                    [
                        "run",
                        stage,
                        "--project",
                        str(project_path),
                        "--agent",
                        "stub",
                        "--target",
                        TARGET,
                        "--timeout",
                        "5",
                    ],
                    (f"Stage: {stage}", "Agent: stub", "Stage complete: yes"),
                )
            )

        for stage in ("exploitation", "post-exploitation"):
            results.append(
                run_command(
                    f"approved stub run {stage}",
                    [
                        "run",
                        stage,
                        "--project",
                        str(project_path),
                        "--agent",
                        "stub",
                        "--target",
                        TARGET,
                        "--timeout",
                        "5",
                        "--human-approval",
                        APPROVAL,
                    ],
                    (f"Stage: {stage}", "Agent: stub", "Stage complete: yes"),
                )
            )

        results.append(
            run_command(
                "report generate",
                ["report", "generate", "--project", str(project_path)],
                ("Generated report:", "Executive summary:", "Evidence index:"),
            )
        )
        results.append(
            run_command(
                "stub run remediation-retest",
                [
                    "run",
                    "remediation-retest",
                    "--project",
                    str(project_path),
                    "--agent",
                    "stub",
                    "--target",
                    TARGET,
                    "--timeout",
                    "5",
                ],
                ("Stage: remediation-retest", "Agent: stub", "Stage complete: yes"),
            )
        )
        results.append(
            run_command(
                "final report regenerate",
                ["report", "generate", "--project", str(project_path)],
                ("Generated report:", "Remediation plan:"),
            )
        )
        results.append(
            run_command(
                "final project status",
                ["project", "status", "--project", str(project_path)],
                ("Current stage: complete", "Report ready: yes"),
            )
        )
        results.append(_verify_evidence(project_path))
        results.append(_verify_final_report(project_path))

        exit_code = _print_results(results, verbose)
        if keep:
            print(f"Retained workspace: {root}")
        return exit_code
    finally:
        if not keep:
            shutil.rmtree(root, ignore_errors=True)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--keep",
        action="store_true",
        help="retain the temporary acceptance project for local debugging",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="print all captured CLI output",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        return execute_delivery_check(keep=args.keep, verbose=args.verbose)
    except Exception:
        print("Delivery acceptance: FAIL")
        print("Checks: 0/0 passed")
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
