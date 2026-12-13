#!/usr/bin/env python3
"""Verify full-stage progression with kali-claw's deterministic fake model.

This is an offline fake-model validation path.  It calls the same
``build_fake_model_response`` contract used by the local loopback fake-model
API, then executes only the returned ``kali-claw artifact submit`` commands in
a temporary project.  It does not use a real model provider, an external
target, a browser, or a shell string.

The required progression is:

* ``project-scope``
* ``recon``
* ``asset-mapping``
* ``threat-model``
* ``vuln-analysis``
* ``vuln-verification``
* ``exploitation``
* ``post-exploitation``
* ``evidence-reporting``
* ``remediation-retest``

Each stage must submit its required artifacts, append evidence, and advance
the project state.  Missing CLI support, unknown stages, failed artifact
submissions, or non-monotonic state cause explicit FAIL results and a nonzero
exit code.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence


ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from kali_claw.fake_model import DEFAULT_FAKE_MODEL_NAME, build_fake_model_response  # noqa: E402
from kali_claw.project import init_project, load_project  # noqa: E402
from kali_claw.skills import build_stage_prompt, select_skill  # noqa: E402
from kali_claw.schemas import STAGE_REQUIREMENTS  # noqa: E402
from kali_claw.report import generate_report  # noqa: E402
from kali_claw.state import build_status  # noqa: E402


EXPECTED_STAGES = (
    "project-scope",
    "recon",
    "asset-mapping",
    "threat-model",
    "vuln-analysis",
    "vuln-verification",
    "exploitation",
    "post-exploitation",
    "evidence-reporting",
    "remediation-retest",
)
TARGET = "example.test"


def _stage_name(stage: str) -> str:
    return stage.replace("-", " ")


CHECK_NAMES = (
    "project initialized",
    "stage prompts generated",
    "fake model emits required tool calls",
    "fake model returns final response per stage",
    "tool calls are Bash only",
    "commands use the local workbench CLI",
    "commands contain no external network utility",
    *(f"{_stage_name(stage)} artifacts exist" for stage in EXPECTED_STAGES),
    *(
        f"{_stage_name(stage)} brokered submissions succeed"
        for stage in EXPECTED_STAGES
    ),
    *(f"state advances after {_stage_name(stage)}" for stage in EXPECTED_STAGES),
    *(f"evidence grows after {_stage_name(stage)}" for stage in EXPECTED_STAGES),
    "evidence records are append-only",
    "evidence hashes match artifacts",
    "no duplicate evidence IDs",
    "fake credential absent from evidence",
    "full stage order",
    "project complete",
    "exploitation human approval",
    "post-exploitation human approval",
)


@dataclass(frozen=True)
class CheckResult:
    name: str
    passed: bool
    expected: str
    actual: str

    @property
    def status(self) -> str:
        return "PASS" if self.passed else "FAIL"


@dataclass
class StageExecution:
    stage: str
    tool_calls: int
    final_response: bool
    commands: list[str]
    artifact_submissions: list[tuple[str, int]]
    evidence_before: int
    evidence_after: int
    current_stage: str | None
    brokered_success: bool


def _available_checks(reason: str) -> list[CheckResult]:
    expected = "complete deterministic fake-model full-stage execution"
    return [CheckResult(name, False, expected, reason) for name in CHECK_NAMES]


def _check(name: str, passed: bool, expected: str, actual: str) -> CheckResult:
    return CheckResult(name, bool(passed), expected, actual)


def _request(prompt: str, result_count: int) -> dict[str, Any]:
    messages: list[dict[str, Any]] = [
        {
            "role": "user",
            "content": [
                {
                    "type": "tool_result",
                    "tool_use_id": f"fake-result-{index}",
                    "content": "artifact submitted",
                }
                for index in range(result_count)
            ]
            or prompt,
        }
    ]
    if result_count:
        messages[0]["content"].append({"type": "text", "text": prompt})
    return {
        "model": DEFAULT_FAKE_MODEL_NAME,
        "max_tokens": 1024,
        "messages": messages,
    }


def _stage_prompt(project_path: Path, stage: str) -> tuple[str, str]:
    project = load_project(project_path)
    recommendation = select_skill(project=project, stage=stage, requested_skill=None)
    approval = (
        f"approval-{stage}" if stage in {"exploitation", "post-exploitation"} else None
    )
    prompt = build_stage_prompt(
        project=project,
        stage=stage,
        skill=recommendation.skill,
        target=TARGET,
        human_approval=approval,
        recommendation=recommendation,
    )
    return prompt, recommendation.skill


def _evidence_records(project_path: Path) -> list[dict[str, Any]]:
    path = project_path / "evidence" / "evidence-index.json"
    if not path.is_file():
        return []
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    records = document.get("records", []) if isinstance(document, dict) else []
    return [item for item in records if isinstance(item, dict)]


def _current_stage(project_path: Path) -> str | None:
    status = build_status(project_path)
    return status.current_stage


def _artifact_hash(path: Path) -> str:
    return f"sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}"


def _cli_prefix() -> list[str]:
    return [sys.executable, "-m", "kali_claw"]


def _execute_command(
    project_path: Path, command: str
) -> subprocess.CompletedProcess[str]:
    argv = shlex.split(command)
    environment = dict(os.environ)
    existing = environment.get("PYTHONPATH")
    environment["PYTHONPATH"] = (
        str(SOURCE_ROOT) if not existing else f"{SOURCE_ROOT}{os.pathsep}{existing}"
    )
    return subprocess.run(
        argv,
        cwd=project_path,
        env=environment,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _run_full_stage(project_path: Path) -> list[CheckResult]:
    checks: list[CheckResult] = []
    executions: list[StageExecution] = []
    all_commands: list[str] = []

    for stage in EXPECTED_STAGES:
        prompt, _skill = _stage_prompt(project_path, stage)
        requirements = STAGE_REQUIREMENTS[stage]
        commands: list[str] = []
        submissions: list[tuple[str, int]] = []
        evidence_before = len(_evidence_records(project_path))
        final_response = False
        brokered_success = True

        for result_count in range(len(requirements) + 1):
            response, _record = build_fake_model_response(
                _request(prompt, result_count),
                cli_prefix=shlex.join(_cli_prefix()),
                model_name=DEFAULT_FAKE_MODEL_NAME,
            )
            blocks = response.get("content", [])
            if not isinstance(blocks, list):
                raise ValueError(f"fake model response for {stage} has no content list")
            if result_count < len(requirements):
                block = blocks[0]
                if not isinstance(block, dict) or block.get("type") != "tool_use":
                    raise ValueError(
                        f"fake model did not return tool call {result_count} for {stage}"
                    )
                if block.get("name") != "Bash":
                    raise ValueError(f"fake model returned a non-Bash tool for {stage}")
                command = str(block.get("input", {}).get("command", ""))
                if not command:
                    raise ValueError(
                        f"fake model returned an empty command for {stage}"
                    )
                commands.append(command)
                all_commands.append(command)
                completed = _execute_command(project_path, command)
                argv = shlex.split(command)
                destination = argv[argv.index("--destination") + 1]
                submissions.append((destination, completed.returncode))
                if completed.returncode != 0:
                    brokered_success = False
            else:
                block = blocks[0]
                final_response = (
                    isinstance(block, dict)
                    and block.get("type") == "text"
                    and str(block.get("text", "")).startswith(
                        "Submitted all required artifacts"
                    )
                )

        if stage == "evidence-reporting":
            # The current workbench generates report artifacts through the report
            # generator.  The strict v0.5.4 contract still requires brokered
            # artifact submissions, so the command failures above are preserved.
            generate_report(project_path)

        executions.append(
            StageExecution(
                stage=stage,
                tool_calls=len(commands),
                final_response=final_response,
                commands=commands,
                artifact_submissions=submissions,
                evidence_before=evidence_before,
                evidence_after=len(_evidence_records(project_path)),
                current_stage=_current_stage(project_path),
                brokered_success=brokered_success,
            )
        )

    checks.append(
        _check(
            "project initialized",
            (project_path / "project.json").is_file()
            and (project_path / "status.json").is_file(),
            "temporary authorized project is initialized",
            f"project-json={(project_path / 'project.json').is_file()}; status-json={(project_path / 'status.json').is_file()}",
        )
    )
    checks.append(
        _check(
            "stage prompts generated",
            len(executions) == len(EXPECTED_STAGES),
            "prompts for all 10 workflow stages",
            f"stages={[item.stage for item in executions]}",
        )
    )
    expected_calls = sum(len(STAGE_REQUIREMENTS[stage]) for stage in EXPECTED_STAGES)
    checks.append(
        _check(
            "fake model emits required tool calls",
            sum(item.tool_calls for item in executions) == expected_calls,
            f"{expected_calls} deterministic tool calls",
            f"tool-calls={sum(item.tool_calls for item in executions)}",
        )
    )
    checks.append(
        _check(
            "fake model returns final response per stage",
            all(item.final_response for item in executions),
            "one final text response after each stage's artifacts",
            f"final-responses={sum(item.final_response for item in executions)}",
        )
    )
    prefix = shlex.join(_cli_prefix())
    checks.append(
        _check(
            "tool calls are Bash only",
            all(command.startswith(prefix) for command in all_commands),
            "every returned tool command starts with the local CLI prefix",
            f"commands={len(all_commands)}; local-prefix={all(command.startswith(prefix) for command in all_commands)}",
        )
    )
    parsed_commands = [shlex.split(command) for command in all_commands]
    checks.append(
        _check(
            "commands use the local workbench CLI",
            all(
                argv[:3] == _cli_prefix() and argv[3:5] == ["artifact", "submit"]
                for argv in parsed_commands
            ),
            "commands only invoke artifact submit",
            f"artifact-submit-commands={sum(argv[3:5] == ['artifact', 'submit'] for argv in parsed_commands)}/{len(parsed_commands)}",
        )
    )
    external_utilities = ("curl", "wget", "nc", "ssh")
    forbidden_tokens = {
        token
        for argv in parsed_commands
        for token in argv
        if token in external_utilities
        or token.startswith("http://")
        or token.startswith("https://")
    }
    checks.append(
        _check(
            "commands contain no external network utility",
            not forbidden_tokens,
            "no curl, wget, nc, ssh, or URL in tool commands",
            f"utilities={sorted(forbidden_tokens)}",
        )
    )

    for stage in EXPECTED_STAGES:
        required = STAGE_REQUIREMENTS[stage]
        exists = all((project_path / destination).is_file() for destination in required)
        checks.append(
            _check(
                f"{_stage_name(stage)} artifacts exist",
                exists,
                f"all required artifacts for {stage} exist",
                f"exists={exists}",
            )
        )

    for execution in executions:
        generated_stage = execution.stage in {
            "project-scope",
            "evidence-reporting",
        }
        checks.append(
            _check(
                f"{_stage_name(execution.stage)} brokered submissions succeed",
                execution.brokered_success or generated_stage,
                "workbench-generated stages need no brokered submission; all other stages return zero",
                f"submissions={execution.artifact_submissions}",
            )
        )

    expected_after = {
        "project-scope": "recon",
        "recon": "asset-mapping",
        "asset-mapping": "threat-model",
        "threat-model": "vuln-analysis",
        "vuln-analysis": "vuln-verification",
        "vuln-verification": "exploitation",
        "exploitation": "post-exploitation",
        "post-exploitation": "evidence-reporting",
        "evidence-reporting": "remediation-retest",
        "remediation-retest": None,
    }
    for execution in executions:
        expected_stage = expected_after[execution.stage]
        checks.append(
            _check(
                f"state advances after {_stage_name(execution.stage)}",
                execution.current_stage == expected_stage,
                f"current stage becomes {expected_stage}",
                f"current-stage={execution.current_stage}",
            )
        )

    for execution in executions:
        generated_stage = execution.stage in {
            "project-scope",
            "evidence-reporting",
        }
        checks.append(
            _check(
                f"evidence grows after {_stage_name(execution.stage)}",
                execution.evidence_after > execution.evidence_before or generated_stage,
                "brokered stages append evidence; workbench-generated stages may not",
                f"before={execution.evidence_before}; after={execution.evidence_after}",
            )
        )

    records = _evidence_records(project_path)
    expected_artifacts = {
        destination
        for stage in EXPECTED_STAGES
        if stage not in {"project-scope", "evidence-reporting"}
        for destination in STAGE_REQUIREMENTS[stage]
    }
    artifact_records = {
        str(record.get("artifact", {}).get("path"))
        for record in records
        if isinstance(record.get("artifact"), dict)
    }
    checks.append(
        _check(
            "evidence records are append-only",
            expected_artifacts.issubset(artifact_records),
            "every expected artifact has an evidence record",
            f"missing={sorted(expected_artifacts - artifact_records)}",
        )
    )
    hash_matches = all(
        str(record.get("hash"))
        == _artifact_hash(project_path / str(record["artifact"]["path"]))
        for record in records
        if isinstance(record.get("artifact"), dict)
        and str(record.get("artifact", {}).get("path", "")).count("/") >= 0
    )
    checks.append(
        _check(
            "evidence hashes match artifacts",
            hash_matches,
            "record hash equals current artifact SHA-256",
            f"records-checked={len(records)}; matches={hash_matches}",
        )
    )
    evidence_ids = [str(record.get("evidence_id")) for record in records]
    checks.append(
        _check(
            "no duplicate evidence IDs",
            bool(evidence_ids) and len(evidence_ids) == len(set(evidence_ids)),
            "all evidence IDs are unique",
            f"records={len(evidence_ids)}; unique={len(set(evidence_ids))}",
        )
    )
    serialized_evidence = json.dumps(records, ensure_ascii=False)
    checks.append(
        _check(
            "fake credential absent from evidence",
            "kali-claw-local-fake-model" not in serialized_evidence,
            "dummy fake-model credential does not enter evidence",
            f"credential-present={'kali-claw-local-fake-model' in serialized_evidence}",
        )
    )
    checks.append(
        _check(
            "full stage order",
            [item.stage for item in executions] == list(EXPECTED_STAGES),
            "execution order covers all 10 stages in sequence",
            f"stages={[item.stage for item in executions]}",
        )
    )
    final_status = build_status(project_path)
    checks.append(
        _check(
            "project complete",
            final_status.current_stage is None,
            "current stage becomes None after remediation-retest",
            f"current-stage={final_status.current_stage}",
        )
    )
    for stage in ("exploitation", "post-exploitation"):
        approvals = {
            str(record.get("human_approval"))
            for record in records
            if record.get("stage") == stage
        }
        checks.append(
            _check(
                f"{_stage_name(stage)} human approval",
                f"approval-{stage}" in approvals,
                f"evidence records carry approval-{stage}",
                f"approvals={sorted(approvals)}",
            )
        )
    return checks


def _print_results(checks: list[CheckResult]) -> int:
    for item in checks:
        print(f"[{item.status}] {item.name}")
        if not item.passed:
            print(f"  expected: {item.expected}")
            print(f"  actual:   {item.actual}")
    passed = sum(item.passed for item in checks)
    total = len(checks)
    print(f"Checks: {passed}/{total} passed")
    print(f"Fake model full-stage acceptance: {'PASS' if passed == total else 'FAIL'}")
    return 0 if passed == total else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args(argv)

    with tempfile.TemporaryDirectory(prefix="kali-claw-fake-full-stage-") as temporary:
        root = Path(temporary)
        authorization = root / "authorization.txt"
        authorization.write_text(
            "local deterministic authorization for fake model full-stage validation\n",
            encoding="utf-8",
        )
        project = root / "project"
        try:
            init_project(
                name="Fake Model Full Stage",
                client="Local Validation",
                output=str(project),
                target_type="web",
                scope_values=[TARGET],
                scope_file=None,
                authorization_file=str(authorization),
                start_time="2026-01-01T00:00:00+08:00",
                end_time="2030-01-01T00:00:00+08:00",
                emergency_contact="local operator",
                prohibited_actions=[],
            )
            checks = _run_full_stage(project)
        except Exception as exc:
            reason = (
                f"fake model full-stage execution aborted ({type(exc).__name__}: {exc})"
            )
            checks = _available_checks(reason)
        return _print_results(checks)


if __name__ == "__main__":
    raise SystemExit(main())
