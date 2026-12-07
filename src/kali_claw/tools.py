"""Controlled execution wrapper for real security tools."""

from __future__ import annotations

import os
import shlex
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .evidence import EvidenceStore
from .project import load_project
from .schemas import HIGH_RISK_STAGES
from .scope import is_target_in_scope
from .state import ProjectStatusSnapshot, authorization_state, build_status, refresh_status


class ToolRunError(ValueError):
    """Raised when a tool run violates workflow or safety rules."""


@dataclass(frozen=True)
class ToolRunResult:
    stage: str
    tool: str
    tool_version: str
    command: str
    exit_code: int | None
    status: str
    evidence_id: str
    raw_output_path: str
    project_status: ProjectStatusSnapshot


def _validate_command(command: str, tool: str) -> list[str]:
    if not command.strip():
        raise ToolRunError("command is required")
    try:
        argv = shlex.split(command)
    except ValueError as exc:
        raise ToolRunError(f"command could not be parsed as an argv list: {exc}") from exc
    if not argv:
        raise ToolRunError("command did not contain an executable")

    executable = Path(argv[0]).name
    if executable != tool:
        raise ToolRunError(
            f"tool name does not match command executable: expected {tool}, got {executable}"
        )
    if executable in {"bash", "sh", "zsh", "dash", "fish"} and len(argv) > 1 and argv[1] == "-c":
        raise ToolRunError(
            "shell wrappers are not allowed; provide the tool and arguments as an explicit argv command"
        )
    return argv


def _render_raw_output(command: str, exit_code: int | None, stdout: str, stderr: str) -> str:
    return f"""command: {command}
exit_code: {exit_code if exit_code is not None else "timeout"}

-- stdout --
{stdout or "<empty>"}

-- stderr --
{stderr or "<empty>"}
"""


def run_tool(
    *,
    project_path: str | Path,
    stage: str,
    skill: str,
    tool: str,
    tool_version: str,
    target: str,
    command: str,
    timeout_seconds: int = 300,
    human_approval: str | None = None,
    operator: str = "kali-claw",
    result_summary: str | None = None,
) -> ToolRunResult:
    """Execute one argv command and record its raw output as evidence.

    The wrapper intentionally does not use a shell. Shell pipes, redirection, and
    command substitution must be executed by an explicit shell tool if an operator
    really needs them; the default path keeps the recorded command auditable.
    """
    path = Path(project_path).expanduser()
    project = load_project(path)
    status = build_status(path)
    auth_status, auth_reason = authorization_state(project, path)
    if auth_status != "valid":
        raise ToolRunError(f"project is blocked by authorization: {auth_reason}")
    if stage in {"project-scope", "evidence-reporting"}:
        raise ToolRunError(f"stage is not tool-executable: {stage}")
    if stage in status.completed_stages:
        raise ToolRunError(f"stage is already complete: {stage}")
    if stage != status.current_stage:
        raise ToolRunError(
            f"stage out of order: requested {stage}, current stage is {status.current_stage}"
        )
    if stage in HIGH_RISK_STAGES and (human_approval is None or not human_approval.strip()):
        raise ToolRunError(f"human approval is required for {stage}")
    if not skill.strip():
        raise ToolRunError("skill is required")
    if not tool.strip():
        raise ToolRunError("tool is required")
    if not tool_version.strip():
        raise ToolRunError("tool version is required")
    if timeout_seconds <= 0 or timeout_seconds > 3600:
        raise ToolRunError("timeout must be between 1 and 3600 seconds")
    if not is_target_in_scope(target, project["target"]["assets"]):
        raise ToolRunError(f"target is outside the authorized scope: {target}")

    argv = _validate_command(command, tool)
    try:
        completed = subprocess.run(
            argv,
            cwd=path,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        exit_code = None
        stdout = ""
        stderr = f"tool timed out after {timeout_seconds} seconds"
        run_status = "timeout"
    except FileNotFoundError as exc:
        raise ToolRunError(f"tool executable not found: {argv[0]}") from exc
    else:
        exit_code = completed.returncode
        stdout = completed.stdout
        stderr = completed.stderr
        run_status = "success" if exit_code == 0 else "failure"

    raw_output = _render_raw_output(command, exit_code, stdout, stderr)
    summary = result_summary.strip() if result_summary and result_summary.strip() else (
        f"tool exited with code {exit_code if exit_code is not None else 'timeout'}"
    )
    judgement = "informational" if run_status == "success" else "failure"

    raw_file = tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        prefix=f"kali-claw-tool-{tool}-",
        suffix=".txt",
        delete=False,
    )
    try:
        raw_file.write(raw_output)
        raw_file.close()
        evidence = EvidenceStore(path).add_record(
            stage=stage,
            skill=skill.strip(),
            tool=tool.strip(),
            tool_version=tool_version.strip(),
            target=target,
            command=command,
            raw_output_file=raw_file.name,
            result_summary=summary,
            judgement=judgement,
            operator=operator,
            human_approval=human_approval,
        )
    finally:
        os.unlink(raw_file.name)

    after = refresh_status(path)
    return ToolRunResult(
        stage=stage,
        tool=tool.strip(),
        tool_version=tool_version.strip(),
        command=command,
        exit_code=exit_code,
        status=run_status,
        evidence_id=str(evidence["evidence_id"]),
        raw_output_path=str(evidence["raw_output_path"]),
        project_status=after,
    )
