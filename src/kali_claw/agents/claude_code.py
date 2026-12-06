"""Claude Code adapter for explicit, opt-in stage execution."""

from __future__ import annotations

import shutil
import subprocess

from .base import AgentAdapter, AgentRequest, AgentResult


class ClaudeCodeAgent(AgentAdapter):
    """Run Claude Code as an external, replaceable execution agent."""

    name = "claude-code"

    def run(self, request: AgentRequest) -> AgentResult:
        executable = shutil.which("claude")
        if executable is None:
            return AgentResult(
                agent=self.name,
                status="failure",
                raw_output="claude executable was not found on PATH.\n",
                summary="Claude Code executable unavailable",
                failure_class="environment-failure",
            )

        command = [
            executable,
            "--print",
            "--permission-mode",
            "bypassPermissions",
            "--allowed-tools",
            " ".join(request.allowed_tools),
            "--output-format",
            "stream-json",
            "--verbose",
            "--bare",
            request.prompt,
        ]
        try:
            completed = subprocess.run(
                command,
                cwd=request.project_path,
                input=None,
                capture_output=True,
                text=True,
                timeout=request.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return AgentResult(
                agent=self.name,
                status="failure",
                raw_output=f"Claude Code timed out after {request.timeout_seconds}s.\n",
                summary="Claude Code stage timeout",
                failure_class="timeout",
            )

        raw_output = completed.stdout
        if completed.stderr:
            raw_output += "\n-- stderr --\n" + completed.stderr
        if not raw_output.strip():
            raw_output = "Claude Code returned no output.\n"

        status = "success" if completed.returncode == 0 else "failure"
        return AgentResult(
            agent=self.name,
            status=status,
            raw_output=raw_output,
            summary=(
                f"Claude Code stage run completed with exit code {completed.returncode}"
                if status == "success"
                else f"Claude Code stage run failed with exit code {completed.returncode}"
            ),
            failure_class=None if status == "success" else "environment-failure",
        )
