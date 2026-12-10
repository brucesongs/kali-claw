"""Claude Code adapter that runs inside an explicit, recorded boundary."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import replace
from urllib.parse import urlparse

from ..audit import diff_snapshots, render_change_report, snapshot_tree
from ..project import ProjectError, load_project
from ..sandbox import (
    AUTH_REQUIRED_ANY,
    EgressProxy,
    SandboxPolicy,
    SandboxPolicyError,
    SandboxUnavailable,
    allowed_tools_for,
    build_policy,
    child_environment,
    cli_pythonpath,
    describe_policy,
    redact_secrets,
    resolve_cli_prefix,
    wrap_argv,
)
from .base import AgentAdapter, AgentRequest, AgentResult

DENIED_RECORD_LIMIT = 50
API_ERROR_CLASSES = {
    401: "auth-failure",
    403: "auth-failure",
    429: "rate-limit",
}


def _as_text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def parse_result_event(stdout: str) -> dict[str, object] | None:
    """Return the last ``stream-json`` result event, or ``None`` when absent."""

    for line in reversed(stdout.splitlines()):
        candidate = line.strip()
        if not candidate.startswith("{"):
            continue
        try:
            event = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict) and event.get("type") == "result":
            return event
    return None


def classify_result(returncode: int, result_event: dict[str, object] | None) -> tuple[str, str | None]:
    """Map exit code and result event to ``(status, failure_class)``."""

    if result_event is not None and bool(result_event.get("is_error")):
        status_code = result_event.get("api_error_status")
        if isinstance(status_code, int):
            return "failure", API_ERROR_CLASSES.get(status_code, "api-error")
        return "failure", "api-error"
    if returncode != 0:
        return "failure", "environment-failure"
    if result_event is None:
        return "failure", "no-result-event"
    return "success", None


class ClaudeCodeAgent(AgentAdapter):
    """Run Claude Code as an external, replaceable execution agent.

    The adapter never bypasses the CLI permission system, never inherits the
    operator environment, and never runs without an OS sandbox unless the
    operator explicitly disabled it. The stage prompt is delivered on stdin so
    that client and target data do not appear in the process table.
    """

    name = "claude-code"

    def _effective_policy(self) -> SandboxPolicy:
        base = self.policy or build_policy()
        prefix = base.cli_prefix
        if prefix == "kali-claw":
            prefix = resolve_cli_prefix()
        hosts = list(base.api_hosts)
        base_url = os.environ.get("ANTHROPIC_BASE_URL", "").strip()
        if base_url:
            parsed = urlparse(base_url if "//" in base_url else f"//{base_url}")
            if parsed.hostname:
                hosts.append(parsed.hostname.lower())
        deduped_hosts = tuple(dict.fromkeys(hosts))
        return replace(
            base,
            cli_prefix=prefix,
            api_hosts=deduped_hosts,
            allowed_tools=allowed_tools_for(prefix, base.builtin_tools),
        )

    @staticmethod
    def _build_argv(executable: str, policy: SandboxPolicy) -> list[str]:
        argv = [
            executable,
            "--print",
            "--permission-mode",
            "default",
            "--tools",
            ",".join(policy.builtin_tools),
            "--allowedTools",
            ",".join(policy.allowed_tools),
            "--disallowedTools",
            ",".join(policy.denied_tools),
            "--strict-mcp-config",
            "--setting-sources",
            "user",
            "--disable-slash-commands",
            "--no-session-persistence",
            "--output-format",
            "stream-json",
            "--verbose",
        ]
        if policy.max_budget_usd is not None:
            argv.extend(["--max-budget-usd", str(policy.max_budget_usd)])
        return argv

    def _failure(
        self,
        raw_output: str,
        failure_class: str,
        *,
        summary: str,
        boundary: str | None = None,
    ) -> AgentResult:
        return AgentResult(
            agent=self.name,
            status="failure",
            raw_output=raw_output,
            summary=summary,
            failure_class=failure_class,
            boundary=boundary,
        )

    def run(self, request: AgentRequest) -> AgentResult:
        try:
            policy = self._effective_policy()
        except SandboxPolicyError as exc:
            return self._failure(
                f"invalid agent boundary policy: {exc}\n",
                "policy-invalid",
                summary="Agent boundary policy is invalid",
            )

        executable = shutil.which("claude")
        if executable is None:
            return self._failure(
                "claude executable was not found on PATH.\n",
                "environment-failure",
                summary="Claude Code executable unavailable",
            )

        parent_env = dict(os.environ)
        if not any(parent_env.get(key) for key in AUTH_REQUIRED_ANY):
            return self._failure(
                "A bounded Claude Code run requires ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN.\n"
                "In --bare mode the CLI never reads OAuth or macOS keychain credentials.\n",
                "auth-unavailable",
                summary="Claude Code auth unavailable inside the boundary",
            )
        secrets = [parent_env.get(key, "") for key in policy.auth_env]

        scope_entries: tuple[str, ...] = ()
        if policy.network == "scoped":
            try:
                project = load_project(request.project_path)
            except (ProjectError, ValueError) as exc:
                return self._failure(
                    f"scoped network mode needs a readable project scope: {exc}\n"
                    "Refusing to run an external agent without an authorized scope.\n",
                    "scope-unavailable",
                    summary="Authorized scope unavailable for the external agent",
                )
            scope_entries = tuple(str(item) for item in project["target"]["assets"])

        proxy: EgressProxy | None = None
        proxy_port: int | None = None
        if policy.network in {"api-only", "scoped"}:
            proxy = EgressProxy(policy.api_hosts, scope_entries=scope_entries)
            try:
                proxy_port = proxy.start()
            except OSError as exc:
                return self._failure(
                    f"egress proxy could not bind a loopback port: {exc}\n"
                    "Refusing to run an external agent without the network boundary.\n",
                    "proxy-unavailable",
                    summary="Egress proxy unavailable for the external agent",
                )

        try:
            scratch = tempfile.mkdtemp(prefix="kali-claw-agent-")
        except OSError as exc:
            if proxy is not None:
                proxy.stop()
            return self._failure(
                f"agent scratch directory could not be created: {exc}\n"
                "Refusing to run an external agent without a dedicated scratch space.\n",
                "scratch-unavailable",
                summary="Agent scratch directory unavailable",
            )
        config_dir = os.path.join(scratch, "claude-config")
        os.makedirs(config_dir, exist_ok=True)

        env = child_environment(
            policy,
            parent_env,
            proxy_port=proxy_port,
            pythonpath=cli_pythonpath(),
            scratch_dir=scratch,
            config_dir=config_dir,
        )
        argv = self._build_argv(executable, policy)
        before = snapshot_tree(request.project_path)
        try:
            command, sandbox_mode = wrap_argv(
                argv,
                policy,
                project_path=request.project_path,
                proxy_port=proxy_port,
                write_paths=(scratch,),
            )
        except SandboxUnavailable as exc:
            if proxy is not None:
                proxy.stop()
            shutil.rmtree(scratch, ignore_errors=True)
            return self._failure(
                f"OS sandbox unavailable: {exc}\n"
                "Refusing to run an external agent without the boundary.\n",
                "sandbox-unavailable",
                summary="OS sandbox unavailable for the external agent",
            )

        stdout = ""
        stderr = ""
        returncode = 0
        timed_out = False
        try:
            completed = subprocess.run(
                command,
                cwd=request.project_path,
                env=env,
                input=request.prompt,
                capture_output=True,
                text=True,
                timeout=request.timeout_seconds,
                check=False,
            )
            stdout = completed.stdout or ""
            stderr = completed.stderr or ""
            returncode = completed.returncode
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            stdout = _as_text(exc.stdout)
            stderr = _as_text(exc.stderr)
        finally:
            if proxy is not None:
                proxy.stop()
            shutil.rmtree(scratch, ignore_errors=True)

        change = diff_snapshots(before, snapshot_tree(request.project_path))
        sections = [
            "-- kali-claw agent boundary --",
            json.dumps(
                {
                    "agent": self.name,
                    "prompt_delivery": "stdin",
                    "scratch_dir": scratch,
                    "scope_entries": list(scope_entries),
                    "timeout_seconds": request.timeout_seconds,
                    "policy": describe_policy(
                        policy, proxy_port=proxy_port, sandbox_mode=sandbox_mode
                    ),
                },
                ensure_ascii=False,
                indent=2,
                sort_keys=True,
            ),
        ]
        if proxy is not None:
            records = proxy.records()
            allowed = [record for record in records if record["decision"] == "allowed"]
            denied = [record for record in records if record["decision"] == "denied"]
            errored = [record for record in records if record["decision"] == "error"]
            sections.append(
                "-- egress proxy --\n"
                f"allowed={len(allowed)} denied={len(denied)} errors={len(errored)} "
                f"hosts={','.join(policy.api_hosts)}"
            )
            for record in [*denied, *errored][:DENIED_RECORD_LIMIT]:
                sections.append(
                    f"  {record['decision']}: {record['method']} "
                    f"{record['host']}:{record['port']} ({record['detail']})"
                )
        if timed_out:
            sections.append(
                f"-- claude timed out after {request.timeout_seconds}s; partial output follows --"
            )
        sections.append("-- claude stdout --\n" + (stdout or "<empty>"))
        sections.append("-- claude stderr --\n" + (stderr or "<empty>"))
        sections.append("-- project audit --\n" + render_change_report(change))
        raw_output = redact_secrets("\n".join(sections) + "\n", secrets)

        if timed_out:
            return AgentResult(
                agent=self.name,
                status="failure",
                raw_output=raw_output,
                summary=(
                    f"Claude Code stage run timed out after {request.timeout_seconds}s "
                    f"(boundary={sandbox_mode}, network={policy.network}, "
                    f"files_changed={change.total})"
                ),
                failure_class="timeout",
                boundary=f"{sandbox_mode}/network-{policy.network}",
            )

        result_event = parse_result_event(stdout)
        status, failure_class = classify_result(returncode, result_event)
        turns = result_event.get("num_turns") if result_event else None
        cost = result_event.get("total_cost_usd") if result_event else None
        summary = (
            f"Claude Code stage run {'completed' if status == 'success' else 'failed'} "
            f"with exit code {returncode} "
            f"(boundary={sandbox_mode}, network={policy.network}, files_changed={change.total}, "
            f"turns={turns}, cost_usd={cost})"
        )
        return AgentResult(
            agent=self.name,
            status=status,
            raw_output=raw_output,
            summary=summary,
            failure_class=failure_class,
            boundary=f"{sandbox_mode}/network-{policy.network}",
        )
