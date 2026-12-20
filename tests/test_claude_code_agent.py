import json
import os
import shutil
import socket
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from kali_claw.agents.base import AgentRequest
from kali_claw.agents.claude_code import ClaudeCodeAgent, classify_result, parse_result_event
from kali_claw.project import init_project
from kali_claw.sandbox import build_policy
from kali_claw.stage_runner import run_stage
from tests.authorization_windows import active_authorization_window

FAKE_CLAUDE = """#!/bin/sh
cat > .agent-stdin.txt
env | sort > .agent-env.txt
mkdir -p recon
printf 'recon report\\n' > recon/recon-report.md
[ -d "$CLAUDE_CONFIG_DIR" ] && echo CONFIG-DIR-OK || echo CONFIG-DIR-MISSING
echo "leaked-key=$ANTHROPIC_API_KEY"
echo '{"type":"result","subtype":"success","is_error":false,"num_turns":1,"total_cost_usd":0}'
exit 0
"""

FAKE_CLAUDE_ERROR = """#!/bin/sh
cat > /dev/null
echo '{"type":"system","subtype":"init"}'
echo '{"type":"result","subtype":"success","is_error":true,"api_error_status":429,"num_turns":1,"total_cost_usd":0}'
exit 0
"""

SECRET = "sk-test-boundary-0123456789"


def _loopback_bind_allowed() -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
        return True
    except OSError:
        return False


LOOPBACK_AVAILABLE = _loopback_bind_allowed()


class ResultEventTests(unittest.TestCase):
    def test_result_event_is_parsed_from_the_stream(self):
        stdout = '{"type":"system"}\n{"type":"result","subtype":"success","is_error":false}\n'
        event = parse_result_event(stdout)
        self.assertIsNotNone(event)
        self.assertEqual(event["type"], "result")

    def test_missing_result_event_is_reported(self):
        self.assertIsNone(parse_result_event('{"type":"system"}\nnot json\n'))

    def test_exit_code_and_result_event_decide_the_status(self):
        self.assertEqual(classify_result(0, {"type": "result", "is_error": False}), ("success", None))
        self.assertEqual(
            classify_result(1, {"type": "result", "is_error": False}),
            ("failure", "environment-failure"),
        )
        self.assertEqual(
            classify_result(1, {"type": "result", "is_error": True, "api_error_status": 429}),
            ("failure", "rate-limit"),
        )
        self.assertEqual(classify_result(0, None), ("failure", "no-result-event"))
        self.assertEqual(
            classify_result(0, {"type": "result", "is_error": True, "api_error_status": 429}),
            ("failure", "rate-limit"),
        )
        self.assertEqual(
            classify_result(0, {"type": "result", "is_error": True, "api_error_status": 401}),
            ("failure", "auth-failure"),
        )
        self.assertEqual(
            classify_result(0, {"type": "result", "is_error": True}),
            ("failure", "api-error"),
        )


class ClaudeCodeArgvTests(unittest.TestCase):
    def test_argv_never_bypasses_permissions(self):
        policy = build_policy(cli_prefix="kali-claw")
        argv = ClaudeCodeAgent._build_argv("/usr/bin/claude", policy)
        self.assertNotIn("bypassPermissions", argv)
        self.assertNotIn("--dangerously-skip-permissions", argv)
        self.assertNotIn("--allow-dangerously-skip-permissions", argv)
        self.assertEqual(argv[argv.index("--permission-mode") + 1], "default")
        # --bare caps the built-in tool set to Bash/Edit/Read, so it cannot create
        # stage artifacts; the boundary relies on the sandbox instead.
        self.assertNotIn("--bare", argv)
        self.assertIn("--strict-mcp-config", argv)
        self.assertIn("--no-session-persistence", argv)
        self.assertIn("--disable-slash-commands", argv)
        self.assertEqual(argv[argv.index("--setting-sources") + 1], "user")
        self.assertEqual(argv[argv.index("--tools") + 1], "Bash,Read,Glob,Grep")
        self.assertEqual(argv[argv.index("--max-budget-usd") + 1], "5.0")

    def test_allowed_and_denied_tool_lists_are_explicit(self):
        policy = build_policy(cli_prefix="kali-claw")
        argv = ClaudeCodeAgent._build_argv("/usr/bin/claude", policy)
        allowed = argv[argv.index("--allowedTools") + 1].split(",")
        denied = argv[argv.index("--disallowedTools") + 1].split(",")
        self.assertIn("Bash(kali-claw artifact submit *)", allowed)
        self.assertIn("Bash(kali-claw tool run *)", allowed)
        self.assertIn("Read", allowed)
        self.assertNotIn("Edit", allowed)
        self.assertNotIn("Write", allowed)
        self.assertNotIn("Bash", allowed)
        self.assertIn("WebFetch", denied)
        self.assertIn("Bash(curl *)", denied)

    def test_prompt_is_never_placed_on_the_command_line(self):
        policy = build_policy(cli_prefix="kali-claw")
        argv = ClaudeCodeAgent._build_argv("/usr/bin/claude", policy)
        self.assertNotIn("kali-claw Stage Prompt", " ".join(argv))
        self.assertEqual(argv[1], "--print")


class ClaudeCodeBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.project = self.root / "project"
        self.project.mkdir()
        self.fake_claude = self.root / "fake-claude"
        self.fake_claude.write_text(FAKE_CLAUDE, encoding="utf-8")
        self.fake_claude.chmod(0o755)
        self.request = AgentRequest(
            stage="recon",
            skill="recon-osint",
            project_path=self.project,
            prompt="# kali-claw Stage Prompt\n\nTarget: example.com\n",
            target="example.com",
            timeout_seconds=30,
        )
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.root),
            "ANTHROPIC_API_KEY": SECRET,
            "AWS_SECRET_ACCESS_KEY": "aws-secret-value",
            "GITHUB_TOKEN": "gh-token-value",
        }
        real_which = shutil.which

        def fake_which(name, *args, **kwargs):
            if name == "claude":
                return str(self.fake_claude)
            return real_which(name, *args, **kwargs)

        self.which_patch = mock.patch("kali_claw.agents.claude_code.shutil.which", side_effect=fake_which)
        self.which_patch.start()
        self.env_patch = mock.patch.dict(os.environ, self.env, clear=True)
        self.env_patch.start()

    def tearDown(self):
        self.env_patch.stop()
        self.which_patch.stop()
        self.temp.cleanup()

    def test_missing_executable_fails_closed(self):
        with mock.patch("kali_claw.agents.claude_code.shutil.which", return_value=None):
            result = ClaudeCodeAgent(build_policy(sandbox="off")).run(self.request)
        self.assertEqual(result.status, "failure")
        self.assertEqual(result.failure_class, "environment-failure")

    def test_missing_auth_fails_closed(self):
        env = {key: value for key, value in self.env.items() if not key.startswith("ANTHROPIC_")}
        with mock.patch.dict(os.environ, env, clear=True):
            result = ClaudeCodeAgent(build_policy(sandbox="off")).run(self.request)
        self.assertEqual(result.failure_class, "auth-unavailable")
        self.assertIn("ANTHROPIC_API_KEY", result.raw_output)

    def test_unavailable_sandbox_fails_closed(self):
        policy = build_policy(sandbox="required", network="deny")
        with mock.patch("kali_claw.sandbox.sandbox_available", return_value=(False, "nested sandbox")):
            result = ClaudeCodeAgent(policy).run(self.request)
        self.assertEqual(result.status, "failure")
        self.assertEqual(result.failure_class, "sandbox-unavailable")
        self.assertIn("Refusing to run", result.raw_output)

    def test_successful_run_records_boundary_audit_and_sanitized_env(self):
        policy = build_policy(sandbox="off", network="deny", cli_prefix="kali-claw")
        result = ClaudeCodeAgent(policy).run(self.request)

        self.assertEqual(result.status, "success")
        self.assertEqual(result.boundary, "disabled-by-operator/network-deny")
        self.assertIn("-- kali-claw agent boundary --", result.raw_output)
        self.assertIn("-- project audit --", result.raw_output)
        self.assertIn("recon/recon-report.md", result.raw_output)
        self.assertIn("CONFIG-DIR-OK", result.raw_output)
        self.assertNotIn(SECRET, result.raw_output)
        self.assertIn("***REDACTED***", result.raw_output)

        captured_env = (self.project / ".agent-env.txt").read_text(encoding="utf-8")
        self.assertIn("ANTHROPIC_API_KEY", captured_env)
        self.assertIn("CLAUDE_CONFIG_DIR=", captured_env)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", captured_env)
        self.assertNotIn("GITHUB_TOKEN", captured_env)

        captured_stdin = (self.project / ".agent-stdin.txt").read_text(encoding="utf-8")
        self.assertEqual(captured_stdin, self.request.prompt)

    def test_api_error_result_is_a_failure_even_with_exit_code_zero(self):
        error_agent = self.root / "fake-claude-error"
        error_agent.write_text(FAKE_CLAUDE_ERROR, encoding="utf-8")
        error_agent.chmod(0o755)
        real_which = shutil.which

        def fake_which(name, *args, **kwargs):
            if name == "claude":
                return str(error_agent)
            return real_which(name, *args, **kwargs)

        policy = build_policy(sandbox="off", network="deny", cli_prefix="kali-claw")
        with mock.patch("kali_claw.agents.claude_code.shutil.which", side_effect=fake_which):
            result = ClaudeCodeAgent(policy).run(self.request)
        self.assertEqual(result.status, "failure")
        self.assertEqual(result.failure_class, "rate-limit")

    def test_timeout_preserves_partial_output_as_evidence(self):
        slow_agent = self.root / "fake-claude-slow"
        slow_agent.write_text(
            "#!/bin/sh\n"
            "cat > /dev/null\n"
            "echo '{\"type\":\"system\",\"subtype\":\"init\"}'\n"
            "sleep 5\n",
            encoding="utf-8",
        )
        slow_agent.chmod(0o755)
        real_which = shutil.which

        def fake_which(name, *args, **kwargs):
            if name == "claude":
                return str(slow_agent)
            return real_which(name, *args, **kwargs)

        policy = build_policy(sandbox="off", network="deny", cli_prefix="kali-claw")
        request = replace(self.request, timeout_seconds=1)
        with mock.patch("kali_claw.agents.claude_code.shutil.which", side_effect=fake_which):
            result = ClaudeCodeAgent(policy).run(request)
        self.assertEqual(result.status, "failure")
        self.assertEqual(result.failure_class, "timeout")
        self.assertIn("timed out", result.raw_output)
        self.assertIn('"subtype":"init"', result.raw_output)
        self.assertIn("-- project audit --", result.raw_output)

    @unittest.skipUnless(LOOPBACK_AVAILABLE, "loopback bind is not permitted in this environment")
    def test_api_only_run_starts_a_proxy_and_points_the_child_at_it(self):
        policy = build_policy(sandbox="off", network="api-only", cli_prefix="kali-claw")
        result = ClaudeCodeAgent(policy).run(self.request)

        self.assertEqual(result.status, "success")
        self.assertEqual(result.boundary, "disabled-by-operator/network-api-only")
        self.assertIn("-- egress proxy --", result.raw_output)
        captured_env = (self.project / ".agent-env.txt").read_text(encoding="utf-8")
        self.assertIn("HTTPS_PROXY=http://127.0.0.1:", captured_env)
        self.assertIn("NO_PROXY=\n", captured_env)

    def test_proxy_bind_failure_fails_closed(self):
        policy = build_policy(sandbox="off", network="api-only", cli_prefix="kali-claw")
        with mock.patch(
            "kali_claw.sandbox.EgressProxy.start", side_effect=PermissionError("bind denied")
        ):
            result = ClaudeCodeAgent(policy).run(self.request)
        self.assertEqual(result.status, "failure")
        self.assertEqual(result.failure_class, "proxy-unavailable")
        self.assertIn("Refusing to run", result.raw_output)

    def test_scoped_mode_without_a_project_fails_closed(self):
        policy = build_policy(sandbox="off", network="scoped", cli_prefix="kali-claw")
        result = ClaudeCodeAgent(policy).run(self.request)
        self.assertEqual(result.status, "failure")
        self.assertEqual(result.failure_class, "scope-unavailable")
        self.assertIn("authorized scope", result.raw_output)

    def test_policy_header_is_machine_readable(self):
        policy = build_policy(sandbox="off", network="deny", cli_prefix="kali-claw")
        result = ClaudeCodeAgent(policy).run(self.request)
        header = result.raw_output.split("-- claude stdout --", 1)[0]
        payload = header.split("-- kali-claw agent boundary --", 1)[1].strip()
        document = json.loads(payload)
        self.assertEqual(document["prompt_delivery"], "stdin")
        self.assertEqual(document["policy"]["sandbox_mode"], "disabled-by-operator")
        self.assertEqual(document["policy"]["network"], "deny")

    def test_child_gets_a_dedicated_scratch_directory_that_is_removed(self):
        policy = build_policy(sandbox="off", network="deny", cli_prefix="kali-claw")
        result = ClaudeCodeAgent(policy).run(self.request)
        self.assertEqual(result.status, "success")
        captured_env = (self.project / ".agent-env.txt").read_text(encoding="utf-8")
        scratch = next(
            line.split("=", 1)[1]
            for line in captured_env.splitlines()
            if line.startswith("TMPDIR=")
        )
        self.assertIn("kali-claw-agent-", scratch)
        self.assertFalse(Path(scratch).exists())
        self.assertNotIn(scratch, result.raw_output.split("-- project audit --", 1)[1])


class StageRunnerBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.authorization = self.root / "authorization.txt"
        self.authorization.write_text("signed authorization\n", encoding="utf-8")
        self.project = self.root / "project"
        init_project(
            name="Boundary Test",
            client="Client",
            output=str(self.project),
            target_type="web",
            scope_values=["example.com"],
            scope_file=None,
            authorization_file=str(self.authorization),
            start_time=active_authorization_window()[0],
            end_time=active_authorization_window()[1],
            emergency_contact="Duty desk",
            prohibited_actions=[],
        )
        self.fake_claude = self.root / "fake-claude"
        self.fake_claude.write_text(FAKE_CLAUDE, encoding="utf-8")
        self.fake_claude.chmod(0o755)
        real_which = shutil.which

        def fake_which(name, *args, **kwargs):
            if name == "claude":
                return str(self.fake_claude)
            return real_which(name, *args, **kwargs)

        self.which_patch = mock.patch("kali_claw.agents.claude_code.shutil.which", side_effect=fake_which)
        self.which_patch.start()
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(self.root),
                "ANTHROPIC_API_KEY": SECRET,
            },
            clear=True,
        )
        self.env_patch.start()

    def tearDown(self):
        self.env_patch.stop()
        self.which_patch.stop()
        self.temp.cleanup()

    def test_evidence_command_records_the_boundary(self):
        policy = build_policy(sandbox="off", network="deny", cli_prefix="kali-claw")
        result = run_stage(
            project_path=self.project,
            stage="recon",
            agent_name="claude-code",
            skill=None,
            target=None,
            timeout_seconds=30,
            human_approval=None,
            policy=policy,
        )
        self.assertEqual(result.status, "success")
        self.assertEqual(result.boundary, "disabled-by-operator/network-deny")

        index = json.loads((self.project / "evidence" / "evidence-index.json").read_text(encoding="utf-8"))
        record = index["records"][-1]
        self.assertIn("boundary:disabled-by-operator/network-deny", record["command"])
        self.assertEqual(record["tool"], "claude-code")
        raw_output = (self.project / record["raw_output_path"]).read_text(encoding="utf-8")
        self.assertNotIn(SECRET, raw_output)
        self.assertIn("recon/recon-report.md", raw_output)

    @unittest.skipUnless(LOOPBACK_AVAILABLE, "loopback bind is not permitted in this environment")
    def test_scoped_mode_uses_the_project_scope(self):
        policy = build_policy(sandbox="off", network="scoped", cli_prefix="kali-claw")
        result = run_stage(
            project_path=self.project,
            stage="recon",
            agent_name="claude-code",
            skill=None,
            target=None,
            timeout_seconds=30,
            human_approval=None,
            policy=policy,
        )
        self.assertEqual(result.status, "success")
        self.assertEqual(result.boundary, "disabled-by-operator/network-scoped")

        index = json.loads((self.project / "evidence" / "evidence-index.json").read_text(encoding="utf-8"))
        record = index["records"][-1]
        raw_output = (self.project / record["raw_output_path"]).read_text(encoding="utf-8")
        self.assertIn("-- egress proxy --", raw_output)
        header = json.loads(
            raw_output.split("-- kali-claw agent boundary --", 1)[1]
            .split("-- egress proxy --", 1)[0]
            .strip()
        )
        self.assertEqual(header["scope_entries"], ["example.com"])
        self.assertEqual(header["policy"]["network"], "scoped")


if __name__ == "__main__":
    unittest.main()
