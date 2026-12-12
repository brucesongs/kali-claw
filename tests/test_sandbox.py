import json
import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from kali_claw.cli import run_cli
from kali_claw.sandbox import (
    DEFAULT_API_HOSTS,
    EgressProxy,
    SandboxPolicy,
    SandboxPolicyError,
    SandboxUnavailable,
    allowed_tools_for,
    build_policy,
    child_environment,
    describe_policy,
    redact_secrets,
    seatbelt_profile,
    wrap_argv,
)


def _loopback_bind_allowed() -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
        return True
    except OSError:
        return False


LOOPBACK_AVAILABLE = _loopback_bind_allowed()


class PolicyTests(unittest.TestCase):
    def test_default_policy_is_scoped_and_requires_sandbox(self):
        policy = build_policy(cli_prefix="kali-claw")
        self.assertEqual(policy.network, "scoped")
        self.assertEqual(policy.sandbox, "required")
        self.assertEqual(policy.api_hosts, DEFAULT_API_HOSTS)
        self.assertIn("Bash(kali-claw tool run *)", policy.allowed_tools)
        self.assertIn("Bash(kali-claw evidence add *)", policy.allowed_tools)
        self.assertIn("Read", policy.allowed_tools)
        self.assertNotIn("Bash", policy.allowed_tools)
        self.assertIn("WebFetch", policy.denied_tools)

    def test_unknown_modes_are_rejected(self):
        with self.assertRaises(SandboxPolicyError):
            build_policy(network="proxy-everything")
        with self.assertRaises(SandboxPolicyError):
            build_policy(sandbox="maybe")
        with self.assertRaises(SandboxPolicyError):
            build_policy(max_budget_usd=0)

    def test_api_only_requires_a_host(self):
        with self.assertRaises(SandboxPolicyError):
            SandboxPolicy(network="api-only", api_hosts=())
        with self.assertRaises(SandboxPolicyError):
            SandboxPolicy(network="scoped", api_hosts=())

    def test_extra_write_path_rejects_profile_metacharacters(self):
        with self.assertRaises(SandboxPolicyError):
            build_policy(extra_write_paths=['/tmp/evil" (allow file-write*)'])

    def test_allowed_tools_follow_the_cli_prefix(self):
        tools = allowed_tools_for("/usr/bin/python3 -m kali_claw")
        self.assertIn("Bash(/usr/bin/python3 -m kali_claw artifact submit *)", tools)
        self.assertIn("Bash(/usr/bin/python3 -m kali_claw tool run *)", tools)
        self.assertNotIn("Bash(kali-claw tool run *)", tools)
        self.assertNotIn("Edit", tools)
        self.assertNotIn("Write", tools)

    def test_describe_policy_is_json_serializable(self):
        document = describe_policy(build_policy(cli_prefix="kali-claw"), sandbox_mode="seatbelt")
        self.assertEqual(json.loads(json.dumps(document))["sandbox_mode"], "seatbelt")
        self.assertIn("ANTHROPIC_API_KEY", document["auth_env"])


class ChildEnvironmentTests(unittest.TestCase):
    def test_environment_is_allowlisted_and_keeps_explicit_auth(self):
        policy = build_policy(cli_prefix="kali-claw")
        parent = {
            "PATH": "/usr/bin:/bin",
            "HOME": "/home/operator",
            "ANTHROPIC_API_KEY": "sk-test-1234567890",
            "AWS_SECRET_ACCESS_KEY": "aws-secret-value",
            "GITHUB_TOKEN": "gh-token-value",
            "SSH_AUTH_SOCK": "/tmp/agent.sock",
        }
        env = child_environment(policy, parent, pythonpath="/src")
        self.assertEqual(env["PATH"], "/usr/bin:/bin")
        self.assertEqual(env["HOME"], "/home/operator")
        self.assertEqual(env["ANTHROPIC_API_KEY"], "sk-test-1234567890")
        self.assertEqual(env["PYTHONPATH"], "/src")
        self.assertEqual(env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"], "1")
        for leaked in ("AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "SSH_AUTH_SOCK"):
            self.assertNotIn(leaked, env)

    def test_proxy_variables_point_at_loopback_and_disable_bypass(self):
        policy = build_policy(cli_prefix="kali-claw")
        env = child_environment(policy, {"PATH": "/usr/bin"}, proxy_port=45678)
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:45678")
        self.assertEqual(env["https_proxy"], "http://127.0.0.1:45678")
        self.assertEqual(env["NO_PROXY"], "")
        self.assertEqual(env["no_proxy"], "")

    def test_path_falls_back_when_missing(self):
        env = child_environment(build_policy(cli_prefix="kali-claw"), {})
        self.assertEqual(env["PATH"], "/usr/bin:/bin")

    def test_scratch_directory_overrides_inherited_temp_variables(self):
        policy = build_policy(cli_prefix="kali-claw")
        env = child_environment(
            policy,
            {"PATH": "/usr/bin", "TMPDIR": "/var/folders/inherited"},
            scratch_dir="/private/tmp/kali-claw-agent-xyz",
        )
        self.assertEqual(env["TMPDIR"], "/private/tmp/kali-claw-agent-xyz")
        self.assertEqual(env["TMP"], "/private/tmp/kali-claw-agent-xyz")
        self.assertEqual(env["TEMP"], "/private/tmp/kali-claw-agent-xyz")
        self.assertEqual(env["CLAUDE_CODE_TMPDIR"], "/private/tmp/kali-claw-agent-xyz")
        self.assertEqual(env["CLAUDE_TMPDIR"], "/private/tmp/kali-claw-agent-xyz")
        self.assertEqual(env["BUN_TMPDIR"], "/private/tmp/kali-claw-agent-xyz")


class SeatbeltProfileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.temp.name))
        self.project = self.root / "project"
        self.project.mkdir()
        self.home = self.root / "home"
        (self.home / ".ssh").mkdir(parents=True)

    def tearDown(self):
        self.temp.cleanup()

    def _profile(self, policy, **kwargs):
        return seatbelt_profile(
            policy,
            project_path=self.project,
            home=self.home,
            write_paths=[self.root / "scratch"],
            **kwargs,
        )

    def test_profile_uses_canonical_paths_and_denies_writes_by_default(self):
        policy = build_policy(cli_prefix="kali-claw")
        profile = self._profile(policy)
        self.assertIn("(deny file-write*)", profile)
        self.assertIn(f'(allow file-write* (subpath "{self.project}"))', profile)
        self.assertIn(f'(deny file-read* (subpath "{self.home / ".ssh"}"))', profile)
        self.assertIn("(deny network*)", profile)
        self.assertNotIn("network-outbound", profile)

    def test_system_temp_directory_is_not_writable(self):
        policy = build_policy(cli_prefix="kali-claw")
        profile = seatbelt_profile(policy, project_path=self.project, home=self.home)
        allowed = [line for line in profile.splitlines() if line.startswith("(allow file-write*")]
        self.assertEqual(len(allowed), 2)
        self.assertIn(f'(allow file-write* (subpath "{self.project}"))', allowed)
        self.assertIn('(allow file-write* (subpath "/dev"))', allowed)
        system_temp = Path(os.path.realpath(tempfile.gettempdir()))
        self.assertNotIn(f'(allow file-write* (subpath "{system_temp}"))', allowed)

    def test_api_only_profile_allows_only_the_proxy_port(self):
        policy = build_policy(cli_prefix="kali-claw")
        profile = self._profile(policy, proxy_port=40404)
        self.assertIn("(deny network*)", profile)
        self.assertIn('(allow network-outbound (remote ip "localhost:40404"))', profile)

    def test_scoped_profile_allows_only_the_proxy_port(self):
        policy = build_policy(network="scoped", cli_prefix="kali-claw")
        profile = self._profile(policy, proxy_port=40404)
        self.assertIn("(deny network*)", profile)
        self.assertIn('(allow network-outbound (remote ip "localhost:40404"))', profile)

    def test_open_network_profile_allows_network(self):
        policy = build_policy(network="open", cli_prefix="kali-claw")
        profile = self._profile(policy)
        self.assertIn("(allow network*)", profile)
        self.assertNotIn("(deny network*)", profile)

    def test_extra_write_paths_are_canonicalized(self):
        policy = build_policy(cli_prefix="kali-claw", extra_write_paths=[str(self.root / "extra")])
        profile = self._profile(policy)
        self.assertIn(f'(allow file-write* (subpath "{self.root / "extra"}"))', profile)


class WrapArgvTests(unittest.TestCase):
    def test_operator_disabled_sandbox_returns_plain_argv(self):
        policy = build_policy(sandbox="off", cli_prefix="kali-claw")
        command, mode = wrap_argv(["claude", "--print"], policy, project_path=".")
        self.assertEqual(command, ["claude", "--print"])
        self.assertEqual(mode, "disabled-by-operator")

    def test_required_sandbox_fails_closed_when_unavailable(self):
        policy = build_policy(cli_prefix="kali-claw")
        with mock.patch("kali_claw.sandbox.sandbox_available", return_value=(False, "nested sandbox")):
            with self.assertRaises(SandboxUnavailable):
                wrap_argv(["claude"], policy, project_path=".")

    def test_required_sandbox_prefixes_seatbelt(self):
        policy = build_policy(cli_prefix="kali-claw")
        with mock.patch(
            "kali_claw.sandbox.sandbox_available", return_value=(True, "/usr/bin/sandbox-exec")
        ):
            command, mode = wrap_argv(["claude", "--print"], policy, project_path=".")
        self.assertEqual(mode, "seatbelt")
        self.assertEqual(command[0], "/usr/bin/sandbox-exec")
        self.assertEqual(command[1], "-p")
        self.assertIn("(deny file-write*)", command[2])
        self.assertEqual(command[3:], ["claude", "--print"])


class RedactionTests(unittest.TestCase):
    def test_known_secret_values_are_removed(self):
        text = "token=sk-live-abcdef123456 and short=abc"
        redacted = redact_secrets(text, ["sk-live-abcdef123456", "abc"])
        self.assertNotIn("sk-live-abcdef123456", redacted)
        self.assertIn("***REDACTED***", redacted)
        self.assertIn("short=abc", redacted)


@unittest.skipUnless(LOOPBACK_AVAILABLE, "loopback bind is not permitted in this environment")
class EgressProxyTests(unittest.TestCase):
    def setUp(self):
        self.proxy = EgressProxy(["127.0.0.1", ".anthropic.com"])
        self.port = self.proxy.start()
        self.upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.upstream.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.upstream.bind(("127.0.0.1", 0))
        self.upstream.listen(4)
        self.upstream_port = self.upstream.getsockname()[1]

    def tearDown(self):
        self.proxy.stop()
        self.upstream.close()

    def _serve_once(self, respond):
        def serve() -> None:
            try:
                connection, _ = self.upstream.accept()
            except OSError:
                return
            with connection:
                try:
                    data = connection.recv(65536)
                    respond(connection, data)
                except OSError:
                    return

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        return thread

    def _request(self, line: str) -> bytes:
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as client:
            client.sendall(line.encode("latin-1") + b"\r\n\r\n")
            client.settimeout(5)
            chunks = []
            try:
                while True:
                    chunk = client.recv(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    if b"\r\n\r\n" in b"".join(chunks) and len(b"".join(chunks)) > 20:
                        break
            except socket.timeout:
                pass
            return b"".join(chunks)

    def test_allowed_host_is_tunneled(self):
        self._serve_once(lambda connection, data: connection.sendall(b"echo:" + data))
        response = self._request(f"CONNECT 127.0.0.1:{self.upstream_port} HTTP/1.1")
        self.assertIn(b"200 Connection Established", response)
        records = self.proxy.records()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["decision"], "allowed")
        self.assertEqual(records[0]["port"], self.upstream_port)

    def test_denied_host_is_rejected_and_recorded(self):
        response = self._request("CONNECT evil.example:443 HTTP/1.1")
        self.assertIn(b"403 Forbidden", response)
        denied = self.proxy.denied()
        self.assertEqual(len(denied), 1)
        self.assertEqual(denied[0]["host"], "evil.example")
        self.assertEqual(denied[0]["decision"], "denied")

    def test_plain_http_to_a_denied_host_is_rejected(self):
        response = self._request("GET http://evil.example/v1 HTTP/1.1")
        self.assertIn(b"403 Forbidden", response)
        denied = self.proxy.denied()[0]
        self.assertEqual(denied["host"], "evil.example")
        self.assertEqual(denied["port"], 80)
        self.assertEqual(denied["detail"], "host is not in the api allowlist")

    def test_https_absolute_uri_without_connect_is_rejected(self):
        response = self._request("POST https://api.anthropic.com/v1/messages HTTP/1.1")
        self.assertIn(b"400 Bad Request", response)
        self.assertEqual(self.proxy.denied()[0]["detail"], "https requests must use CONNECT")

    def test_chunked_request_bodies_are_refused(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as client:
            client.sendall(
                b"POST http://127.0.0.1/v1 HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n"
            )
            client.settimeout(5)
            response = client.recv(4096)
        self.assertIn(b"501 Not Implemented", response)
        self.assertEqual(
            self.proxy.denied()[0]["detail"], "chunked request bodies are not supported"
        )

    def test_plain_http_to_an_allowed_host_is_forwarded(self):
        received: list[bytes] = []

        def respond(connection, data: bytes) -> None:
            received.append(data)
            connection.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            )

        server = self._serve_once(respond)
        body = b'{"ping":true}'
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as client:
            client.sendall(
                f"POST http://127.0.0.1:{self.upstream_port}/v1/messages HTTP/1.1\r\n"
                "Host: 127.0.0.1\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Connection: keep-alive\r\n\r\n".encode("latin-1")
                + body
            )
            client.settimeout(5)
            chunks = []
            while True:
                chunk = client.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        server.join(timeout=5)
        response = b"".join(chunks)
        self.assertIn(b"HTTP/1.1 200 OK", response)
        self.assertTrue(received)
        self.assertIn(b"POST /v1/messages HTTP/1.1", received[0])
        self.assertIn(b"Connection: close", received[0])
        self.assertNotIn(b"keep-alive", received[0].lower())
        self.assertIn(body, received[0])
        allowed = [record for record in self.proxy.records() if record["decision"] == "allowed"]
        self.assertEqual(allowed[0]["method"], "POST")
        self.assertEqual(allowed[0]["port"], self.upstream_port)

    def test_suffix_entries_match_subdomains_only(self):
        self.assertTrue(self.proxy.is_allowed("api.anthropic.com"))
        self.assertTrue(self.proxy.is_allowed("API.ANTHROPIC.COM."))
        self.assertFalse(self.proxy.is_allowed("anthropic.com.evil.test"))
        self.assertFalse(self.proxy.is_allowed("anthropic.com"))


class EgressScopeTests(unittest.TestCase):
    def test_scope_entries_extend_the_allowlist(self):
        proxy = EgressProxy(
            ["api.anthropic.com"],
            scope_entries=[
                "example.com",
                "*.example.com",
                "10.0.0.0/24",
                "!admin.example.com",
            ],
        )
        self.assertEqual(proxy.decide("api.anthropic.com"), (True, "model api host"))
        self.assertEqual(proxy.decide("example.com"), (True, "authorized scope"))
        self.assertEqual(proxy.decide("www.example.com"), (True, "authorized scope"))
        self.assertEqual(proxy.decide("10.0.0.5"), (True, "authorized scope"))
        self.assertEqual(proxy.decide("admin.example.com")[0], False)
        self.assertEqual(proxy.decide("10.0.1.5")[0], False)
        self.assertEqual(proxy.decide("evil.test")[0], False)
        self.assertIn("outside the authorized scope", proxy.decide("evil.test")[1])

    def test_without_scope_entries_only_api_hosts_are_allowed(self):
        proxy = EgressProxy(["api.anthropic.com"])
        self.assertEqual(
            proxy.decide("example.com"), (False, "host is not in the api allowlist")
        )

    def test_hostnames_are_not_resolved_for_cidr_entries(self):
        proxy = EgressProxy(["api.anthropic.com"], scope_entries=["10.0.0.0/24"])
        self.assertFalse(proxy.is_allowed("internal.example"))

    def test_excluded_host_is_denied_even_when_it_matches_an_include(self):
        proxy = EgressProxy(["api.anthropic.com"], scope_entries=["*.example.com", "!api.example.com"])
        self.assertFalse(proxy.is_allowed("api.example.com"))
        self.assertTrue(proxy.is_allowed("www.example.com"))


class PolicyCommandTests(unittest.TestCase):
    def test_policy_show_reports_disabled_sandbox(self):
        with mock.patch("kali_claw.cli.sandbox_available", return_value=(False, "unavailable")):
            with mock.patch("sys.stdout") as stdout:
                code = run_cli(["policy", "show", "--sandbox", "off"])
        self.assertEqual(code, 0)
        printed = "".join(call.args[0] for call in stdout.write.call_args_list)
        document = json.loads(printed)
        self.assertEqual(document["sandbox_mode"], "disabled-by-operator")
        self.assertEqual(document["network"], "scoped")
        self.assertIsNone(document["scope_entries"])

    def test_policy_show_fails_when_sandbox_is_required_but_unavailable(self):
        with mock.patch("kali_claw.cli.sandbox_available", return_value=(False, "nested sandbox")):
            with mock.patch("sys.stdout"):
                code = run_cli(["policy", "show"])
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
