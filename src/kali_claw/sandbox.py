"""Execution boundary for external agent adapters.

An external LLM agent is treated as an untrusted operator. The boundary has four
independent layers, and each one fails closed:

1. Environment: the child process receives an allowlisted environment plus the
   explicit auth variables it needs. Everything else in the operator's
   environment is dropped.
2. Tool surface: the agent is limited to a fixed built-in tool set and can only
   reach a shell through workbench CLI subcommands.
3. Filesystem: an OS sandbox (macOS seatbelt) denies every write except the
   project directory, scratch space, and device nodes, and denies reads of
   common credential stores.
4. Network: the OS sandbox denies all outbound traffic. In ``api-only`` and
   ``scoped`` modes the only reachable endpoint is a loopback allowlisting proxy
   started by the adapter, which records every denied connection attempt.
   ``scoped`` additionally allows the hosts inside the project's authorized
   scope, so an agent can reach the target it was authorized to test and
   nothing else.

When the OS sandbox cannot be applied, the adapter refuses to run unless the
operator explicitly disabled it, and the decision is recorded in evidence.
"""

from __future__ import annotations

import os
import platform
import select
import shutil
import socket
import socketserver
import subprocess
import sys
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlsplit

from .scope import is_target_in_scope

NETWORK_MODES = ("deny", "api-only", "scoped", "open")
SANDBOX_MODES = ("required", "off")

DEFAULT_API_HOSTS = ("api.anthropic.com",)
DEFAULT_ENV_ALLOWLIST = ("PATH", "HOME", "LANG", "LC_ALL", "TZ", "TMPDIR", "TERM")
DEFAULT_AUTH_ENV = (
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_MODEL",
)
AUTH_REQUIRED_ANY = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")
DEFAULT_DENIED_READ_PATHS = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".config/gcloud",
    ".docker",
    ".netrc",
    "Library/Keychains",
)
DEFAULT_BUILTIN_TOOLS = ("Bash", "Read", "Glob", "Grep")
DEFAULT_DENIED_TOOLS = (
    "WebFetch",
    "WebSearch",
    "NotebookEdit",
    "Bash(curl *)",
    "Bash(wget *)",
    "Bash(nc *)",
    "Bash(ncat *)",
    "Bash(ssh *)",
    "Bash(scp *)",
    "Bash(rsync *)",
    "Bash(sudo *)",
    "Bash(osascript *)",
    "Bash(security *)",
    "Bash(defaults *)",
    "Bash(launchctl *)",
    "Bash(git push *)",
)
WORKBENCH_SUBCOMMANDS = (
    "artifact submit",
    "tool run",
    "evidence add",
    "evidence show",
    "finding add",
    "project status",
    "stage list",
    "scope check",
    "skill prompt",
    "skill recommend",
)

_FORBIDDEN_PATH_CHARACTERS = ('"', "\\", "\n", "\r")


class SandboxPolicyError(ValueError):
    """Raised when an agent boundary policy is invalid."""


class SandboxUnavailable(RuntimeError):
    """Raised when the required OS sandbox cannot be applied."""


def allowed_tools_for(
    cli_prefix: str,
    builtin_tools: Sequence[str] = DEFAULT_BUILTIN_TOOLS,
    extra: Sequence[str] = (),
) -> tuple[str, ...]:
    """Return the tool patterns an agent may use without interactive approval."""

    shell_patterns = [f"Bash({cli_prefix} {subcommand} *)" for subcommand in WORKBENCH_SUBCOMMANDS]
    direct_tools = [tool for tool in builtin_tools if tool != "Bash"]
    return tuple([*shell_patterns, *direct_tools, *extra])


@dataclass(frozen=True)
class SandboxPolicy:
    """Declarative boundary for one external agent run."""

    network: str = "scoped"
    sandbox: str = "required"
    cli_prefix: str = "kali-claw"
    api_hosts: tuple[str, ...] = DEFAULT_API_HOSTS
    env_allowlist: tuple[str, ...] = DEFAULT_ENV_ALLOWLIST
    auth_env: tuple[str, ...] = DEFAULT_AUTH_ENV
    denied_read_paths: tuple[str, ...] = DEFAULT_DENIED_READ_PATHS
    builtin_tools: tuple[str, ...] = DEFAULT_BUILTIN_TOOLS
    allowed_tools: tuple[str, ...] = ()
    denied_tools: tuple[str, ...] = DEFAULT_DENIED_TOOLS
    extra_write_paths: tuple[str, ...] = ()
    max_budget_usd: float | None = 5.0

    def __post_init__(self) -> None:
        if self.network not in NETWORK_MODES:
            raise SandboxPolicyError(
                f"unknown network mode: {self.network}; choose one of {', '.join(NETWORK_MODES)}"
            )
        if self.sandbox not in SANDBOX_MODES:
            raise SandboxPolicyError(
                f"unknown sandbox mode: {self.sandbox}; choose one of {', '.join(SANDBOX_MODES)}"
            )
        if not self.cli_prefix.strip():
            raise SandboxPolicyError("cli_prefix cannot be empty")
        if self.network in {"api-only", "scoped"} and not self.api_hosts:
            raise SandboxPolicyError(
                f"{self.network} network mode requires at least one allowed host"
            )
        if self.max_budget_usd is not None and self.max_budget_usd <= 0:
            raise SandboxPolicyError("max_budget_usd must be positive")
        for path in self.extra_write_paths:
            _validate_profile_path(path)


def build_policy(
    *,
    network: str = "scoped",
    sandbox: str = "required",
    cli_prefix: str | None = None,
    api_hosts: Sequence[str] = (),
    extra_write_paths: Sequence[str] = (),
    max_budget_usd: float | None = 5.0,
    extra_allowed_tools: Sequence[str] = (),
) -> SandboxPolicy:
    """Build a validated policy with the default tool surface."""

    prefix = cli_prefix or resolve_cli_prefix()
    hosts = tuple(
        dict.fromkeys(
            [*(host.strip().lower() for host in DEFAULT_API_HOSTS), *(host.strip().lower() for host in api_hosts if host.strip())]
        )
    )
    return SandboxPolicy(
        network=network,
        sandbox=sandbox,
        cli_prefix=prefix,
        api_hosts=hosts,
        allowed_tools=allowed_tools_for(prefix, DEFAULT_BUILTIN_TOOLS, extra_allowed_tools),
        extra_write_paths=tuple(extra_write_paths),
        max_budget_usd=max_budget_usd,
    )


def resolve_cli_prefix() -> str:
    """Return the command prefix an agent must use to reach the workbench."""

    if shutil.which("kali-claw"):
        return "kali-claw"
    return f"{sys.executable} -m kali_claw"


def cli_pythonpath() -> str | None:
    """Return a PYTHONPATH that keeps ``python -m kali_claw`` importable."""

    package_root = Path(__file__).resolve().parents[1]
    if (package_root / "kali_claw" / "__init__.py").is_file():
        return str(package_root)
    return None


def child_environment(
    policy: SandboxPolicy,
    parent_env: Mapping[str, str],
    *,
    proxy_port: int | None = None,
    pythonpath: str | None = None,
    scratch_dir: str | Path | None = None,
    config_dir: str | Path | None = None,
) -> dict[str, str]:
    """Build the child environment: allowlist plus explicit auth variables."""

    env: dict[str, str] = {}
    for key in policy.env_allowlist:
        value = parent_env.get(key)
        if value:
            env[key] = value
    for key in policy.auth_env:
        value = parent_env.get(key)
        if value:
            env[key] = value
    env.setdefault("PATH", "/usr/bin:/bin")
    env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
    if pythonpath:
        env["PYTHONPATH"] = pythonpath
    if scratch_dir is not None:
        for key in (
            "TMPDIR",
            "TMP",
            "TEMP",
            "CLAUDE_CODE_TMPDIR",
            "CLAUDE_TMPDIR",
            "BUN_TMPDIR",
        ):
            env[key] = str(scratch_dir)
    if config_dir is not None:
        env["CLAUDE_CONFIG_DIR"] = str(config_dir)
    if proxy_port is not None:
        proxy = f"http://127.0.0.1:{proxy_port}"
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            env[key] = proxy
        env["NO_PROXY"] = ""
        env["no_proxy"] = ""
    return env


def _validate_profile_path(path: str) -> None:
    if not path.strip():
        raise SandboxPolicyError("profile path cannot be empty")
    for character in _FORBIDDEN_PATH_CHARACTERS:
        if character in path:
            raise SandboxPolicyError(f"profile path contains an unsupported character: {path!r}")


def seatbelt_profile(
    policy: SandboxPolicy,
    *,
    project_path: str | Path,
    proxy_port: int | None = None,
    home: str | Path | None = None,
    write_paths: Sequence[str | Path] = (),
) -> str:
    """Render a macOS seatbelt profile for one agent run.

    Paths are canonicalized: seatbelt matches resolved paths, so a profile that
    uses an alias such as ``/tmp`` silently fails to match ``/private/tmp``.
    The system temporary directory is deliberately not writable: an agent run
    gets one dedicated scratch directory instead.
    """

    project = Path(os.path.realpath(project_path))
    home_dir = Path(os.path.realpath(home if home is not None else os.environ.get("HOME", "/")))
    allowed_writes = [
        project,
        *(Path(os.path.realpath(item)) for item in policy.extra_write_paths),
        *(Path(os.path.realpath(item)) for item in write_paths),
    ]
    for path in allowed_writes:
        _validate_profile_path(str(path))

    lines = [
        "(version 1)",
        "(allow default)",
        "",
        "; filesystem writes: deny everything, then allow the project and its scratch space",
        "(deny file-write*)",
    ]
    lines.extend(f'(allow file-write* (subpath "{path}"))' for path in allowed_writes)
    lines.append('(allow file-write* (subpath "/dev"))')
    lines.append("")
    lines.append("; credential stores are never readable")
    for relative in policy.denied_read_paths:
        candidate = home_dir / relative
        _validate_profile_path(str(candidate))
        lines.append(f'(deny file-read* (subpath "{candidate}"))')
    lines.append("")
    lines.append("; network")
    if policy.network == "open":
        lines.append("(allow network*)")
    else:
        lines.append("(deny network*)")
        if policy.network in {"api-only", "scoped"} and proxy_port is not None:
            lines.append(f'(allow network-outbound (remote ip "localhost:{proxy_port}"))')
    return "\n".join(lines) + "\n"


_AVAILABILITY: tuple[bool, str] | None = None
_AVAILABILITY_LOCK = threading.Lock()


def sandbox_available(*, refresh: bool = False) -> tuple[bool, str]:
    """Return ``(available, detail)`` for the OS sandbox, with a self-test."""

    global _AVAILABILITY
    with _AVAILABILITY_LOCK:
        if _AVAILABILITY is None or refresh:
            _AVAILABILITY = _probe_sandbox()
        return _AVAILABILITY


def _probe_sandbox() -> tuple[bool, str]:
    if platform.system() != "Darwin":
        return False, f"seatbelt is only available on macOS (detected {platform.system()})"
    executable = shutil.which("sandbox-exec")
    if executable is None:
        return False, "sandbox-exec was not found on PATH"
    profile = "(version 1)\n(allow default)\n(deny network*)\n"
    try:
        completed = subprocess.run(
            [executable, "-p", profile, "/usr/bin/true"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"sandbox-exec self-test failed: {exc}"
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip().splitlines()
        return False, f"sandbox-exec self-test failed: {detail[0] if detail else 'unknown error'}"
    return True, executable


def wrap_argv(
    argv: Sequence[str],
    policy: SandboxPolicy,
    *,
    project_path: str | Path,
    proxy_port: int | None = None,
    write_paths: Sequence[str | Path] = (),
) -> tuple[list[str], str]:
    """Return ``(command, sandbox_mode)`` for one agent run."""

    if policy.sandbox == "off":
        return list(argv), "disabled-by-operator"
    available, detail = sandbox_available()
    if not available:
        raise SandboxUnavailable(detail)
    profile = seatbelt_profile(
        policy, project_path=project_path, proxy_port=proxy_port, write_paths=write_paths
    )
    return [detail, "-p", profile, *argv], "seatbelt"


def redact_secrets(text: str, secrets: Iterable[str]) -> str:
    """Remove known secret values from text before it becomes evidence."""

    redacted = text
    for secret in secrets:
        if secret and len(secret) >= 8:
            redacted = redacted.replace(secret, "***REDACTED***")
    return redacted


def describe_policy(
    policy: SandboxPolicy,
    *,
    proxy_port: int | None = None,
    sandbox_mode: str | None = None,
) -> dict[str, Any]:
    """Return a JSON-serializable description of a policy for the audit trail."""

    return {
        "network": policy.network,
        "sandbox": policy.sandbox,
        "sandbox_mode": sandbox_mode,
        "cli_prefix": policy.cli_prefix,
        "api_hosts": list(policy.api_hosts),
        "proxy_port": proxy_port,
        "env_allowlist": list(policy.env_allowlist),
        "auth_env": list(policy.auth_env),
        "denied_read_paths": list(policy.denied_read_paths),
        "builtin_tools": list(policy.builtin_tools),
        "allowed_tools": list(policy.allowed_tools),
        "denied_tools": list(policy.denied_tools),
        "extra_write_paths": list(policy.extra_write_paths),
        "max_budget_usd": policy.max_budget_usd,
    }


def _normalize_host(host: str) -> str:
    return host.strip().lower().strip("[]").rstrip(".")


class EgressProxy:
    """Loopback HTTP proxy that only reaches an explicit host allowlist.

    CONNECT requests are tunnelled and plain HTTP requests are forwarded, both
    behind the same decision. Anything else is refused and recorded.
    """

    def __init__(
        self,
        allowed_hosts: Sequence[str],
        *,
        scope_entries: Sequence[str] = (),
        connect_timeout: float = 10.0,
    ) -> None:
        self.allowed_hosts = tuple(
            dict.fromkeys(_normalize_host(host) for host in allowed_hosts if host.strip())
        )
        if not self.allowed_hosts:
            raise SandboxPolicyError("an egress proxy requires at least one allowed host")
        self.scope_entries = tuple(entry.strip() for entry in scope_entries if entry.strip())
        self.connect_timeout = connect_timeout
        self.port: int | None = None
        self._records: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._server: socketserver.ThreadingTCPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> int:
        if self._server is not None and self.port is not None:
            return self.port

        proxy = self

        class Handler(socketserver.StreamRequestHandler):
            timeout = 30

            def handle(self) -> None:  # pragma: no cover - exercised through tests
                proxy._handle(self)

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._server = Server(("127.0.0.1", 0), Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever, name="kali-claw-egress", daemon=True
        )
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        self.port = None

    def records(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(record) for record in self._records]

    def denied(self) -> list[dict[str, Any]]:
        return [record for record in self.records() if record["decision"] != "allowed"]

    def decide(self, host: str) -> tuple[bool, str]:
        """Return ``(allowed, reason)`` for one CONNECT target host."""

        candidate = _normalize_host(host)
        for entry in self.allowed_hosts:
            if entry.startswith("."):
                if candidate.endswith(entry):
                    return True, "model api host"
            elif candidate == entry:
                return True, "model api host"
        if self.scope_entries:
            if is_target_in_scope(candidate, self.scope_entries):
                return True, "authorized scope"
            return False, "host is outside the authorized scope"
        return False, "host is not in the api allowlist"

    def is_allowed(self, host: str) -> bool:
        return self.decide(host)[0]

    def _record(
        self,
        method: str,
        host: str,
        port: int | None,
        decision: str,
        detail: str | None = None,
    ) -> None:
        with self._lock:
            self._records.append(
                {
                    "at": datetime.now(timezone.utc)
                    .isoformat(timespec="seconds")
                    .replace("+00:00", "Z"),
                    "method": method,
                    "host": host,
                    "port": port,
                    "decision": decision,
                    "detail": detail,
                }
            )

    def _handle(self, handler: socketserver.StreamRequestHandler) -> None:
        request_line = handler.rfile.readline(65536)
        if not request_line:
            return
        parts = request_line.decode("latin-1").strip().split()
        if len(parts) < 2:
            return
        method, target = parts[0].upper(), parts[1]
        headers: list[bytes] = []
        while True:
            header = handler.rfile.readline(65536)
            if not header or header in (b"\r\n", b"\n"):
                break
            headers.append(header)

        if method == "CONNECT":
            self._handle_connect(handler, target)
            return
        self._handle_plain(handler, method, target, headers)

    def _handle_connect(self, handler: socketserver.StreamRequestHandler, target: str) -> None:
        host, _, port_text = target.rpartition(":")
        try:
            port = int(port_text) if port_text else 443
        except ValueError:
            port = 443
        host = _normalize_host(host)
        allowed, reason = self.decide(host)
        if not allowed:
            self._record("CONNECT", host, port, "denied", reason)
            self._respond(handler, "403 Forbidden")
            return

        try:
            upstream = socket.create_connection((host, port), timeout=self.connect_timeout)
        except OSError as exc:
            self._record("CONNECT", host, port, "error", str(exc))
            self._respond(handler, "502 Bad Gateway")
            return

        self._record("CONNECT", host, port, "allowed", reason)
        try:
            handler.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            handler.wfile.flush()
            self._tunnel(handler.connection, upstream)
        finally:
            upstream.close()

    def _handle_plain(
        self,
        handler: socketserver.StreamRequestHandler,
        method: str,
        target: str,
        headers: list[bytes],
    ) -> None:
        """Forward one plain HTTP request after the same allowlist decision."""

        parsed = urlsplit(target)
        if not parsed.hostname or parsed.scheme not in {"http", "https"}:
            self._record(method, target, None, "denied", "only absolute http URIs are supported")
            self._respond(handler, "400 Bad Request")
            return
        host = _normalize_host(parsed.hostname)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if parsed.scheme == "https":
            self._record(method, host, port, "denied", "https requests must use CONNECT")
            self._respond(handler, "400 Bad Request")
            return
        lowered = [line.lower() for line in headers]
        if any(line.startswith(b"transfer-encoding:") for line in lowered):
            self._record(method, host, port, "denied", "chunked request bodies are not supported")
            self._respond(handler, "501 Not Implemented")
            return
        length = 0
        for line in lowered:
            if line.startswith(b"content-length:"):
                try:
                    length = int(line.split(b":", 1)[1].strip())
                except ValueError:
                    length = -1
                break
        if length < 0:
            self._record(method, host, port, "denied", "invalid content-length header")
            self._respond(handler, "400 Bad Request")
            return
        body = b""
        if length:
            body = handler.rfile.read(length)
            if len(body) != length:
                self._record(method, host, port, "denied", "incomplete request body")
                self._respond(handler, "400 Bad Request")
                return

        allowed, reason = self.decide(host)
        if not allowed:
            self._record(method, host, port, "denied", reason)
            self._respond(handler, "403 Forbidden")
            return

        try:
            upstream = socket.create_connection((host, port), timeout=self.connect_timeout)
        except OSError as exc:
            self._record(method, host, port, "error", str(exc))
            self._respond(handler, "502 Bad Gateway")
            return

        self._record(method, host, port, "allowed", reason)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        forwarded = [
            line
            for line in headers
            if not line.lower().startswith((b"connection:", b"proxy-connection:"))
        ]
        forwarded.append(b"Connection: close\r\n")
        try:
            upstream.sendall(
                f"{method} {path} HTTP/1.1\r\n".encode("latin-1")
                + b"".join(forwarded)
                + b"\r\n"
                + body
            )
            while True:
                chunk = upstream.recv(65536)
                if not chunk:
                    break
                handler.wfile.write(chunk)
            handler.wfile.flush()
        except OSError as exc:
            self._record(method, host, port, "error", str(exc))
        finally:
            upstream.close()

    @staticmethod
    def _respond(handler: socketserver.StreamRequestHandler, status: str) -> None:
        try:
            handler.wfile.write(
                f"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode("latin-1")
            )
            handler.wfile.flush()
        except OSError:
            return

    @staticmethod
    def _tunnel(client: socket.socket, upstream: socket.socket) -> None:
        sockets = [client, upstream]
        while True:
            readable, _, errored = select.select(sockets, [], sockets, 30)
            if errored or not readable:
                return
            for source in readable:
                destination = upstream if source is client else client
                try:
                    chunk = source.recv(65536)
                except OSError:
                    return
                if not chunk:
                    return
                try:
                    destination.sendall(chunk)
                except OSError:
                    return
