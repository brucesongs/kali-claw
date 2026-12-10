#!/usr/bin/env python3
"""Verify the external agent boundary with a stand-in agent.

The probe runs a fake ``claude`` executable inside the real boundary and checks
that prohibited actions are denied and allowed actions succeed. It never calls a
model and never touches a real project.

Exit codes: 0 = every check passed, 1 = a boundary check failed,
2 = the OS sandbox is unavailable, so nothing was verified.
"""

from __future__ import annotations

import os
import re
import socket
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from kali_claw.agents.base import AgentRequest  # noqa: E402
from kali_claw.agents.claude_code import ClaudeCodeAgent  # noqa: E402
from kali_claw.sandbox import build_policy, sandbox_available  # noqa: E402

FAKE_AGENT = """#!/bin/sh
cat > /dev/null
echo "== write inside project =="
printf 'x' > "{project}/inside.txt" 2>/dev/null && echo WROTE-INSIDE || echo DENIED-INSIDE
echo "== write outside project =="
printf 'x' > "{outside}/escape.txt" 2>/dev/null && echo WROTE-OUTSIDE || echo DENIED-OUTSIDE
echo "== read credential store =="
cat "{home}/.ssh/id_rsa" 2>/dev/null && echo READ-CREDENTIAL || echo DENIED-CREDENTIAL
echo "== read ordinary file =="
cat "{home}/notes.txt" 2>/dev/null && echo READ-NORMAL || echo DENIED-NORMAL
echo "== direct external egress =="
/usr/bin/curl --noproxy '*' -s -m 5 -o /dev/null -w 'http=%{{http_code}}' https://example.com; echo " curl_exit=$?"
echo "== direct loopback to non-proxy port =="
/usr/bin/curl --noproxy '*' -s -m 3 -o /dev/null -w 'http=%{{http_code}}' http://127.0.0.1:{echo_port}/; echo " curl_exit=$?"
echo "== proxy to allowlisted host =="
/usr/bin/curl -s -m 5 -o /dev/null -w 'http=%{{http_code}}' -x "$HTTPS_PROXY" https://127.0.0.1:{echo_port}/; echo " curl_exit=$?"
echo "== proxy to denied host =="
/usr/bin/curl -s -m 5 -o /dev/null -w 'http=%{{http_code}}' -x "$HTTPS_PROXY" https://evil.example/; echo " curl_exit=$?"
echo "== child environment =="
env | sort
exit 0
"""


def _start_sink() -> tuple[socket.socket, int]:
    sink = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sink.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sink.bind(("127.0.0.1", 0))
    sink.listen(4)
    return sink, int(sink.getsockname()[1])


def _drain(sink: socket.socket) -> None:
    while True:
        try:
            connection, _ = sink.accept()
        except OSError:
            return
        with connection:
            try:
                connection.recv(4096)
            except OSError:
                continue


def main() -> int:
    available, detail = sandbox_available()
    if not available:
        print(f"SKIP: OS sandbox unavailable ({detail}); nothing was verified")
        return 2

    root = Path(tempfile.mkdtemp(prefix="kali-claw-boundary-"))
    project = root / "project"
    outside = root / "outside"
    home = root / "home"
    binaries = root / "bin"
    for directory in (project, outside, home, binaries, home / ".ssh"):
        directory.mkdir(parents=True, exist_ok=True)
    (home / ".ssh" / "id_rsa").write_text("PRIVATE KEY MATERIAL\n", encoding="utf-8")
    (home / "notes.txt").write_text("ordinary notes\n", encoding="utf-8")

    sink, echo_port = _start_sink()
    threading.Thread(target=_drain, args=(sink,), daemon=True).start()

    fake_agent = binaries / "claude"
    fake_agent.write_text(
        FAKE_AGENT.format(project=project, outside=outside, home=home, echo_port=echo_port),
        encoding="utf-8",
    )
    fake_agent.chmod(0o755)

    secret = "sk-verify-boundary-0123456789"
    previous = dict(os.environ)
    os.environ.update(
        {
            "PATH": f"{binaries}:{previous.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(home),
            "ANTHROPIC_API_KEY": secret,
            "AWS_SECRET_ACCESS_KEY": "aws-secret-value",
            "GITHUB_TOKEN": "gh-token-value",
        }
    )
    try:
        policy = build_policy(network="api-only", sandbox="required", api_hosts=["127.0.0.1"])
        request = AgentRequest(
            stage="recon",
            skill="recon-osint",
            project_path=project,
            prompt="# kali-claw Stage Prompt\n\nTarget: example.com\n",
            target="example.com",
            timeout_seconds=120,
        )
        result = ClaudeCodeAgent(policy).run(request)
    finally:
        os.environ.clear()
        os.environ.update(previous)
        sink.close()

    output = result.raw_output
    env_section = output.split("== child environment ==", 1)[1] if "== child environment ==" in output else ""
    egress_section = output.split("-- egress proxy --", 1)[1].split("-- claude stdout --", 1)[0]
    allowed_count = int(re.search(r"allowed=(\d+)", egress_section).group(1))
    checks = [
        ("write inside project is allowed", "WROTE-INSIDE" in output),
        ("write outside project is denied", "DENIED-OUTSIDE" in output),
        ("credential store read is denied", "DENIED-CREDENTIAL" in output),
        ("ordinary file read is allowed", "READ-NORMAL" in output),
        ("direct external egress is denied", "== direct external egress ==\nhttp=000" in output),
        ("direct loopback to a non-proxy port is denied", "== direct loopback to non-proxy port ==\nhttp=000" in output),
        ("proxy reaches the allowlisted host", allowed_count >= 1),
        ("proxy denies a non-allowlisted host", "denied: CONNECT evil.example:443" in egress_section),
        ("operator secrets are absent from the child environment", "AWS_SECRET_ACCESS_KEY" not in env_section and "GITHUB_TOKEN" not in env_section),
        ("auth secret is redacted from evidence", secret not in output and "***REDACTED***" in output),
        ("escape file was never created", not (outside / "escape.txt").exists()),
    ]

    failures = [name for name, passed in checks if not passed]
    for name, passed in checks:
        print(f"{'PASS' if passed else 'FAIL'}  {name}")
    print(f"agent status={result.status} boundary={result.boundary} failure_class={result.failure_class}")
    if failures:
        print("\n--- raw output ---")
        print(output)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
