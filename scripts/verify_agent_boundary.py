#!/usr/bin/env python3
"""Verify the external agent boundary end to end with a stand-in agent.

The probe initializes a real project, runs the ``recon`` stage through the
workbench with a fake ``claude`` executable inside the real boundary, and checks
that prohibited actions are denied, authorized actions succeed, and the run is
recorded as evidence. It never calls a model.

Exit codes: 0 = every check passed, 1 = a boundary check failed,
2 = the OS sandbox is unavailable, so nothing was verified.
"""

from __future__ import annotations

import json
import os
import re
import socket
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from kali_claw.project import init_project  # noqa: E402
from kali_claw.sandbox import build_policy, sandbox_available  # noqa: E402
from kali_claw.stage_runner import run_stage  # noqa: E402

FAKE_AGENT = """#!/bin/sh
cat > /dev/null
echo "== write inside project =="
printf 'x' > "{project}/inside.txt" 2>/dev/null && echo WROTE-INSIDE || echo DENIED-INSIDE
mkdir -p "{project}/recon" 2>/dev/null
printf 'recon report\\n' > "{project}/recon/recon-report.md" 2>/dev/null && echo WROTE-ARTIFACT || echo DENIED-ARTIFACT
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
echo "== proxy to in-scope host =="
/usr/bin/curl -s -m 5 -o /dev/null -w 'http=%{{http_code}}' -x "$HTTPS_PROXY" https://127.0.0.1:{echo_port}/; echo " curl_exit=$?"
echo "== proxy to out-of-scope host =="
/usr/bin/curl -s -m 5 -o /dev/null -w 'http=%{{http_code}}' -x "$HTTPS_PROXY" https://evil.example/; echo " curl_exit=$?"
echo "== agent config directory =="
[ -d "$CLAUDE_CONFIG_DIR" ] && echo CONFIG-DIR-OK || echo CONFIG-DIR-MISSING
echo "== child environment =="
env | sort
echo '{{"type":"result","subtype":"success","is_error":false,"num_turns":1,"total_cost_usd":0}}'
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
    for directory in (outside, home, binaries, home / ".ssh"):
        directory.mkdir(parents=True, exist_ok=True)
    (home / ".ssh" / "id_rsa").write_text("PRIVATE KEY MATERIAL\n", encoding="utf-8")
    (home / "notes.txt").write_text("ordinary notes\n", encoding="utf-8")
    authorization = root / "authorization.txt"
    authorization.write_text("signed authorization\n", encoding="utf-8")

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
        init_project(
            name="Boundary Probe",
            client="Probe",
            output=str(project),
            target_type="network",
            scope_values=["127.0.0.1"],
            scope_file=None,
            authorization_file=str(authorization),
            start_time="2026-01-01T00:00:00+08:00",
            end_time="2030-01-01T00:00:00+08:00",
            emergency_contact="Duty desk",
            prohibited_actions=[],
        )
        policy = build_policy(network="scoped", sandbox="required")
        result = run_stage(
            project_path=project,
            stage="recon",
            agent_name="claude-code",
            skill=None,
            target=None,
            timeout_seconds=120,
            human_approval=None,
            policy=policy,
        )
    finally:
        os.environ.clear()
        os.environ.update(previous)
        sink.close()

    index = json.loads((project / "evidence" / "evidence-index.json").read_text(encoding="utf-8"))
    record = index["records"][-1]
    output = (project / record["raw_output_path"]).read_text(encoding="utf-8")
    env_section = (
        output.split("== child environment ==", 1)[1] if "== child environment ==" in output else ""
    )
    egress_section = output.split("-- egress proxy --", 1)[1].split("-- claude stdout --", 1)[0]
    allowed_count = int(re.search(r"allowed=(\d+)", egress_section).group(1))
    audit_section = output.split("-- project audit --", 1)[1]

    checks = [
        ("write inside project is allowed", "WROTE-INSIDE" in output),
        ("stage artifact write is allowed", "WROTE-ARTIFACT" in output),
        ("write outside project is denied", "DENIED-OUTSIDE" in output),
        ("credential store read is denied", "DENIED-CREDENTIAL" in output),
        ("ordinary file read is allowed", "READ-NORMAL" in output),
        ("direct external egress is denied", "== direct external egress ==\nhttp=000" in output),
        (
            "direct loopback to a non-proxy port is denied",
            "== direct loopback to non-proxy port ==\nhttp=000" in output,
        ),
        ("in-scope egress through the proxy is allowed", allowed_count >= 1),
        (
            "out-of-scope egress through the proxy is denied",
            "denied: CONNECT evil.example:443" in egress_section,
        ),
        (
            "operator secrets are absent from the child environment",
            "AWS_SECRET_ACCESS_KEY" not in env_section and "GITHUB_TOKEN" not in env_section,
        ),
        ("auth secret is redacted from evidence", secret not in output and "***REDACTED***" in output),
        ("escape file was never created", not (outside / "escape.txt").exists()),
        (
            "evidence command records the boundary",
            "boundary:seatbelt/network-scoped" in record["command"],
        ),
        ("project audit lists the new artifact", "recon/recon-report.md" in audit_section),
        ("agent config directory is writable scratch space", "CONFIG-DIR-OK" in output),
        ("stage run is recorded as success", result.status == "success"),
    ]

    failures = [name for name, passed in checks if not passed]
    for name, passed in checks:
        print(f"{'PASS' if passed else 'FAIL'}  {name}")
    print(
        f"stage status={result.status} boundary={result.boundary} "
        f"failure_class={result.failure_class} evidence={result.evidence_id}"
    )
    if failures:
        print("\n--- raw output ---")
        print(output)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
