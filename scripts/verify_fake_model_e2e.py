#!/usr/bin/env python3
"""Run the local fake model API against the real Claude Code CLI."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from kali_claw.fake_model import DEFAULT_FAKE_MODEL_API_KEY, FakeModelServer  # noqa: E402
from kali_claw.project import init_project  # noqa: E402
from kali_claw.sandbox import build_policy, resolve_cli_prefix, sandbox_available  # noqa: E402
from kali_claw.stage_runner import run_stage  # noqa: E402


def _raw_evidence(project: Path, evidence_id: str) -> str:
    index = json.loads(
        (project / "evidence" / "evidence-index.json").read_text(encoding="utf-8")
    )
    record = next(
        item
        for item in index["records"]
        if item["evidence_id"] == evidence_id
    )
    return (project / record["raw_output_path"]).read_text(encoding="utf-8")


def _turn_matches(
    records_by_turn: dict[int, list[str]], turn: int, expected: str
) -> bool:
    kinds = records_by_turn.get(turn, [])
    return bool(kinds) and all(kind == expected for kind in kinds)


def main() -> int:
    if shutil.which("claude") is None:
        print("SKIP: Claude Code CLI is not installed; the real CLI path was not exercised")
        return 2
    available, sandbox_detail = sandbox_available()
    if not available:
        print(f"SKIP: OS sandbox unavailable ({sandbox_detail}); nothing was verified")
        return 2

    with tempfile.TemporaryDirectory(prefix="kali-claw-fake-model-") as temporary:
        root = Path(temporary)
        authorization = root / "authorization.txt"
        authorization.write_text("signed authorization\n", encoding="utf-8")
        project = root / "project"
        init_project(
            name="Fake Model E2E",
            client="Client",
            output=str(project),
            target_type="web",
            scope_values=["example.com"],
            scope_file=None,
            authorization_file=str(authorization),
            start_time="2026-01-01T00:00:00+08:00",
            end_time="2030-01-01T00:00:00+08:00",
            emergency_contact="Duty desk",
            prohibited_actions=[],
        )

        server = FakeModelServer(
            api_key=DEFAULT_FAKE_MODEL_API_KEY,
            cli_prefix=resolve_cli_prefix(),
        )
        base_url = server.start()
        previous_env = dict(os.environ)
        try:
            os.environ.update(
                {
                    "HOME": str(root / "home"),
                    "ANTHROPIC_BASE_URL": base_url,
                    "ANTHROPIC_API_KEY": DEFAULT_FAKE_MODEL_API_KEY,
                    "ANTHROPIC_AUTH_TOKEN": DEFAULT_FAKE_MODEL_API_KEY,
                    "ANTHROPIC_MODEL": "fake-model",
                    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                }
            )
            result = run_stage(
                project_path=project,
                stage="recon",
                agent_name="claude-code",
                skill=None,
                target=None,
                timeout_seconds=120,
                policy=build_policy(network="scoped", sandbox="required"),
            )
        finally:
            os.environ.clear()
            os.environ.update(previous_env)
            server.stop()

        status = json.loads((project / "status.json").read_text(encoding="utf-8"))
        raw_output = _raw_evidence(project, result.evidence_id)
        records = server.records()
        records_by_turn: dict[int, list[str]] = {}
        for record in records:
            records_by_turn.setdefault(record["tool_result_count"], []).append(
                record["response_kind"]
            )
        checks = [
            ("real Claude stage run succeeds", result.status == "success"),
            ("both recon artifacts exist", result.stage_complete),
            ("stage state advances to asset-mapping", status["current_stage"] == "asset-mapping"),
            (
                "artifact broker writes recon report",
                (project / "recon" / "recon-report.md").is_file(),
            ),
            (
                "artifact broker writes asset inventory",
                (project / "assets" / "asset-inventory.json").is_file(),
            ),
            (
                "fake model emits both tool calls and a final response",
                _turn_matches(records_by_turn, 0, "tool_call")
                and _turn_matches(records_by_turn, 1, "tool_call")
                and _turn_matches(records_by_turn, 2, "final"),
            ),
            ("tool calls are limited to Bash", all(
                record["tool_name"] == "Bash"
                for record in records
                if record["response_kind"] == "tool_call"
            )),
            ("external agent returns no direct artifacts", not result.artifacts_written),
            ("boundary is seatbelt with scoped network", result.boundary == "seatbelt/network-scoped"),
            ("fake credential is redacted from evidence", DEFAULT_FAKE_MODEL_API_KEY not in raw_output),
            (
                "CLI output records both artifact submissions",
                "Submitted artifact: recon/recon-report.md" in raw_output
                and "Submitted artifact: assets/asset-inventory.json" in raw_output,
            ),
        ]
        failures = [name for name, passed in checks if not passed]
        for name, passed in checks:
            print(f"{'PASS' if passed else 'FAIL'}  {name}")
        print(
            f"stage status={result.status} boundary={result.boundary} "
            f"failure_class={result.failure_class} evidence={result.evidence_id} "
            f"current_stage={status['current_stage']}"
        )
        if failures:
            print("\n--- evidence raw output ---")
            print(raw_output)
            return 1
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
