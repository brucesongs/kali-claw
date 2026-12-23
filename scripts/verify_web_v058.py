#!/usr/bin/env python3
"""Authorization lifecycle acceptance checks for kali-claw v0.5.11-alpha."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from kali_claw.cli import run_cli
from kali_claw.project import init_project, load_project
from kali_claw.state import authorization_state, build_status


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
EXPECTED_PACKAGE_VERSION = "0.5.11a1"
EXPECTED_DISPLAY_VERSION = "v0.5.11-alpha"


@dataclass(frozen=True)
class CheckResult:
    name: str
    passed: bool
    detail: str


def _check(name: str, passed: bool, detail: str) -> CheckResult:
    return CheckResult(name=name, passed=passed, detail=detail)


def _active_window() -> tuple[str, str]:
    from tests.authorization_windows import active_authorization_window

    return active_authorization_window()


def _not_started_window() -> tuple[str, str]:
    from tests.authorization_windows import not_started_authorization_window

    return not_started_authorization_window()


def _expired_window() -> tuple[str, str]:
    from tests.authorization_windows import expired_authorization_window

    return expired_authorization_window()


def _init_project(
    root: Path,
    name: str,
    start_time: str,
    end_time: str,
    mode: str = "external",
) -> Path:
    authorization = root / "authorization.txt"
    authorization.write_text("signed authorization\n", encoding="utf-8")
    return init_project(
        name=name,
        client="Client",
        output=str(root / name.lower().replace(" ", "-")),
        target_type="web",
        scope_values=["example.com"],
        scope_file=None,
        authorization_file=str(authorization),
        authorization_mode=mode,
        start_time=start_time,
        end_time=end_time,
        emergency_contact="Duty desk",
        prohibited_actions=[],
    )


def _run_checks() -> list[CheckResult]:
    checks: list[CheckResult] = []

    environment = {"PYTHONPATH": str(ROOT / "src")}
    completed = subprocess.run(
        [sys.executable, "-m", "kali_claw", "--version"],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    checks.append(
        _check(
            "package version",
            completed.returncode == 0
            and f"kali-claw {EXPECTED_PACKAGE_VERSION}" in completed.stdout,
            completed.stdout.strip() or completed.stderr.strip(),
        )
    )

    web_source = (ROOT / "src" / "kali_claw" / "web.py").read_text(encoding="utf-8")
    checks.append(
        _check(
            "web display version",
            f'WEB_VERSION_TARGET = "{EXPECTED_DISPLAY_VERSION}"' in web_source,
            f"expected={EXPECTED_DISPLAY_VERSION}",
        )
    )

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)

        start_time, end_time = _active_window()
        active = _init_project(root, "Active", start_time, end_time)
        status, reason = authorization_state(load_project(active), active)
        checks.append(_check("active authorization", status == "valid", str(reason)))

        start_time, end_time = _not_started_window()
        not_started = _init_project(root, "Not Started", start_time, end_time)
        status, reason = authorization_state(load_project(not_started), not_started)
        checks.append(
            _check(
                "not-yet-valid authorization",
                status == "not-yet-valid" and "not started" in str(reason),
                f"status={status}; reason={reason}",
            )
        )

        start_time, end_time = _expired_window()
        expired = _init_project(root, "Expired", start_time, end_time)
        status, reason = authorization_state(load_project(expired), expired)
        checks.append(
            _check(
                "expired authorization",
                status == "expired" and "ended" in str(reason),
                f"status={status}; reason={reason}",
            )
        )

        start_time, end_time = _active_window()
        mode_project = _init_project(root, "Mode", start_time, end_time, mode="ctf")
        document = load_project(mode_project)
        snapshot = build_status(mode_project)
        checks.append(
            _check(
                "authorization mode persistence",
                document["authorization"]["mode"] == "ctf"
                and snapshot.authorization_mode == "ctf",
                f"document={document['authorization'].get('mode')}; snapshot={snapshot.authorization_mode}",
            )
        )

        external = _init_project(root, "External", start_time, end_time)
        external_document = load_project(external)
        checks.append(
            _check(
                "external mode default",
                external_document["authorization"]["mode"] == "external",
                f"mode={external_document['authorization'].get('mode')}",
            )
        )

        web_local = _init_project(root, "Web Local", start_time, end_time, mode="web-local")
        web_local_document = load_project(web_local)
        checks.append(
            _check(
                "web-local mode persistence",
                web_local_document["authorization"]["mode"] == "web-local",
                f"mode={web_local_document['authorization'].get('mode')}",
            )
        )

        profile = _init_project(root, "Profile", start_time, end_time, mode="profile")
        profile_document = load_project(profile)
        checks.append(
            _check(
                "profile mode persistence",
                profile_document["authorization"]["mode"] == "profile",
                f"mode={profile_document['authorization'].get('mode')}",
            )
        )

        previous_cwd = Path.cwd()
        os.chdir(root)
        try:
            for name in ("CTF One", "CTF Two"):
                code = run_cli(
                    [
                        "project",
                        "init",
                        "--name",
                        name,
                        "--client",
                        "CTF",
                        "--output",
                        name.lower().replace(" ", "-"),
                        "--target-type",
                        "web",
                        "--scope",
                        "example.com",
                        "--ctf",
                    ]
                )
                checks.append(
                    _check(f"CTF project {name}", code == 0, f"exit={code}")
                )
            ctf_documents = [
                load_project(root / name.lower().replace(" ", "-"))
                for name in ("ctf-one", "ctf-two")
            ]
            ctf_paths = [
                Path(document["authorization"]["document"]) for document in ctf_documents
            ]
            checks.append(
                _check(
                    "unique CTF authorization files",
                    ctf_paths[0] != ctf_paths[1]
                    and all(path.is_file() for path in ctf_paths)
                    and all(path.stat().st_mode & 0o777 == 0o600 for path in ctf_paths),
                    f"paths={ctf_paths}",
                )
            )

            for name in ("Lab One", "Lab Two"):
                code = run_cli(
                    [
                        "project",
                        "init",
                        "--name",
                        name,
                        "--client",
                        "Lab",
                        "--output",
                        name.lower().replace(" ", "-"),
                        "--target-type",
                        "web",
                        "--scope",
                        "example.com",
                        "--lab",
                    ]
                )
                checks.append(
                    _check(f"Lab project {name}", code == 0, f"exit={code}")
                )
            lab_documents = [
                load_project(root / name.lower().replace(" ", "-"))
                for name in ("lab-one", "lab-two")
            ]
            lab_paths = [
                Path(document["authorization"]["document"]) for document in lab_documents
            ]
            checks.append(
                _check(
                    "unique Lab authorization files",
                    lab_paths[0] != lab_paths[1]
                    and all(path.is_file() for path in lab_paths)
                    and all(path.stat().st_mode & 0o777 == 0o600 for path in lab_paths),
                    f"paths={lab_paths}",
                )
            )
        finally:
            os.chdir(previous_cwd)

    return checks


def main() -> int:
    results = _run_checks()
    for result in results:
        print(f"[{'PASS' if result.passed else 'FAIL'}] {result.name}: {result.detail}")
    passed = sum(result.passed for result in results)
    total = len(results)
    print(f"Checks: {passed}/{total} passed")
    print(
        "Web v0.5.11-alpha authorization lifecycle acceptance: "
        + ("PASS" if passed == total else "FAIL")
    )
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
