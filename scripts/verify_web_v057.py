#!/usr/bin/env python3
"""Static acceptance checks for the v0.5.11-alpha humanized Web UI."""

from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
HTML_PATH = ROOT / "src" / "kali_claw" / "web_static" / "index.html"
APP_PATH = ROOT / "src" / "kali_claw" / "web_static" / "app.js"
CSS_PATH = ROOT / "src" / "kali_claw" / "web_static" / "styles.css"
I18N_PATH = ROOT / "src" / "kali_claw" / "web_static" / "i18n.js"


@dataclass(frozen=True)
class CheckResult:
    name: str
    passed: bool
    detail: str


def _check(name: str, condition: bool, detail: str) -> CheckResult:
    return CheckResult(name=name, passed=condition, detail=detail)


def _run_checks() -> list[CheckResult]:
    html = HTML_PATH.read_text(encoding="utf-8") if HTML_PATH.is_file() else ""
    app = APP_PATH.read_text(encoding="utf-8") if APP_PATH.is_file() else ""
    css = CSS_PATH.read_text(encoding="utf-8") if CSS_PATH.is_file() else ""
    i18n = I18N_PATH.read_text(encoding="utf-8") if I18N_PATH.is_file() else ""

    checks = [
        _check("HTML is present", bool(html), f"size={len(html)}"),
        _check("app.js is present", bool(app), f"size={len(app)}"),
        _check("styles.css is present", bool(css), f"size={len(css)}"),
        _check("i18n.js is present", bool(i18n), f"size={len(i18n)}"),
        _check(
            "sidebar navigation is grouped",
            'class="app-nav"' in html
            and 'class="nav-group"' in html
            and 'class="nav-group-title"' in html,
            "sidebar and nav groups exist",
        ),
        _check(
            "authorization document textarea is removed",
            'name="authorization_content"' not in html
            and "s.authorization-document-content" not in html
            and "s.paste-the-signed-authorization-document-text" not in html,
            "authorization content is not requested in the UI",
        ),
        _check(
            "local authorization record is generated",
            "const authorizationContent" in app
            and '"Local authorization record"' in app
            and "authorization_content: authorizationContent" in app,
            "the frontend generates a local authorization record",
        ),
        _check(
            "security palette uses green and supporting colors",
            "--accent: #34d399" in css
            and "--info: #38bdf8" in css
            and "--warning: #fbbf24" in css,
            "green, blue, and amber accents are defined",
        ),
        _check(
            "sidebar layout is active",
            "grid-template-columns: 286px minmax(0, 1fr)" in css
            and "flex-direction: column" in css,
            "desktop layout uses a sidebar",
        ),
        _check(
            "bilingual navigation labels exist",
            all(
                key in i18n
                for key in (
                    "s.nav-overview",
                    "s.nav-scope",
                    "s.nav-assets",
                    "s.nav-evidence",
                    "s.nav-report",
                    "s.nav-execution",
                )
            ),
            "navigation group keys exist in both dictionaries",
        ),
        _check(
            "browser storage is not used",
            "localStorage" not in app and "sessionStorage" not in app,
            "no browser storage APIs are present",
        ),
    ]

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
            "package version is 0.5.11a1",
            completed.returncode == 0 and "kali-claw 0.5.11a1" in completed.stdout,
            completed.stdout.strip() or completed.stderr.strip(),
        )
    )
    return checks


def main() -> int:
    results = _run_checks()
    for result in results:
        print(f"[{'PASS' if result.passed else 'FAIL'}] {result.name}: {result.detail}")
    passed = sum(result.passed for result in results)
    total = len(results)
    print(f"Checks: {passed}/{total} passed")
    print("Web v0.5.11-alpha humanized UI acceptance: " + ("PASS" if passed == total else "FAIL"))
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
