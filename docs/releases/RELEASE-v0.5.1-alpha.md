# kali-claw v0.5.1-alpha Release Note

> Date: 2026-12-13  
> Package version: `0.5.1a1`  
> Status: alpha, local Web UI workbench  
> Primary user: one authorized penetration testing engineer on one local machine

## 1. Overview

v0.5.1-alpha adds a browser-based local workbench on top of the v0.5.0-alpha CLI domain model. The Web UI exposes the existing authorized project, ten-stage workflow, artifact broker, append-only evidence store, evidence-bound findings, and report generation through a single local interface.

This release does not replace the CLI, does not introduce a second agent runtime, and does not relax authorization, scope, sandbox, or human-approval controls.

## 2. Released workflow

### Local Web server

- New `kali-claw web serve` command.
- Default bind to `127.0.0.1`.
- Configurable local port.
- 12-hour local session and CSRF protection.
- 4 MiB JSON request limit, 10,000-directory workspace scan limit, and 4 active agent-job limit.
- Explicit workspace root for project discovery.
- `/healthz` endpoint returning status and loopback state.
- Static browser UI served from the package.
- No new Python runtime dependency.

### Browser pages

- Dashboard
- Project Overview
- Stage Board
- Scope
- Evidence
- Artifact
- Finding
- Report
- Agent Run

### Local JSON API

- Session and CSRF token
- Project list, creation, summary, and status
- Stage board and artifact requirements
- Scope check
- Agent list and asynchronous stage jobs
- Artifact submission
- Evidence listing
- Finding creation
- Report generation

### Domain reuse

- Web writes go through the existing service layer.
- Artifact submission continues to use the artifact broker.
- Evidence remains append-only and hash-bound.
- Findings remain evidence-bound.
- High-risk stages continue to require human approval.
- External agent execution continues to use the existing adapter and boundary policy.

## 3. Documentation

- [QUICKSTART-v0.5.1-alpha.md](../QUICKSTART-v0.5.1-alpha.md)
- [USER-GUIDE-v0.5.1-alpha.md](../USER-GUIDE-v0.5.1-alpha.md)
- [WEB-UI-STATUS.md](../product/WEB-UI-STATUS.md)
- Updated [README](../../README.md)
- Updated [CHANGELOG](../../CHANGELOG.md)
- Updated [product documentation index](../product/README.md)
- Updated [release index](README.md)

## 4. Acceptance

### Version

```bash
PYTHONPATH=src python3 -m kali_claw --version
```

Expected:

```text
kali-claw 0.5.1a1
```

### Unit and integration tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

All tests must pass. Skipped tests must be reported as skipped, not as passed.

Observed:

```text
Ran 179 tests
OK (skipped=13)
```

### Web UI smoke

```bash
PYTHONPATH=src python3 -m kali_claw web serve --help
```

A complete implementation must additionally pass:

1. Loopback bind.
2. `/healthz`.
3. `/api/session` and CSRF token.
4. Dashboard render.
5. Scope accept and reject.
6. Stage board with all ten stages.
7. Artifact submission with evidence binding.
8. Evidence hash display.
9. Invalid finding rejection.
10. Missing high-risk approval rejection.
11. Report generation.
12. Non-loopback bind rejection.
13. Missing or invalid CSRF token rejection.
14. Oversized or non-JSON request body rejection.
15. No service-layer bypass.
16. No false-positive result for unavailable boundaries.

The authoritative acceptance list is [WEB-UI-STATUS.md](../product/WEB-UI-STATUS.md).

Observed Web UI acceptance:

```bash
python3 scripts/verify_web_ui.py
```

```text
Checks: 24/24 passed
Web UI acceptance: PASS
```

JavaScript syntax checks passed for `app.js` and `markdown.js`. The wheel `kali_claw-0.5.1a1-py3-none-any.whl` was built, installed in a clean venv, and served the local Web UI with its packaged static assets.

Wheel SHA-256:

```text
32349a8bb4ab23d1b13089ab18e7055055e602832e9efe914d2aa1b710940c4a
```

## 5. Security boundaries

- Default loopback bind only.
- Local session cookie and CSRF token for state-changing requests.
- Same-origin only; no CORS.
- Request body, workspace scan, and active job limits to prevent accidental resource exhaustion.
- Local single-user alpha; no remote access mode.
- No TLS.
- No multi-user authentication.
- No browser raw shell execution.
- No direct browser-to-target connection.
- No secret storage in browser storage.
- No edit or delete for existing evidence or artifacts.
- No bypass of project authorization or scope checks.
- No bypass of high-risk human approval.
- No cross-project path traversal.
- Fail closed when policy or sandbox support is unavailable.

## 6. Limitations

- Web UI is not a hosted service.
- One workspace root per server session; the UI selects one project at a time.
- No team collaboration.
- No historical evidence editing.
- Remediation retest and policy inspection remain CLI-only.
- Generated reports remain drafts requiring human review.
- External agent platform limitations remain unchanged.
- The v0.5.1-alpha branch defines the contract and documentation; implementation task packages are integrated separately.

## 7. Version strategy

From v0.5.1-alpha onward, each delivered update increments the final version segment:

```text
v0.5.1-alpha → v0.5.2-alpha → v0.5.3-alpha
```

Python package versions use the `a1` suffix:

```text
0.5.1a1 → 0.5.2a1 → 0.5.3a1
```

Every delivered update must update `VERSION`, `pyproject.toml`, and `src/kali_claw/__init__.py` together, and must update the relevant README, CHANGELOG, quickstart, user guide, status document, and release note.

## 8. Upgrade notes

v0.5.0-alpha projects remain compatible because the Web UI reads and writes the existing project model. No project migration is required for the documented local workflow.

Before upgrading, preserve:

- authorization records
- scope records
- artifacts
- evidence index and raw output
- finding registry
- reports
- retest records

Do not manually edit generated JSON or Markdown state files while the Web server is running.
