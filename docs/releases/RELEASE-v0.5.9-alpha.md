# Release v0.5.9-alpha

> Release target: **v0.5.9-alpha**
> Python package version: **0.5.9a1**
> Release date: **2026-12-21**
> Status: **backend, frontend, acceptance, documentation, and version complete and integrated**

## 1. Release objective

v0.5.9-alpha makes authorization state observable without weakening the v0.5.8-alpha boundary. The workbench now answers three questions directly:

1. Is the authorization valid now?
2. If valid, is it about to expire?
3. Which lifecycle events were observed, and can their audit chain be verified?

This is an observability release, not an authorization bypass.

## 2. Delivered capabilities

### 2.1 Expiring-soon warning

- Derived only by the backend.
- Applies while status is `valid`.
- Threshold: 3600 seconds remaining.
- Non-blocking warning.
- Exposed as `authorization_expiry_warning` and `expiring_soon`.
- Remaining seconds are exposed as `authorization_remaining_seconds`.

### 2.2 Authorization status fields

Project status now includes:

- `authorization_start_time`
- `authorization_end_time`
- `authorization_remaining_seconds`
- `authorization_expiry_warning`
- `expiring_soon`
- `authorization_audit`

The existing authorization states remain:

- `valid`
- `not-yet-valid`
- `expired`
- `missing`
- `invalid`
- `invalid-window`
- `hash-mismatch`

### 2.3 Authorization audit log

Each project contains:

```text
authorization/audit.jsonl
```

Properties:

- JSON Lines format;
- append-only;
- sequential event IDs;
- SHA-256 hash chain;
- project-created and status-observed events;
- fail-closed validation;
- lifecycle metadata only.

The log never stores authorization text or local filesystem paths.

### 2.4 Web API

New endpoint:

```text
GET /api/projects/{project_id}/authorization/audit
```

The endpoint requires a Web session and returns the validated event records. Project-detail and status responses continue to use the existing authorization boundary and now include lifecycle observability fields.

### 2.5 Web UI

- Dashboard shows status, mode, warning, window, remaining time, and explanation.
- Project Overview repeats the lifecycle panel.
- Project Overview adds the authorization audit table.
- New text is bilingual (`zh-CN` / `en-US`).
- Audit values are rendered as text only.
- No browser storage is used.
- Static assets remain local.

### 2.6 CLI

`project status` now reports:

- whether the authorization is expiring soon;
- authorization audit event count;
- latest audit event ID.

## 3. Implementation files

| Area | Files |
|---|---|
| Audit domain | `src/kali_claw/authorization_audit.py` |
| Lifecycle state | `src/kali_claw/state.py` |
| Project initialization | `src/kali_claw/project.py` |
| Web API | `src/kali_claw/web.py` |
| Web UI | `src/kali_claw/web_static/index.html`, `app.js`, `i18n.js`, `styles.css` |
| CLI status | `src/kali_claw/cli.py` |
| Acceptance | `scripts/verify_web_v059.py` |
| Backend tests | `tests/test_web_v059_backend.py` |
| Frontend tests | `tests/test_web_v059_frontend.py` |
| Validation tests | `tests/test_web_v059_validation.py` |

## 4. Security boundaries

v0.5.9-alpha must not bypass:

- authorization;
- project scope;
- local session and CSRF;
- sandbox policy;
- high-risk human approval;
- append-only evidence;
- append-only coverage tasks;
- SHA-256 verification;
- untrusted-output framing.

Additional guarantees:

- audit responses do not contain authorization text;
- audit responses do not contain local filesystem paths;
- audit tampering fails closed;
- the audit API requires a session;
- the frontend does not use browser storage;
- the Web server remains loopback-only.

## 5. Acceptance

Required commands:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
ruff check src tests scripts
PYTHONPATH=src python3 scripts/verify_web_ui.py
PYTHONPATH=src python3 scripts/verify_web_i18n.py
PYTHONPATH=src python3 scripts/verify_web_v055.py
PYTHONPATH=src python3 scripts/verify_web_v056.py
PYTHONPATH=src python3 scripts/verify_web_v057.py
PYTHONPATH=src python3 scripts/verify_web_v058.py
PYTHONPATH=src python3 scripts/verify_web_v059.py
```

The v0.5.9 acceptance script covers:

- package and display versions;
- loopback health;
- `expiring-soon`;
- active, expired, and not-yet-valid states;
- session-protected audit API;
- hash-chained audit records;
- audit append behavior;
- audit privacy boundary;
- tamper rejection;
- frontend lifecycle and audit views;
- bilingual audit copy;
- local static assets;
- no browser storage.

## 6. Regression scope

v0.5.9-alpha preserves:

- v0.5.5 asset and evidence traceability;
- v0.5.6 coverage remediation and evidence failure handling;
- v0.5.7 humanized sidebar UI and authorization workflow;
- v0.5.8 runtime authorization lifecycle and unique CTF/Lab records.

Observed on the integrated branch:

```text
full unit tests: Ran 371 tests / OK
verify_web_ui.py: 24/24 passed
verify_web_i18n.py: 36/36 passed
verify_web_v055.py: 48/48 passed
verify_web_v056.py: 39/39 passed
verify_web_v057.py: 12/12 passed
verify_web_v058.py: 15/15 passed
verify_web_v059.py: 20/20 passed
ruff check src tests scripts: all checks passed
wheel installation smoke in an isolated Python 3.12 environment: kali-claw 0.5.9a1
```

## 7. Limitations

- The expiring-soon threshold is fixed at 60 minutes.
- Authorization time uses the local system clock.
- Audit records are hash-chained, but not signed by an external authority.
- The audit log does not provide a legal authorization determination.
- Audit data is local to the project.
- No remote, multiuser, or centrally managed audit service is provided.
- Formal reports still require human review.

## 8. Upgrade notes

From v0.5.8-alpha:

1. Update the package.
2. Existing projects remain readable.
3. Existing projects receive an audit log on the next recorded status observation.
4. Existing authorization state behavior is unchanged.
5. An authorization that becomes expired continues to block target interaction.
6. No data migration is required.

## 9. Packaging

Python wheel:

```text
kali_claw-0.5.9a1-py3-none-any.whl
```

SHA-256:

```text
07a3ae16b1cf2eaeef75061305024b543c04832e920ceac0a4b919f7a65aa950
```

## 10. Documentation

- [Quickstart](../../QUICKSTART-v0.5.9-alpha.md)
- [User Guide](../../USER-GUIDE-v0.5.9-alpha.md)
- [Web UI Status](../../product/WEB-UI-STATUS.md)
- [Workbench MVP Status](../../product/WORKBENCH-MVP-STATUS.md)

This document is the authoritative contract for v0.5.9-alpha scope and acceptance.
