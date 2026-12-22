# kali-claw v0.5.10-alpha Release Note

> Release target: **v0.5.10-alpha** / Python package version `0.5.10a1`.
> Status: **backend, frontend, acceptance, documentation, and version complete and integrated**.

## 1. Release objective

v0.5.10-alpha closes the authorization operations loop:

1. create a new authorization renewal record;
2. preserve the previous authorization record;
3. append a renewal event to the hash-chained authorization audit log;
4. export the audit log as JSON or Markdown;
5. separate evidence-based report generation from target interaction;
6. expose the report boundary in Dashboard and Project Overview.

## 2. Target capabilities

### 2.1 Authorization renewal

New endpoint:

```text
POST /api/projects/{project_id}/authorization/renew
```

The endpoint:

- requires a Web session and CSRF token;
- accepts a new time window and emergency contact;
- creates a project-local renewal record;
- preserves the previous authorization file;
- updates `project.json` and `authorization.md`;
- appends `authorization-renewed` to the audit log;
- returns metadata only.

### 2.2 Authorization audit export

New endpoint:

```text
GET /api/projects/{project_id}/authorization/audit/export
```

The endpoint:

- requires a Web session;
- validates the hash chain before export;
- returns event count, latest event ID, and records;
- never returns authorization text or local paths.

### 2.3 Report boundary

v0.5.10-alpha separates:

- **target interaction** — stage execution, tool execution, evidence creation, and retest;
- **evidence-based reporting** — report generation and export.

For `expired` and `not-yet-valid` authorization with a readable record:

- target interaction is blocked;
- retest is blocked;
- report generation and export remain available.

For `missing`, `invalid`, `invalid-window`, or `hash-mismatch`:

- target interaction is blocked;
- retest is blocked;
- report generation and export are blocked.

## 3. Security boundaries

v0.5.10-alpha does not bypass:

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

- renewal does not widen scope;
- renewal does not rewrite prior authorization files;
- renewal does not rewrite audit history;
- audit export is session-protected;
- audit export is privacy-safe;
- report generation still requires workflow prerequisites;
- the frontend does not use browser storage;
- the Web server remains loopback-only.

## 4. Web UI

v0.5.10-alpha adds:

- a renewal form in Project Overview;
- a current/new authorization comparison table;
- JSON and Markdown audit export buttons;
- a backend-derived report boundary note;
- Chinese and English copy for all new controls.

## 5. Acceptance criteria

1. package version is `0.5.10a1`;
2. Web display version is `v0.5.10-alpha`;
3. authorization renewal requires session and CSRF;
4. renewal preserves the previous authorization file;
5. renewal appends `authorization-renewed` to the audit log;
6. renewal responses omit authorization text and local paths;
7. audit export requires a session;
8. audit export reports a valid hash chain;
9. audit export preserves the renewal event;
10. audit export omits authorization text and local paths;
11. expired authorization blocks target interaction;
12. expired authorization keeps report generation and export available;
13. missing, invalid, invalid-window, and hash-mismatch authorization block report generation;
14. Dashboard and Project Overview expose the report boundary;
15. Chinese and English keys have parity;
16. local static resources load;
17. the frontend does not use browser storage.

## 6. Verification

Observed on the integrated branch:

```text
full unit tests: Ran 391 tests / OK
verify_web_ui.py: 24/24 passed
verify_web_i18n.py: 36/36 passed
verify_web_v055.py: 48/48 passed
verify_web_v056.py: 39/39 passed
verify_web_v057.py: 12/12 passed
verify_web_v058.py: 15/15 passed
verify_web_v059.py: 20/20 passed
verify_web_v0510.py: 27/27 passed
ruff check src tests scripts: all checks passed
wheel installation smoke: kali-claw 0.5.10a1
```

## 7. Limitations

- Renewal does not verify an external authorization signature.
- Authorization timestamps use the local system clock.
- The audit log is local to the project.
- The audit log is not a legal authorization determination.
- Report generation still requires completed workflow prerequisites.
- Formal reports still require human review.

## 8. Upgrade notes

From v0.5.9-alpha:

1. Update the package.
2. Existing projects remain readable.
3. No data migration is required.
4. Existing audit logs remain valid.
5. Renewal creates a new record; it does not rewrite prior records.

## 9. Packaging

Python wheel:

```text
kali_claw-0.5.10a1-py3-none-any.whl
```

SHA-256:

```text
b3170efc5b6a2721a909bdd825b59889c3d1ae39e54fe23fa348b08d01b21244
```

## 10. Documentation

- [Quickstart](../../QUICKSTART-v0.5.10-alpha.md)
- [User Guide](../../USER-GUIDE-v0.5.10-alpha.md)
- [Web UI Status](../../product/WEB-UI-STATUS.md)
- [Workbench MVP Status](../../product/WORKBENCH-MVP-STATUS.md)

This document is the authoritative contract for v0.5.10-alpha scope and acceptance.
