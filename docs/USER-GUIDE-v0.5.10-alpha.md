# kali-claw v0.5.10-alpha User Guide

> Release target: **v0.5.10-alpha** / Python package version `0.5.10a1`.
> Product scope: authorization renewal, audit export, and report boundary for the local, single-user workbench.

This guide is the user contract for v0.5.10-alpha. It extends v0.5.9-alpha without weakening authorization, scope, session, CSRF, sandbox, human approval, append-only evidence, or SHA-256 verification.

## 1. Authorization lifecycle

The backend derives status from the recorded window, authorization-file existence, non-empty state, and SHA-256:

| Status | Meaning | Target interaction |
|---|---|---|
| `valid` | Authorization is active and verifiable | Allowed |
| `not-yet-valid` | Current time is before `start_time` | Blocked |
| `expired` | Current time is at or after `end_time` | Blocked |
| `missing` | Authorization file is absent | Blocked |
| `invalid` | Authorization file is empty | Blocked |
| `invalid-window` | Time window is missing, unparseable, or reversed | Blocked |
| `hash-mismatch` | Authorization file hash differs from `project.json` | Blocked |

## 2. Authorization renewal

### 2.1 User flow

Open **Project Overview** and select **Renew authorization**.

Provide:

- new start time;
- new end time;
- new emergency contact.

The UI generates a local renewal record from the selected project. It does not ask you to paste authorization text.

### 2.2 API contract

```text
POST /api/projects/{project_id}/authorization/renew
```

Required payload:

```json
{
  "start_time": "2026-12-22T08:00:00+00:00",
  "end_time": "2026-12-23T08:00:00+00:00",
  "emergency_contact": "Security duty desk"
}
```

The Web layer may generate `authorization_content` from project metadata. A programmatic caller may also provide `authorization_content` or `authorization_file`, but not both.

### 2.3 Storage behavior

Renewal:

1. creates `authorization/renewals/renewal-<timestamp>-<random>.txt`;
2. preserves the previous authorization file;
3. updates `project.json`;
4. updates `authorization.md`;
5. appends an `authorization-renewed` audit event.

The renewal record is project-local and permission-restricted.

### 2.4 Response contract

The API returns:

- project ID;
- authorization hash;
- start time;
- end time;
- emergency contact;
- mode;
- renewal time;
- audit event ID;
- previous lifecycle;
- current lifecycle;
- refreshed project status.

The response never returns:

- the authorization document content;
- the local authorization file path.

### 2.5 Security boundary

Renewal does not:

- widen project scope;
- bypass sandbox policy;
- remove human approval;
- alter existing evidence;
- rewrite audit history.

All authorization modes keep the same renewal behavior:

- `external`
- `web-local`
- `ctf`
- `lab`
- `profile`

## 3. Authorization audit export

### 3.1 API contract

```text
GET /api/projects/{project_id}/authorization/audit/export
```

The endpoint requires a Web session.

It returns:

- schema version;
- event count;
- hash-chain validity;
- latest event ID;
- latest observation time;
- validated audit records.

### 3.2 Web UI

Project Overview provides:

- **Export JSON**
- **Export Markdown**

The UI downloads the backend-validated export. It does not reconstruct the audit chain in the browser.

### 3.3 Privacy boundary

The export contains lifecycle metadata only. It never contains:

- authorization text;
- authorization document content;
- local filesystem paths;
- target credentials;
- raw tool output.

## 4. Report boundary

The report boundary separates **target interaction** from **evidence-based reporting**.

| Authorization status | Target interaction | Retest | Report generation | Report export |
|---|---:|---:|---:|---:|
| `valid` | Allowed | Allowed | Allowed | Allowed |
| `expired` | Blocked | Blocked | Allowed | Allowed |
| `not-yet-valid` | Blocked | Blocked | Allowed | Allowed |
| `missing` | Blocked | Blocked | Blocked | Blocked |
| `invalid` | Blocked | Blocked | Blocked | Blocked |
| `invalid-window` | Blocked | Blocked | Blocked | Blocked |
| `hash-mismatch` | Blocked | Blocked | Blocked | Blocked |

Report generation still requires:

- completed workflow prerequisites;
- a valid evidence index;
- a valid finding registry.

The status API exposes:

```json
{
  "authorization_report_boundary": {
    "code": "expired-report-export-only",
    "report_generation_allowed": true,
    "target_interaction_allowed": false
  }
}
```

## 5. Web UI

v0.5.10-alpha adds:

- a renewal form;
- a current/new authorization comparison table;
- JSON and Markdown audit export buttons;
- a backend-derived report boundary note.

The UI continues to:

- use only local static resources;
- render untrusted values as text;
- avoid browser storage;
- provide Chinese and English copy with key parity.

## 6. Implementation files

| Area | Files |
|---|---|
| Renewal domain | `src/kali_claw/authorization_renewal.py` |
| Audit domain | `src/kali_claw/authorization_audit.py` |
| Lifecycle state | `src/kali_claw/state.py` |
| Web API | `src/kali_claw/web.py` |
| Web UI | `src/kali_claw/web_static/index.html`, `app.js`, `i18n.js`, `styles.css` |
| Report boundary | `src/kali_claw/report.py`, `evidence.py`, `retest.py` |
| Acceptance | `scripts/verify_web_v0510.py` |
| Backend tests | `tests/test_web_v0510_backend.py`, `tests/test_authorization_renewal.py` |
| Frontend tests | `tests/test_web_v0510_frontend.py` |
| Validation tests | `tests/test_web_v0510_validation.py` |

## 7. Acceptance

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
PYTHONPATH=src python3 scripts/verify_web_v0510.py
```

## 8. Limitations

- Renewal does not verify an external authorization signature.
- Authorization time uses the local system clock.
- The audit log is local to the project.
- The audit log is not a legal authorization determination.
- Report generation still requires completed workflow prerequisites.
- Formal reports still require human review.

## 9. Upgrade notes

From v0.5.9-alpha:

1. Update the package.
2. Existing projects remain readable.
3. No data migration is required.
4. Existing audit logs remain valid.
5. Renewal creates a new record; it does not rewrite prior records.

## 10. Packaging

Python wheel:

```text
kali_claw-0.5.10a1-py3-none-any.whl
```

SHA-256:

```text
b3170efc5b6a2721a909bdd825b59889c3d1ae39e54fe23fa348b08d01b21244
```

## 11. Documentation

- [Quickstart](QUICKSTART-v0.5.10-alpha.md)
- [Release Note](releases/RELEASE-v0.5.10-alpha.md)
- [Web UI Status](product/WEB-UI-STATUS.md)
- [Workbench MVP Status](product/WORKBENCH-MVP-STATUS.md)
