# kali-claw v0.5.10-alpha Quickstart

> Status: **backend, frontend, acceptance, documentation, and version complete and integrated**.
> Release target: **v0.5.10-alpha** / Python package version `0.5.10a1`.
> Primary user: one authorized penetration testing engineer on one local machine.

v0.5.10-alpha closes the authorization operations loop on top of v0.5.9-alpha:

- the workbench can create a new project-local authorization renewal record;
- the previous authorization file is preserved, not modified;
- renewal appends an `authorization-renewed` event to the existing hash-chained audit log;
- the audit log can be exported as JSON or Markdown from the Project Overview page;
- expired authorization still blocks target interaction and retest, but a readable authorization record does not block report generation or export;
- Dashboard and Project Overview expose a backend-derived report boundary.

## 1. Prerequisites

- macOS or Linux
- Python 3.11 or newer
- a local `kali-claw` source checkout or installed package
- an explicit project workspace root
- authorization for every target you import

v0.5.10-alpha does not require:

- a remote model account
- a public listener
- a database
- a container runtime

## 2. Verify the version

```bash
PYTHONPATH=src python3 -m kali_claw --version
```

Expected:

```text
kali-claw 0.5.10a1
```

## 3. Start the local Web workbench

```bash
mkdir -p projects
PYTHONPATH=src python3 -m kali_claw web serve \
  --host 127.0.0.1 \
  --port 8765 \
  --root ./projects
```

Open:

```text
http://127.0.0.1:8765/?lang=zh-CN
http://127.0.0.1:8765/?lang=en-US
```

The service remains loopback-only and single-user. Do not expose it on another interface.

## 4. Create a project

Use the Dashboard form. The browser still does not ask for authorization text; the backend writes a local authorization record.

The authorization panel continues to show:

- status;
- mode;
- warning;
- start time;
- end time;
- remaining time;
- audit summary.

## 5. Renew authorization

Open **Project Overview** and select **Renew authorization**.

Enter:

1. new window start;
2. new window end;
3. new emergency contact.

The frontend builds a local renewal record from the selected project and submits it to:

```text
POST /api/projects/{project_id}/authorization/renew
```

The request is protected by the existing Web session and CSRF boundary. The backend:

1. writes a new file under `authorization/renewals/`;
2. preserves the previous authorization file;
3. updates `project.json` and `authorization.md`;
4. appends `authorization-renewed` to `authorization/audit.jsonl`;
5. returns only metadata, hashes, and lifecycle fields.

The UI does not expose the authorization document path or content.

## 6. Export the authorization audit

Open **Project Overview** and use:

- **Export JSON**
- **Export Markdown**

The frontend calls:

```text
GET /api/projects/{project_id}/authorization/audit/export
```

The endpoint requires a Web session and returns a validated export containing:

- schema version;
- event count;
- hash-chain result;
- latest event ID;
- audit records.

The export never contains authorization text or local filesystem paths.

## 7. Understand the report boundary

When authorization is `expired`, the backend reports:

```text
authorization_report_boundary = expired-report-export-only
```

This means:

- target interaction is blocked;
- retest is blocked;
- report generation and export remain available when the authorization record is readable.

When authorization is `missing`, `invalid`, `invalid-window`, or `hash-mismatch`, report generation is also blocked because the authorization record cannot be trusted.

## 8. Verify the delivery

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
PYTHONPATH=src python3 scripts/verify_web_ui.py
PYTHONPATH=src python3 scripts/verify_web_i18n.py
PYTHONPATH=src python3 scripts/verify_web_v055.py
PYTHONPATH=src python3 scripts/verify_web_v056.py
PYTHONPATH=src python3 scripts/verify_web_v057.py
PYTHONPATH=src python3 scripts/verify_web_v058.py
PYTHONPATH=src python3 scripts/verify_web_v059.py
PYTHONPATH=src python3 scripts/verify_web_v0510.py
```

The v0.5.10 script covers:

- authorization renewal;
- renewal privacy boundary;
- audit export;
- hash-chain validation;
- report boundary;
- bilingual renewal and audit copy;
- local static resources;
- no browser storage.

## 9. Limitations

- Renewal creates a new local record; it does not verify an external signature.
- Authorization timestamps use the local system clock.
- The audit log is local to the project and is not a legal determination.
- Report generation still requires completed workflow prerequisites.
- Formal reports still require human review.

## 10. Documentation

- [USER-GUIDE-v0.5.10-alpha.md](USER-GUIDE-v0.5.10-alpha.md)
- [Release Note](releases/RELEASE-v0.5.10-alpha.md)
- [Web UI Status](product/WEB-UI-STATUS.md)
