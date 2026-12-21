# kali-claw v0.5.9-alpha Quickstart

> Status: **backend, frontend, acceptance, documentation, and version complete and integrated**.
> Release target: **v0.5.9-alpha** / Python package version `0.5.9a1`.
> Primary user: one authorized penetration testing engineer on one local machine.

v0.5.9-alpha adds authorization observability on top of the v0.5.8-alpha lifecycle:

- the backend derives an `expiring-soon` warning when an otherwise valid authorization ends within 60 minutes;
- project status exposes the authorization window and remaining seconds;
- every project has an append-only, hash-chained authorization audit log;
- the Web workbench shows the lifecycle and audit log in Chinese and English;
- audit records contain lifecycle metadata only, not authorization text or local filesystem paths.

## 1. Prerequisites

- macOS or Linux
- Python 3.11 or newer
- a local `kali-claw` source checkout or installed package
- an explicit project workspace root
- authorization for every target you import

v0.5.9-alpha does not require:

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
kali-claw 0.5.9a1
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

Use the Dashboard form to create a project. The browser does not ask for authorization text; the backend writes a local authorization record. Set the window end within 60 minutes to see the warning:

```text
Authorization: valid
Warning: expiring-soon
Time remaining: 30 minutes
```

The warning is non-blocking while the authorization is still `valid`. Stage, tool, and artifact execution remains blocked for `not-yet-valid`, `expired`, `missing`, `invalid`, `invalid-window`, and `hash-mismatch`.

## 5. Inspect the audit log

Open **Project Overview**. The authorization panel shows:

- status;
- mode;
- warning;
- start time;
- end time;
- remaining time;
- the audit table.

CLI status also reports whether the authorization is expiring and summarizes the audit count:

```bash
PYTHONPATH=src python3 -m kali_claw project status \
  --project projects/example-web-test
```

The audit log is stored in the project as:

```text
authorization/audit.jsonl
```

Each line is one JSON event. Events are linked by `previous_hash` and `event_hash`. The workbench rejects the log if a record is malformed, out of sequence, or has an invalid hash.

## 6. Verify the delivery

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
PYTHONPATH=src python3 scripts/verify_web_ui.py
PYTHONPATH=src python3 scripts/verify_web_i18n.py
PYTHONPATH=src python3 scripts/verify_web_v055.py
PYTHONPATH=src python3 scripts/verify_web_v056.py
PYTHONPATH=src python3 scripts/verify_web_v057.py
PYTHONPATH=src python3 scripts/verify_web_v058.py
PYTHONPATH=src python3 scripts/verify_web_v059.py
```

The v0.5.9 script covers:

- `expiring-soon`;
- valid, expired, and not-yet-valid states;
- hash-chained audit records;
- audit append behavior;
- tamper rejection;
- frontend lifecycle and audit views;
- Chinese/English copy;
- local static resources;
- no browser storage.

## 7. Limitations

- The audit log records observations, not a legal determination.
- Authorization timestamps use the local system clock.
- The log does not contain the authorization document content.
- The log is fail-closed, but it is not a signed external audit system.
- Report content still requires human review.

## 8. Documentation

- [USER-GUIDE-v0.5.9-alpha.md](USER-GUIDE-v0.5.9-alpha.md)
- [Release Note](releases/RELEASE-v0.5.9-alpha.md)
- [Web UI Status](product/WEB-UI-STATUS.md)
