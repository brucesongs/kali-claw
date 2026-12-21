# kali-claw v0.5.9-alpha User Guide

> Release target: **v0.5.9-alpha** / Python package version `0.5.9a1`.
> Product scope: authorization observability for the local, single-user workbench.

This guide is the user contract for v0.5.9-alpha. It extends v0.5.8-alpha without changing the authorization boundary: authorization, scope, session, CSRF, sandbox, human approval, append-only evidence, and SHA-256 verification remain mandatory.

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

The boundary is:

```text
start_time <= current_time < end_time
```

### 1.1 Expiring-soon warning

When status is `valid` and no more than 3600 seconds remain, status also includes:

```text
authorization_expiry_warning = "expiring-soon"
```

The warning is not a seventh authorization state and does not block execution by itself. It tells the engineer to finish current work, preserve evidence, or request a new authorization before expiry.

Status also exposes:

- `authorization_start_time`
- `authorization_end_time`
- `authorization_remaining_seconds`
- `expiring_soon`
- `authorization_audit`

## 2. Authorization audit log

Each project stores:

```text
authorization/audit.jsonl
```

The file is line-delimited JSON. Every event contains:

| Field | Meaning |
|---|---|
| `schema_version` | Audit record schema, currently `1` |
| `event_id` | Sequential ID such as `AL-0001` |
| `event` | `project-created` or `status-observed` |
| `observed_at` | UTC observation time |
| `authorization_status` | Derived status |
| `authorization_mode` | `external`, `web-local`, `ctf`, `lab`, or `profile` |
| `authorization_reason` | Stable lifecycle reason |
| `authorization_expiry_warning` | `expiring-soon` or null |
| `window_start` | Recorded authorization start |
| `window_end` | Recorded authorization end |
| `remaining_seconds` | Remaining seconds when active, otherwise null |
| `source` | Short observation source identifier |
| `previous_hash` | Previous event hash, or null for the first event |
| `event_hash` | SHA-256 of the event's canonical fields |

### 2.1 Append-only behavior

- Project creation appends one `project-created` event.
- Web project-detail and status reads append a `status-observed` event.
- Status refresh appends a `status-observed` event.
- Existing records are never edited.
- The newest record points to the previous `event_hash`.
- New records are appended to the JSONL file.

### 2.2 Fail-closed validation

Reading or appending the audit rejects:

- empty or malformed lines;
- unknown events or statuses;
- non-sequential event IDs;
- a broken `previous_hash`;
- an invalid `event_hash`;
- invalid remaining time;
- unknown source identifiers.

When validation fails, the workbench returns an error rather than showing a partially trusted audit log.

### 2.3 Privacy boundary

Audit records never contain:

- authorization document text;
- the authorization document's local filesystem path;
- the project workspace's local filesystem path;
- target credentials;
- raw command output.

The browser renders all audit values with text content only.

## 3. Web UI

### 3.1 Dashboard

The Dashboard authorization panel shows:

- current status;
- authorization mode;
- `expiring-soon` warning;
- window start and end;
- remaining time;
- a short status explanation.

### 3.2 Project Overview

Project Overview repeats the lifecycle panel and adds the authorization audit table:

- event;
- recorded time;
- status;
- mode;
- warning;
- remaining seconds;
- source.

The page also states that the log contains lifecycle metadata only.

### 3.3 Language

All new interface text is available in:

- Simplified Chinese (`zh-CN`)
- English (`en-US`)

Language remains URL-based. The frontend does not use `localStorage`, `sessionStorage`, or `document.cookie`.

## 4. API

Status endpoint:

```text
GET /api/projects/{project_id}/status
```

Authorization audit endpoint:

```text
GET /api/projects/{project_id}/authorization/audit
```

The audit endpoint requires a valid Web session. The response contains:

- `project_id`
- `schema_version`
- `count`
- `latest_event_id`
- `records`

Write operations continue to require:

- a session;
- a CSRF token;
- same-origin requests;
- a loopback host;
- the existing domain-layer authorization and scope checks.

## 5. CLI

```bash
PYTHONPATH=src python3 -m kali_claw project status \
  --project projects/example-web-test
```

The CLI reports:

- authorization status;
- mode;
- whether authorization is expiring soon;
- audit event count;
- latest audit event ID;
- blocked state and reason;
- next action.

## 6. Security boundaries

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

Additional boundaries:

- The audit log is an internal project record, not a legal signature.
- The Web server binds only to loopback.
- CORS is not enabled.
- Static assets are local.
- The audit API does not expose authorization text or local paths.
- The frontend does not use browser storage.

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
```

v0.5.9 acceptance requirements:

1. package version is `0.5.9a1`;
2. Web display version is `v0.5.9-alpha`;
3. an authorization ending within 60 minutes reports `expiring-soon` while remaining `valid`;
4. active, expired, and not-yet-valid states remain enforceable;
5. audit events are sequential and hash-chained;
6. audit observations append without rewriting prior records;
7. a tampered audit fails closed;
8. the audit API requires a session;
9. audit responses omit authorization text and local paths;
10. Dashboard and Project Overview show lifecycle and audit information;
11. Chinese and English keys have parity;
12. local static resources load;
13. the frontend does not use browser storage.

## 8. Limitations

- The warning threshold is fixed at 60 minutes.
- Authorization time depends on the local system clock.
- The audit log is hash-chained, not cryptographically signed by an external authority.
- The audit log does not prove legal authorization validity.
- Audit storage is local to the project.
- No remote or multiuser audit service is provided.

## 9. Documentation

- [Quickstart](QUICKSTART-v0.5.9-alpha.md)
- [Release Note](releases/RELEASE-v0.5.9-alpha.md)
- [Web UI Status](product/WEB-UI-STATUS.md)
- [Workbench MVP Status](product/WORKBENCH-MVP-STATUS.md)
