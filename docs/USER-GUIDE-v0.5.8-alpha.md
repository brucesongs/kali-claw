# kali-claw v0.5.8-alpha User Guide

> Status: **backend, frontend, acceptance, documentation, and version complete and integrated**.
> Release target: **v0.5.8-alpha** / Python package version `0.5.8a1`.
> Primary user: one authorized penetration testing engineer on one local machine.

This guide defines the v0.5.8-alpha product contract, target page behavior, target API behavior, security boundary, and acceptance requirements. It extends the integrated v0.5.7-alpha baseline with authorization lifecycle hardening:

1. **Runtime authorization window** — authorization is checked continuously, not only at project creation.
2. **Authorization mode persistence** — projects record external, web-local, CTF, lab, or profile authorization.
3. **Unique CTF/Lab authorization records** — generated records no longer overwrite each other.
4. **Fail-closed lifecycle states** — not-yet-valid and expired authorizations block execution.

The current branch has integrated these features and passed the v0.5.8 acceptance script.

### Authorization lifecycle in v0.5.8-alpha

Runtime states:

| State | Meaning |
|---|---|
| `valid` | Authorization is active |
| `not-yet-valid` | Authorization window has not started |
| `expired` | Authorization window has ended |
| `missing` | Authorization file is missing |
| `invalid` | Authorization file is empty or the time window is invalid |
| `hash-mismatch` | Authorization file differs from the recorded hash |

Authorization modes:

| Mode | Meaning |
|---|---|
| `external` | External authorization file |
| `web-local` | Web workbench local authorization record |
| `ctf` | CLI CTF mode |
| `lab` | CLI Lab mode |
| `profile` | Reusable local authorization profile |

### UI changes inherited from v0.5.7-alpha

- The desktop workbench uses a sidebar with grouped navigation.
- Project creation no longer displays the authorization-document textarea.
- The frontend generates a local authorization record from the submitted project details.
- The theme uses a dark green base with green, blue, and amber accents.

### Optional CLI authorization profile

If you use the same local authorization record repeatedly, you can store it in
`.kali-claw/authorization-profile.json` and let `project init` prefill the
authorization file, start time, end time, and emergency contact. This does not
remove authorization validation; it only removes repetitive input.

For local CTF targets, pass `--ctf` to `project init`. kali-claw will create a
local CTF authorization record and a 24-hour window automatically.

```bash
kali-claw project init --name "CTF Challenge" --client "CTF" \
  --scope challenge.example.test --ctf
```

For local lab targets, pass `--lab`. It behaves like `--ctf` but creates a
unique `lab-authorization-*.txt` record.

## 1. Product objective

v0.5.8-alpha keeps the existing authorized, full-cycle workflow and adds a small workflow-closure layer:

- Coverage becomes actionable: an uncovered endpoint can be assigned a reason and next action.
- Evidence integrity failures become explicit: unknown IDs and hash mismatches return a sanitized error, not framed attacker-controlled content.
- The local single-user, bilingual workbench remains the only runtime surface.

## 2. Scope and non-goals

### In scope

- One workspace root per server session.
- Coverage Tasks page.
- Create, list, and update coverage tasks for computed in-scope endpoints.
- Evidence Failure page for unknown or tampered evidence reads.
- Bilingual UI text for both new pages.
- Existing v0.5.5 pages, APIs, and security boundaries.

### Out of scope

- Multi-tenant access.
- Remote network exposure.
- User accounts, roles, or team collaboration.
- TLS termination.
- Automatic test execution from a coverage task.
- Automatic coverage closure without evidence or finding anchors.
- Editing or deleting historical tasks or evidence.
- New CLI commands for coverage tasks.
- Treating a task as proof that an endpoint has been tested.

## 3. Target page contract

### Coverage Tasks

- Select a project.
- View uncovered in-scope endpoints.
- Create a task with:
  - `asset_id`
  - `reason`
  - `action`
- View task list and status history.
- Update task status, for example from `open` to `in_progress`.
- Reject unknown assets and duplicate endpoint tasks.

### Evidence Failure

- Select a project.
- Enter an evidence ID.
- View a sanitized failure message when:
  - the ID is unknown;
  - the raw output is missing;
  - the stored hash does not match the recomputed hash.
- The page must never render the failed raw output as HTML or Markdown.

## 4. Target API contract

### 4.1 Create a coverage task

```text
POST /api/projects/{project_id}/coverage/tasks
```

Request:

```json
{
  "asset_id": "endpoint:https://example.test/login",
  "reason": "uncovered in-scope endpoint",
  "action": "run a scoped verification and bind evidence"
}
```

Response:

```json
{
  "task": {
    "task_id": "CT-0001",
    "asset_id": "endpoint:https://example.test/login",
    "reason": "uncovered in-scope endpoint",
    "action": "run a scoped verification and bind evidence",
    "status": "open",
    "history": [
      {"status": "open"}
    ]
  }
}
```

Rules:

- The asset must exist in the computed graph.
- The task starts as `open`.
- The same endpoint must not create a second task.
- The log is append-only.

### 4.2 List coverage tasks

```text
GET /api/projects/{project_id}/coverage/tasks
```

Response:

```json
{
  "tasks": [
    {
      "task_id": "CT-0001",
      "asset_id": "endpoint:https://example.test/login",
      "reason": "uncovered in-scope endpoint",
      "action": "run a scoped verification and bind evidence",
      "status": "open",
      "history": [
        {"status": "open"}
      ]
    }
  ]
}
```

### 4.3 Update task status

```text
POST /api/projects/{project_id}/coverage/tasks/status
```

Request:

```json
{
  "task_id": "CT-0001",
  "status": "in_progress",
  "note": "operator started the scoped remediation"
}
```

Response:

```json
{
  "task": {
    "task_id": "CT-0001",
    "status": "in_progress",
    "history": [
      {"status": "open"},
      {"status": "in_progress"}
    ]
  }
}
```

Rules:

- Supported statuses are implementation-defined but must include at least `open` and `in_progress`.
- Unsupported statuses such as `deleted` are rejected.
- Status updates append history; they do not rewrite it.

### 4.4 Evidence failure

```text
GET /api/projects/{project_id}/evidence/{evidence_id}
```

Failure response:

```json
{
  "error": "evidence record not found: EV-9999"
}
```

Rules:

- Unknown IDs return `404`.
- Missing raw output or hash mismatch returns an integrity error.
- The failure response must not contain `framed_output` or `boundary_nonce`.
- The error is sanitized and does not expose absolute local paths.
- The request still requires a valid local session.

## 5. Security boundaries

v0.5.8-alpha must not bypass:

- authorization
- project scope
- local session and CSRF
- sandbox policy
- high-risk human approval
- append-only evidence
- append-only coverage tasks
- SHA-256 verification
- untrusted-output framing

Additional boundaries:

- Coverage tasks only reference computed assets.
- A task is a workflow aid, not evidence.
- Evidence failure responses never return raw output.
- Evidence failure rendering is text-only.
- The browser does not run raw shell commands.
- The browser does not directly connect to the target.
- Secrets are not stored in browser storage.
- Static assets remain local.
- Language state remains URL-based and does not use browser storage.

## 6. Acceptance

The implementation is complete only when all of the following pass:

```bash
PYTHONPATH=src python3 -m kali_claw --version
PYTHONPATH=src python3 -m unittest discover -s tests
PYTHONPATH=src python3 scripts/verify_web_ui.py
PYTHONPATH=src python3 scripts/verify_web_i18n.py
PYTHONPATH=src python3 scripts/verify_web_v053.py
PYTHONPATH=src python3 scripts/verify_web_v054.py
PYTHONPATH=src python3 scripts/verify_web_v055.py
PYTHONPATH=src python3 scripts/verify_web_v056.py
```

Expected version:

```text
kali-claw 0.5.8a1
```

Additional v0.5.8-alpha acceptance requirements:

1. Coverage reports expose uncovered in-scope endpoints.
2. Coverage task creation rejects unknown assets.
3. Coverage task creation rejects duplicate endpoints.
4. Coverage task status updates append history.
5. Coverage task status updates reject invalid transitions.
6. Evidence unknown-ID failure returns a sanitized error.
7. Evidence tampered-output failure returns a sanitized error.
8. Evidence failure responses omit `framed_output` and `boundary_nonce`.
9. Evidence failure rendering is text-only.
10. New UI text exists in both `zh-CN` and `en-US`.
11. Existing v0.5.5 acceptance checks remain green.

## 7. Limitations

- Implementation is complete and integrated.
- No new CLI commands are planned for coverage tasks.
- Coverage tasks do not automatically run tests.
- Evidence failure messages are intentionally minimal.
- The Web UI remains local and single-user.
- Formal reports still require human review.

## 8. Documentation

- [Quickstart](QUICKSTART-v0.5.8-alpha.md)
- [Release Note](releases/RELEASE-v0.5.8-alpha.md)
- [Web UI Status](product/WEB-UI-STATUS.md)
- [Product Documentation](product/README.md)
