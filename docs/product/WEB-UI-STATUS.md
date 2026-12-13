# Web UI Workbench v0.5.2-alpha Status

> Status: **documentation contract complete**.
> Release target: **v0.5.2-alpha** / Python package version `0.5.2a1`.
> Primary user: one authorized penetration testing engineer on one local machine.

This document defines the v0.5.2-alpha Web UI scope, interface-language contract, page and API contract, security boundary, acceptance commands, and current implementation status. It intentionally does not claim that the implementation tasks are complete; those tasks are tracked in the parallel Web UI and i18n task packages.

## 1. Product objective

v0.5.2-alpha keeps the v0.5.1-alpha browser workbench and adds deterministic Chinese/English interface-language switching. The Web UI does not replace the CLI and does not create a second execution path. It exposes the same authorized project, stage, artifact, evidence, finding, and report operations through a local single-user interface.

The target outcome is:

1. An engineer can open one local browser page and inspect authorized projects under a workspace root.
2. The page can drive the existing 10-stage workflow without bypassing authorization or scope checks.
3. Every write operation still goes through the existing service layer, artifact broker, and evidence store.
4. The Web server is local-only by default and fails closed if it cannot guarantee a loopback bind.
5. The UI remains usable without a remote model account and does not require a browser plugin.
6. The UI can switch interface text between `zh-CN` and `en-US` without changing domain data.

## 2. Scope and non-goals

### In scope

- One workspace root per server session.
- Project discovery and project selection under that root.
- Local browser UI for:
  - project summary and stage state
  - authorization and scope view
  - skill recommendations and prompts
  - stage execution controls
  - artifact submission and review
  - evidence listing and detail view
  - finding creation and review
  - report generation and download
- A local JSON API that wraps the existing Python service layer.
- A CLI command to start and stop the server.
- Deterministic tests for routing, validation, and project state transitions.
- Documentation for installation, usage, security boundaries, and limitations.
- A deterministic Chinese/English interface-language switch controlled by an explicit URL parameter.

### Out of scope for v0.5.2-alpha

- Multi-tenant access.
- Remote network exposure.
- User accounts, roles, or team collaboration.
- TLS termination.
- Direct browser-to-target scanning.
- Remediation retest UI.
- Policy inspection UI.
- A second agent runtime or a new autonomous execution model.
- Editing historical evidence or artifacts.
- Replacing formal PTES or DJCP deliverables with unreviewed UI output.
- Publishing the Web UI as a hosted service.
- Machine translation or automatic language detection.
- Translating user input, project data, artifact content, evidence, findings, reports, command output, logs, stack traces, or unknown errors.

## 3. Runtime architecture

| Layer | v0.5.2-alpha contract |
|---|---|
| Server | Python 3.11+ standard-library HTTP server; no new runtime dependency |
| Bind address | Default `127.0.0.1`; non-loopback bind must fail closed |
| Port | Default local port, configurable by CLI |
| Workspace | Explicit local root; server discovers projects containing `project.json` |
| Frontend | Static HTML, CSS, and JavaScript served from the package |
| Interface language | `zh-CN` by default; explicit URL parameter `?lang=zh-CN` or `?lang=en-US` |
| API | Local same-origin JSON API |
| Session | Local `HttpOnly` / `SameSite=Strict` session cookie, 12-hour TTL |
| CSRF | `X-CSRF-Token` header on every state-changing request |
| Domain logic | Existing `kali_claw` service layer, not browser-side reimplementation |
| Writes | Existing project, artifact, evidence, finding, and report services |
| Secrets | Not stored in the browser and not logged by the Web server |
| High-risk stages | Same human-approval requirement as CLI |
| Failure mode | Validation, authorization, or boundary failure returns an error; it does not silently retry |
| Request limit | JSON request bodies are limited to 4 MiB and must use `application/json` |
| Workspace scan | Project discovery is limited to 10,000 directories |
| Agent jobs | At most 4 queued or running agent jobs per server session |

The UI must not execute raw shell commands from the browser. Stage execution, tool runs, and agent runs remain behind the existing validated service and adapter layer.

## 4. Interface-language contract

### 4.1 Supported values

The Web UI supports exactly two interface languages:

| Value | Interface language |
|---|---|
| `zh-CN` | Simplified Chinese (default) |
| `en-US` | English |

The language is selected by the URL parameter:

```text
http://127.0.0.1:8765/?lang=zh-CN
http://127.0.0.1:8765/?lang=en-US
```

Rules:

1. No `lang` parameter means `zh-CN`.
2. `lang=zh-CN` selects Chinese.
3. `lang=en-US` selects English.
4. An unsupported value falls back to `zh-CN`.
5. The selected value must be retained across a browser refresh and all in-app view changes.
6. The UI must not use a remote translation service, external language API, or external CDN.
7. The language value is display metadata only and must never become a file path, project path, shell argument, report content, or evidence content.
8. The language switch must not change API contracts, request validation, domain state, authorization, scope, evidence, artifact, finding, report, or policy behavior.
9. The URL is the source of truth; v0.5.2-alpha does not add a persistent browser-storage preference.
10. The parameter name and values are case-sensitive and must match `lang`, `zh-CN`, and `en-US` exactly.

### 4.2 Localized text

The interface language applies to:

- navigation labels
- page titles
- section headings
- field labels
- action buttons
- empty and loading states
- job status labels
- stage and high-risk warning labels
- form help text
- locally generated validation messages
- common Web workbench errors

Common error categories that must be localized:

1. required-field validation
2. invalid request format
3. missing or invalid CSRF token
4. local session expired or unavailable
5. missing, invalid, or expired authorization
6. target outside authorized scope
7. stage or project state does not allow the operation
8. missing human approval for `exploitation` or `post-exploitation`
9. invalid, duplicate, or out-of-bounds artifact destination
10. invalid or missing evidence reference
11. report generation failure
12. local Web server or job unavailable

Each common error must keep a stable error code or stable machine-readable identifier. The UI may translate the human-readable message, but it must not remove the code or make two different failures indistinguishable.

### 4.3 Non-translated content

The following content must remain byte-for-byte unchanged when the interface language changes:

- user input and form values
- project and client names
- target addresses and scope entries
- authorization records
- skill, stage, agent, and artifact identifiers
- artifact content
- evidence records and raw output
- finding records
- generated report content
- command output
- log messages
- stack traces
- unknown server errors

For an unknown error, the UI must show the server-provided original message. It must not invent a translated diagnosis, silently replace the message, or hide the original error.

The server must still apply the existing secret-redaction rules before returning an error. “Original message” means the post-redaction server message, not an unredacted secret or credential.

## 5. Page contract

### Dashboard

- Language switch between `zh-CN` and `en-US`.
- Active project selector.
- Project count, current stage, evidence count, and finding count.
- Create-project form.
- Project queue with client, stage, and authorization state.

### Project Overview

- Project name, client, target type, authorization window, and status.
- Current stage, completed stages, and blocked reason.
- Artifact, evidence, finding, and report counts.
- Link to the report when one exists.

### Scope

- Authorization metadata and hash.
- Start and end time.
- Emergency contact.
- Allowed and prohibited scope entries.
- Scope check form for a single target.
- Warning when authorization is missing, expired, or cannot be verified.

### Stage Board

- Ten-stage workflow view.
- Required artifacts for each stage.
- High-risk flag for exploitation and post-exploitation.
- Link to Agent Run for execution.

### Evidence

- Evidence ID, stage, skill, tool, target, judgement, and SHA-256.
- Raw-output path.
- Failure records and project-tree audit records.
- No edit or delete action for existing records.

### Artifact

- Current-stage artifact submission form.
- Artifact destination, content, and optional human-approval reference.
- Artifact path, size, SHA-256, and evidence ID after submission.

### Finding

- Finding creation with evidence binding.
- Risk, asset, title, skill, status, and description fields.
- Finding registry list.

### Report

- Generate or regenerate report.
- Show report status and file paths.
- Download final report and supporting report files.
- Display a review reminder: alpha reports are drafts and require human review.

### Agent Run

- Stage selection.
- Agent selection: `manual`, `stub`, or explicit `claude-code`.
- Human-approval reference field for `exploitation` and `post-exploitation`.
- Job status and result.

## 6. API contract

All successful responses use JSON. State-changing requests require a valid local session cookie and CSRF token. All write operations validate project state, authorization, scope, and required human approval before calling the domain layer.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/healthz` | JSON health check and loopback flag |
| `GET` | `/api/session` | Create or refresh local session and return CSRF token |
| `GET` | `/api/projects/<project_id>/stage-board` | Stage list, required artifacts, and high-risk flag |
| `GET` | `/api/agents` | Available agent adapters |
| `GET` | `/api/projects` | List projects under the workspace root |
| `POST` | `/api/projects` | Create an authorized project |
| `GET` | `/api/projects/<project_id>` | Project document and status |
| `GET` | `/api/projects/<project_id>/evidence` | Evidence records |
| `GET` | `/api/projects/<project_id>/findings` | Findings |
| `POST` | `/api/projects/<project_id>/scope/check` | Check one target against project scope |
| `POST` | `/api/projects/<project_id>/artifacts` | Submit one required artifact |
| `POST` | `/api/projects/<project_id>/findings` | Add an evidence-bound finding |
| `POST` | `/api/projects/<project_id>/reports` | Generate or regenerate report |
| `POST` | `/api/projects/<project_id>/runs` | Queue one stage execution job |
| `GET` | `/api/jobs` | List agent jobs |
| `GET` | `/api/jobs/<job_id>` | Show one agent job and result |

The implementation may add endpoints, but it must not remove or repurpose these contract paths without updating this document and the release note.

## 7. CLI contract

```bash
PYTHONPATH=src python3 -m kali_claw --version
PYTHONPATH=src python3 -m kali_claw web --help
PYTHONPATH=src python3 -m kali_claw web serve --help
```

Expected server command:

```bash
PYTHONPATH=src python3 -m kali_claw web serve \
  --root . \
  --host 127.0.0.1 \
  --port 8765
```

Expected browser URL:

```text
http://127.0.0.1:8765/
```

The exact command may be adjusted by the implementation task only if the acceptance documentation and README are updated in the same change.

## 8. Security boundary

1. **Loopback only by default.** A non-loopback bind must be rejected unless a future release explicitly adds a reviewed remote mode.
2. **Same-origin only.** The server does not enable CORS.
3. **Session and CSRF.** State-changing requests require the local session cookie and matching CSRF token; the session expires after 12 hours.
4. **No browser raw command execution.** The UI cannot submit arbitrary shell text.
5. **No direct target access.** The browser does not scan or connect to the target.
6. **No secret storage.** API keys, tokens, and credentials are not persisted in browser storage.
7. **No evidence rewriting.** Evidence and artifacts remain append-only.
8. **No high-risk bypass.** Exploitation and post-exploitation still require a human-approval reference.
9. **No authorization bypass.** Project initialization and stage execution continue to enforce authorization and scope.
10. **No cross-project traversal.** Artifact and evidence paths remain project-relative and validated.
11. **No unbounded previews.** Raw-output previews are size-limited and must not expose secrets without redaction.
12. **Bounded requests and scans.** Request bodies, workspace scans, and active agent jobs are limited to prevent accidental resource exhaustion.
13. **Fail closed.** Missing sandbox support, invalid policy, or server bind failure stops execution rather than downgrading the boundary.
14. **No translation side effects.** The interface language changes display text only; it must not rewrite domain records, evidence, reports, or user input.
15. **No external translation.** All interface strings are local; no translation API request and no external language dependency.
16. **No unredacted unknown errors.** Unknown messages remain untranslated, but the server must redact secrets and credentials before returning them.

The alpha has no multi-user authentication. It is intended for one operator on one local machine. Do not expose the port to another network.

## 9. Acceptance

The implementation is complete only when all of the following pass:

```bash
PYTHONPATH=src python3 -m kali_claw --version
PYTHONPATH=src python3 -m unittest discover -s tests
PYTHONPATH=src python3 -m kali_claw web serve --help
```

Expected version:

```text
kali-claw 0.5.2a1
```

Additional Web UI acceptance requirements:

1. Server startup binds to `127.0.0.1`.
2. `/healthz` returns `ok` and loopback status.
3. `/api/session` returns a CSRF token and sets the local session cookie.
4. Dashboard renders for a local authorized project.
5. Scope check accepts an in-scope target and rejects an out-of-scope target.
6. Stage list shows all ten stages.
7. Artifact submission writes through the existing broker and returns an evidence ID.
8. Evidence list shows the submitted artifact and SHA-256.
9. Finding creation rejects an invalid evidence ID.
10. High-risk stage execution rejects a missing human-approval reference.
11. Report generation creates the expected report files.
12. Non-loopback bind fails closed.
13. State-changing API requests without a valid CSRF token fail.
14. Oversized or non-JSON request bodies fail.
15. No browser write path bypasses the existing service layer.
16. No test claims success for a skipped or unavailable boundary.
17. Opening `/` without `lang` renders `zh-CN`.
18. Opening `/?lang=en-US` renders English interface text.
19. Browser refresh preserves the requested `zh-CN` or `en-US` language.
20. In-app navigation preserves the selected language.
21. An unsupported `lang` value falls back to `zh-CN`.
22. A common validation error and a common CSRF error are localized in both languages.
23. An unknown error message is displayed in its original server-provided form.
24. Project data, artifact content, evidence, finding, and report content remain unchanged after switching language.

## 10. Current status

| Task package | Scope | Status |
|---|---|---|
| P3 | Version and delivery documentation | Complete in this branch |
| P1 | Web backend and local API implementation | Parallel task package |
| P2 | Browser frontend and i18n implementation | Parallel task package |
| P4 | Integration tests and final verification | Parallel task package |

Baseline verification from v0.5.1-alpha:

- Unit and integration tests: `Ran 179 tests / OK (skipped=13)`
- Web UI acceptance: `python3 scripts/verify_web_ui.py` — `24/24 passed`
- JavaScript syntax: `node --check app.js` and `node --check markdown.js` — passed
- Wheel: `kali_claw-0.5.1a1-py3-none-any.whl` built and install-verified in a clean venv
- Wheel SHA-256: `32349a8bb4ab23d1b13089ab18e7055055e602832e9efe914d2aa1b710940c4a`

The v0.5.2-alpha i18n implementation is not claimed complete by this documentation task. Final status is assigned only after P1, P2, and P4 are integrated and rerun. This document remains the authoritative contract for v0.5.2-alpha Web UI scope and acceptance.
