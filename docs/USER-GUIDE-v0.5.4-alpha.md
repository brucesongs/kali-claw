# kali-claw v0.5.4-alpha User Guide

> Target: local single-user Web UI delivery closure
> Version: `v0.5.4-alpha` / Python package `0.5.4a1`
> Primary user: one authorized penetration testing engineer on one local machine

This guide defines the v0.5.4-alpha browser workflow and safety contract. It extends the v0.5.3-alpha bilingual workbench with batch artifact upload, a complete report list, single report download, ZIP report download, and full-stage fake model verification.

Current documentation status: version and delivery contract complete; implementation packages are pending integration. This guide describes the target behavior, not an already-verified implementation.

## 1. Product objective

v0.5.4-alpha keeps the local, single-user, bilingual browser workbench and closes the remaining delivery loop:

1. submit all missing required artifacts for one stage in a single bounded request;
2. inspect the complete generated report set;
3. download one report safely;
4. download a fixed-name ZIP report bundle;
5. verify the full ten-stage authorized workflow with the local deterministic fake model.

The Web UI remains a view and orchestration layer over the existing CLI domain model. It does not create a second execution path and does not replace the CLI.

## 2. Scope and non-goals

### In scope

- One workspace root per server session.
- Project discovery and selection under that root.
- Local browser UI for:
  - project summary and stage state
  - authorization and scope view
  - effective policy inspection
  - skill recommendations and prompts
  - stage execution controls
  - batch artifact upload
  - evidence listing and detail view
  - finding creation and review
  - complete report list
  - single report download
  - ZIP report download
  - evidence-bound remediation retest
  - agent-run job status
- A local same-origin JSON API that wraps the existing Python service layer.
- Deterministic Chinese/English interface-language switching.
- A deterministic local fake model used only for full-stage acceptance testing.

### Out of scope for v0.5.4-alpha

- Multi-tenant access.
- Remote network exposure.
- User accounts, roles, or team collaboration.
- TLS termination.
- Direct browser-to-target scanning.
- Browser-side raw shell execution.
- A second agent runtime or a new autonomous execution model.
- Editing or deleting historical evidence or artifacts.
- Replacing formal PTES or DJCP deliverables with unreviewed UI output.
- Publishing the Web UI as a hosted service.
- Machine translation, report translation, or automatic language detection.
- Remote model calls during fake model verification.

## 3. Runtime architecture

| Layer | v0.5.4-alpha contract |
|---|---|
| Server | Python 3.11+ standard-library HTTP server; no new runtime dependency |
| Bind address | Default `127.0.0.1`; non-loopback bind must fail closed |
| Port | Default local port, configurable by CLI |
| Workspace | Explicit local root; server discovers projects containing `project.json` |
| Frontend | Static HTML, CSS, and JavaScript served from the package |
| Interface language | `zh-CN` by default; explicit `?lang=zh-CN` or `?lang=en-US` |
| API | Local same-origin JSON API; batch upload uses bounded multipart form data |
| Session | Local `HttpOnly` / `SameSite=Strict` cookie, 12-hour TTL |
| CSRF | `X-CSRF-Token` on every state-changing request |
| Domain logic | Existing `kali_claw` service layer, artifact broker, evidence store, finding registry, report generator, and retest service |
| Writes | No browser-side reimplementation of authorization, scope, artifact, evidence, finding, report, or retest logic |
| Secrets | Not stored in the browser and not logged by the Web server |
| High-risk stages | `exploitation` and `post-exploitation` still require human approval |
| Failure mode | Validation, authorization, policy, or boundary failure returns an error; it does not silently retry or downgrade |
| Request limit | JSON bodies 4 MiB; batch multipart bodies 16 MiB; each artifact file 4 MiB |
| Workspace scan | Project discovery is limited to 10,000 directories |
| Agent jobs | At most 4 queued or running agent jobs per server session |

## 4. Interface-language contract

The v0.5.4-alpha UI retains the v0.5.2-alpha language contract:

1. Default language is `zh-CN`.
2. Supported values are exactly `zh-CN` and `en-US`.
3. The URL parameter is `lang` and is case-sensitive.
4. Missing or unsupported values fall back to `zh-CN`.
5. Refresh and in-app navigation preserve the selected language.
6. The URL is the source of truth; no persistent browser-storage preference is added.
7. Navigation, page titles, field labels, buttons, status labels, help text, and common errors are localized.
8. User input, project data, target values, artifact content, evidence records, findings, generated reports, command output, logs, stack traces, and unknown server errors are not translated.
9. Unknown errors retain the post-redaction server message.
10. Language switching has no side effect on authorization, scope, CSRF, sandbox, policy, artifact, evidence, finding, report, or retest state.

## 5. Page contract

### Dashboard

- Language switch.
- Project count.
- Current selected project.
- Current stage.
- Evidence count.
- Finding count.
- Report availability.
- Agent job status.

### Project Overview

- Project identity.
- Authorization status.
- Scope summary.
- Current stage.
- Completed stages.
- Blocked state and reason.
- Next action.

### Stage Board

- All ten sequential stages.
- Required artifact paths.
- Missing artifact state.
- High-risk approval requirement.
- Current stage marker.

### Scope

- Authorization status.
- Scope entries.
- One-target scope check.
- In-scope and out-of-scope results.

### Policy

- Effective sandbox mode and availability.
- Network mode.
- API host allowlist.
- Write-path boundary.
- Allowed, denied, and built-in tools.
- Optional budget.
- High-risk stage list.
- Human approval requirement.

The page is read-only.

### Evidence

- Evidence ID.
- Stage.
- Skill and tool.
- Target.
- Result summary.
- Judgement.
- Hash.
- Raw-output preview.

### Artifact Upload

- Single file upload.
- Batch file upload.
- Current stage.
- Destination list.
- File size.
- UTF-8 validation.
- High-risk human approval field.
- Submission result with path, size, SHA-256, and evidence ID.

### Finding

- Finding ID.
- Title.
- Severity.
- Evidence references.
- Status.
- Remediation summary.

### Report

- Generate or regenerate report.
- Complete report list.
- Availability, size, and SHA-256 for each report.
- Single report download.
- ZIP report download.
- Markdown preview for `final-report.md`.

### Remediation Retest

- Finding selection.
- Verdict selection.
- Result summary.
- Raw output.
- Human approval for high-risk stages.
- Retest record list.

### Agent Run

- Stage selection.
- Agent selection: `manual`, `stub`, or explicit `claude-code`.
- Human-approval reference for `exploitation` and `post-exploitation`.
- Job status and result.

## 6. API contract

All successful JSON responses use JSON. State-changing requests require a valid local session cookie and CSRF token. Batch artifact upload uses bounded `multipart/form-data`; all other write requests use `application/json`. Every write operation validates project state, authorization, scope, policy, and required human approval before calling the domain layer.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/healthz` | JSON health check and loopback flag |
| `GET` | `/api/session` | Create or refresh local session and return CSRF token |
| `GET` | `/api/agents` | Available agent adapters |
| `GET` | `/api/projects` | List projects under the workspace root |
| `POST` | `/api/projects` | Create an authorized project |
| `GET` | `/api/projects/<project_id>` | Project document and status |
| `GET` | `/api/projects/<project_id>/stage-board` | Stage list, required artifacts, and high-risk flag |
| `POST` | `/api/projects/<project_id>/scope/check` | Check one target against project scope |
| `GET` | `/api/projects/<project_id>/policy` | Effective runtime policy and sandbox availability |
| `GET` | `/api/projects/<project_id>/evidence` | Evidence records |
| `POST` | `/api/projects/<project_id>/artifacts` | Submit one required artifact from pasted content |
| `POST` | `/api/projects/<project_id>/artifacts/upload` | Submit one required artifact from a local file upload |
| `POST` | `/api/projects/<project_id>/artifacts/batch` | Submit all missing required artifacts for one stage |
| `GET` | `/api/projects/<project_id>/findings` | Findings |
| `POST` | `/api/projects/<project_id>/findings` | Add an evidence-bound finding |
| `GET` | `/api/projects/<project_id>/retests` | Remediation retest records |
| `POST` | `/api/projects/<project_id>/retests` | Add an evidence-bound retest |
| `POST` | `/api/projects/<project_id>/reports` | Generate or regenerate report |
| `GET` | `/api/projects/<project_id>/reports` | List the complete fixed report set |
| `GET` | `/api/projects/<project_id>/reports/<report_file>` | Download one whitelisted generated report |
| `GET` | `/api/projects/<project_id>/reports/archive` | Download a fixed-name ZIP report bundle |
| `POST` | `/api/projects/<project_id>/runs` | Queue one stage execution job |
| `GET` | `/api/jobs` | List agent jobs |
| `GET` | `/api/jobs/<job_id>` | Show one agent job and result |

The implementation may add endpoints, but it must not remove or repurpose these contract paths without updating this document and the release note.

### 6.1 Batch artifact upload contract

`POST /api/projects/<project_id>/artifacts/batch` accepts:

- `stage`
- repeated `destination` fields
- repeated `file` fields in the same order as `destination`
- `human_approval`, only when required by a high-risk stage

Rules:

1. Total request size is limited to 16 MiB.
2. Each file is limited to 4 MiB.
3. Each file must be UTF-8 text.
4. The number of `destination` and `file` fields must match.
5. Destinations must be exactly the currently missing required artifacts for the selected stage.
6. No extra destination is allowed.
7. No duplicate destination is allowed.
8. No duplicate content hash is allowed inside the same batch.
9. Existing artifacts are never overwritten.
10. The server chooses the final project-relative path; the client cannot supply an arbitrary path.
11. A high-risk stage without human approval fails closed.
12. Validation and storage are all-or-nothing: any failure rejects the entire batch and leaves no untracked artifact.
13. The artifact broker re-reads each stored file, computes SHA-256 and size, and binds the artifact to evidence.
14. A failed evidence binding must not leave an untracked artifact.

### 6.2 Report list contract

`GET /api/projects/<project_id>/reports` returns metadata for exactly:

- `artifact-trail.md`
- `remediation-plan.md`
- `retest-results.md`
- `final-report.md`

For each report:

- availability
- size in bytes
- SHA-256
- downloadable state

The response must not contain:

- absolute local paths
- authorization file paths
- secrets
- credentials
- arbitrary local files outside the project report directory

### 6.3 Single report download contract

`GET /api/projects/<project_id>/reports/<report_file>` allows only:

- `artifact-trail.md`
- `remediation-plan.md`
- `retest-results.md`
- `final-report.md`

Rules:

1. The report must already have been generated.
2. The response uses `text/markdown; charset=utf-8`.
3. The response uses an attachment disposition with the whitelisted filename.
4. Path traversal, absolute paths, encoded paths, unknown filenames, and symlinks outside the project report directory are rejected.
5. The endpoint does not read arbitrary local files.
6. Downloading does not modify the project or report.

### 6.4 ZIP report download contract

`GET /api/projects/<project_id>/reports/archive`:

1. uses the fixed response filename `kali-claw-report.zip`
2. uses `application/zip`
3. is generated on the fly
4. contains only the whitelisted report files that exist
5. contains `manifest.json` with filename, size, and SHA-256
6. does not include authorization files, secrets, credentials, raw evidence, or project-external files
7. does not modify project state
8. does not write the ZIP into the project tree
9. rejects any path traversal or symlink outside the project report directory

### 6.5 Remediation retest contract

`POST /api/projects/<project_id>/retests` accepts:

- `finding_id`
- `verdict`: `remediated`, `still-vulnerable`, or `not-verified`
- `result_summary`
- `raw_output`
- optional `operator`

Rules:

1. The project must be in `remediation-retest` or the equivalent terminal retest state.
2. The finding must exist and must not be closed as false-positive or rejected.
3. The verdict is validated before any state change.
4. The result summary must be non-empty.
5. The raw output is written through the evidence store and bound to the retest record.
6. The retest index and finding state are updated only after evidence is accepted.
7. Existing retests are never edited or deleted.

## 7. CLI and verification contract

Start the Web workbench:

```bash
PYTHONPATH=src python3 -m kali_claw web serve --help
```

Run the target verification after implementation integration:

```bash
PYTHONPATH=src python3 scripts/verify_web_v054.py
PYTHONPATH=src python3 scripts/verify_fake_model_fullstage.py
```

These scripts do not exist in the documentation-only task package. They are the required integration targets.

## 8. Security boundaries

v0.5.4-alpha must not bypass:

- authorization
- project scope
- local session and CSRF
- sandbox policy
- high-risk human approval
- append-only evidence
- artifact destination validation
- report path validation

Additional boundaries:

1. **Loopback-only.** The Web server binds to `127.0.0.1`, `localhost`, or `::1` only; non-loopback binding fails closed.
2. **Same-origin only.** CORS is not enabled; cross-origin `Origin` and `Sec-Fetch-Site` values are rejected.
3. **CSRF-protected writes.** Every state-changing request requires the local session cookie and `X-CSRF-Token`.
4. **No raw shell from browser.** The browser does not execute raw shell commands.
5. **No direct target connection.** The browser does not directly connect to the target system.
6. **No browser secret storage.** API keys, tokens, and credentials are not stored in `localStorage`, `sessionStorage`, or cookies other than the local session.
7. **Bounded uploads.** Batch requests are 16 MiB maximum and each file is 4 MiB maximum.
8. **Path-safe reports.** Report list, single download, and ZIP download are whitelist-only and reject path traversal.
9. **No ZIP persistence.** The ZIP archive is generated on the fly and is not written into the project tree.
10. **No policy mutation.** Policy is read-only.
11. **Append-only evidence.** Existing evidence and artifacts cannot be edited or deleted.
12. **High-risk approval.** `exploitation` and `post-exploitation` always require human approval.
13. **Fail closed.** Missing sandbox support, invalid policy, oversized upload, invalid path, or server bind failure stops execution rather than downgrading the boundary.

## 9. Acceptance

The implementation is complete only when all of the following pass:

```bash
PYTHONPATH=src python3 -m kali_claw --version
PYTHONPATH=src python3 -m unittest discover -s tests
PYTHONPATH=src python3 -m kali_claw web serve --help
PYTHONPATH=src python3 scripts/verify_web_ui.py
PYTHONPATH=src python3 scripts/verify_web_i18n.py
PYTHONPATH=src python3 scripts/verify_web_v053.py
PYTHONPATH=src python3 scripts/verify_web_v054.py
PYTHONPATH=src python3 scripts/verify_fake_model_multistage.py
PYTHONPATH=src python3 scripts/verify_fake_model_fullstage.py
```

Expected version:

```text
kali-claw 0.5.4a1
```

Additional v0.5.4-alpha acceptance requirements:

1. Batch upload submits every currently missing required artifact for one stage.
2. Batch upload rejects duplicate, oversized, non-UTF-8, extra, out-of-stage, or unapproved submissions.
3. Any batch failure leaves no partially committed artifact or evidence.
4. Report list shows all four fixed reports with availability, size, and SHA-256.
5. Single report download serves each whitelisted generated report as Markdown.
6. Single report download rejects path traversal and unknown report filenames.
7. ZIP download contains only whitelisted reports and a generated manifest.
8. ZIP download does not modify project state or persist an archive in the project tree.
9. Full-stage fake model verification covers all ten stages and reaches terminal state.
10. Existing Web UI, bilingual, and v0.5.3 acceptance checks remain green.

## 10. Current status

| Task package | Scope | Status |
|---|---|---|
| P1 | Web backend API for batch upload and report delivery | Pending |
| P2 | Web frontend pages and bilingual controls | Pending |
| P3 | End-to-end acceptance and full-stage fake model verification | Pending |
| P4 | Version and delivery documentation | Complete |

Baseline from integrated v0.5.3-alpha:

- Unit and integration tests: `Ran 216 tests / OK (skipped=13)`
- Web UI acceptance: `24/24 passed`
- Bilingual UI acceptance: `36/36 passed`
- v0.5.3 Web closure acceptance: `50/50 passed`
- Fake model multi-stage acceptance: `22/22 passed`

These baseline results do not prove v0.5.4-alpha implementation. They are retained only to show the starting point.

## 11. Limitations

- Local single-user alpha.
- No TLS or multi-user authentication.
- Batch upload supports only current-stage required UTF-8 text artifacts.
- Report list and download support only the four fixed report filenames.
- ZIP download is not a signed client deliverable.
- Policy inspection is read-only.
- Remediation retest is operator-driven.
- Generated reports remain drafts requiring human review.
- Fake model verification is deterministic acceptance only.

## 12. Version strategy

Each delivered update increments the final version segment:

```text
v0.5.4-alpha → v0.5.5-alpha
```

Python package versions use the `a1` suffix:

```text
0.5.4a1 → 0.5.5a1
```

Every delivered update must update `VERSION`, `pyproject.toml`, and `src/kali_claw/__init__.py` together, and must update the relevant README, CHANGELOG, quickstart, user guide, status document, and release note.

## 13. Upgrade notes

Existing v0.5.3-alpha projects remain compatible. No project migration is required for batch upload, report list, single download, or ZIP download.

Before upgrading, preserve:

- authorization records
- scope records
- artifacts
- evidence index and raw output
- finding registry
- reports
- retest records

Do not manually edit generated project state while the Web server is running.
