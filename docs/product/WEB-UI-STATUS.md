# Web UI Workbench v0.5.3-alpha Status

> Status: **integrated and verified**.
> Release target: **v0.5.3-alpha** / Python package version `0.5.3a1`.
> Primary user: one authorized penetration testing engineer on one local machine.

This document defines the v0.5.3-alpha Web UI scope, page and API contract, security boundary, acceptance requirements, and implementation status. The backend, frontend, validation, and documentation packages have been integrated and rerun.

## 1. Product objective

v0.5.3-alpha keeps the v0.5.2-alpha local, single-user, bilingual browser workbench and closes the remaining browser workflow gaps:

1. inspect the effective runtime policy without weakening it;
2. perform evidence-bound remediation retests from the browser;
3. upload a local artifact file instead of only pasting text;
4. download generated report files safely;
5. verify the real Claude Code adapter across three consecutive stages with the local fake model.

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
  - artifact submission by pasted content or local file upload
  - evidence listing and detail view
  - finding creation and review
  - report generation and download
  - evidence-bound remediation retest
  - agent-run job status
- A local same-origin JSON API that wraps the existing Python service layer.
- Deterministic Chinese/English interface-language switching.
- A deterministic local fake model used only for multi-stage acceptance testing.

### Out of scope for v0.5.3-alpha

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

| Layer | v0.5.3-alpha contract |
|---|---|
| Server | Python 3.11+ standard-library HTTP server; no new runtime dependency |
| Bind address | Default `127.0.0.1`; non-loopback bind must fail closed |
| Port | Default local port, configurable by CLI |
| Workspace | Explicit local root; server discovers projects containing `project.json` |
| Frontend | Static HTML, CSS, and JavaScript served from the package |
| Interface language | `zh-CN` by default; explicit `?lang=zh-CN` or `?lang=en-US` |
| API | Local same-origin JSON API; artifact upload uses bounded multipart form data |
| Session | Local `HttpOnly` / `SameSite=Strict` cookie, 12-hour TTL |
| CSRF | `X-CSRF-Token` on every state-changing request |
| Domain logic | Existing `kali_claw` service layer, artifact broker, evidence store, finding registry, report generator, and retest service |
| Writes | No browser-side reimplementation of authorization, scope, artifact, evidence, finding, report, or retest logic |
| Secrets | Not stored in the browser and not logged by the Web server |
| High-risk stages | `exploitation` and `post-exploitation` still require human approval |
| Failure mode | Validation, authorization, policy, or boundary failure returns an error; it does not silently retry or downgrade |
| Request limit | JSON and multipart bodies are limited to 4 MiB |
| Workspace scan | Project discovery is limited to 10,000 directories |
| Agent jobs | At most 4 queued or running agent jobs per server session |

## 4. Interface-language contract

The v0.5.3-alpha UI retains the v0.5.2-alpha language contract:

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

- Language switch between `zh-CN` and `en-US`.
- Active project selector.
- Project count, current stage, evidence count, finding count, and retest count.
- Create-project form.
- Project queue with client, stage, and authorization state.

### Project Overview

- Project name, client, target type, authorization window, and status.
- Current stage, completed stages, and blocked reason.
- Artifact, evidence, finding, report, and retest counts.
- Link to generated reports.

### Scope

- Authorization metadata and hash.
- Start and end time.
- Emergency contact.
- Allowed and prohibited scope entries.
- Scope check form for one target.
- Warning when authorization is missing, expired, or cannot be verified.

### Policy

- Effective sandbox mode and availability.
- Network mode and API host allowlist.
- Write-path boundary.
- Allowed, denied, and built-in tools.
- Optional budget limit.
- Project scope entries when a project is selected.
- Read-only warning: the page cannot weaken or override `build_policy()`.
- No policy mutation controls.

### Stage Board

- Ten-stage workflow view.
- Required artifacts for each stage.
- High-risk flag for exploitation and post-exploitation.
- Link to Agent Run for execution.
- Link to Artifact submission for the current stage.

### Evidence

- Evidence ID, stage, skill, tool, target, judgement, and SHA-256.
- Raw-output path and bounded preview.
- Failure records and project-tree audit records.
- Retest evidence appears with stage `remediation-retest`.
- No edit or delete action for existing records.

### Artifact

- Current-stage artifact submission.
- Two input modes:
  1. paste UTF-8 artifact content;
  2. upload one local UTF-8 artifact file.
- Artifact destination is restricted to the current stage's required artifact.
- Optional or required human-approval reference for high-risk stages.
- Artifact path, size, SHA-256, and evidence ID after submission.
- Duplicate and out-of-bounds destinations are rejected.

### Finding

- Finding creation with evidence binding.
- Risk, asset, title, skill, status, and description fields.
- Finding registry list.
- Retest verdict and latest evidence reference when present.

### Report

- Generate or regenerate report.
- Show report status and generated file paths.
- Download `final-report.md`.
- Display a review reminder: alpha reports are drafts and require human review.

### Remediation Retest

- Select one finding that is eligible for retest.
- Select one verdict:
  - `remediated`
  - `still-vulnerable`
  - `not-verified`
- Enter a non-empty result summary.
- Paste the raw verification output; the server writes it as evidence-managed raw output.
- Submit the retest with CSRF protection.
- Show retest ID, finding ID, verdict, evidence ID, result path, and project stage.
- No edit or delete action for existing retests.

### Agent Run

- Stage selection.
- Agent selection: `manual`, `stub`, or explicit `claude-code`.
- Human-approval reference field for `exploitation` and `post-exploitation`.
- Job status and result.

## 6. API contract

All successful JSON responses use JSON. State-changing requests require a valid local session cookie and CSRF token. Artifact upload uses bounded `multipart/form-data`; all other write requests use `application/json`. Every write operation validates project state, authorization, scope, policy, and required human approval before calling the domain layer.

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
| `GET` | `/api/projects/<project_id>/findings` | Findings |
| `POST` | `/api/projects/<project_id>/findings` | Add an evidence-bound finding |
| `GET` | `/api/projects/<project_id>/retests` | Remediation retest records |
| `POST` | `/api/projects/<project_id>/retests` | Add an evidence-bound retest |
| `POST` | `/api/projects/<project_id>/reports` | Generate or regenerate report |
| `GET` | `/api/projects/<project_id>/reports/<report_file>` | Download one whitelisted generated report |
| `POST` | `/api/projects/<project_id>/runs` | Queue one stage execution job |
| `GET` | `/api/jobs` | List agent jobs |
| `GET` | `/api/jobs/<job_id>` | Show one agent job and result |

The implementation may add endpoints, but it must not remove or repurpose these contract paths without updating this document and the release note.

### 6.1 Artifact upload contract

`POST /api/projects/<project_id>/artifacts/upload` accepts exactly one file and these form fields:

- `stage`
- `destination`
- `file`
- `human_approval`, only when required by a high-risk stage

Rules:

1. Total request size is limited to 4 MiB.
2. The file must be UTF-8 text because v0.5.3 artifacts are Markdown or JSON.
3. `destination` must exactly match a required artifact for the current stage.
4. The server chooses the final project-relative path; the client cannot supply an arbitrary path.
5. Existing artifacts are never overwritten.
6. The artifact broker re-reads the stored file, computes SHA-256 and size, and binds the artifact to evidence.
7. A high-risk stage without human approval fails closed.
8. A failed evidence binding must not leave an untracked artifact.

### 6.2 Report download contract

`GET /api/projects/<project_id>/reports/<report_file>` allows only:

- `final-report.md`

Rules:

1. The report must already have been generated.
2. The response uses `text/markdown; charset=utf-8`.
3. The response uses an attachment disposition with the whitelisted filename.
4. Path traversal, absolute paths, encoded paths, and unknown filenames are rejected.
5. The endpoint does not read arbitrary local files.
6. Downloading does not modify the project or report.

### 6.3 Remediation retest contract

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
PYTHONPATH=src python3 -m kali_claw web serve \
  --root . \
  --host 127.0.0.1 \
  --port 8765
```

Inspect policy from the CLI:

```bash
PYTHONPATH=src python3 -m kali_claw policy show
PYTHONPATH=src python3 -m kali_claw policy show --project projects/example-web-test
```

Run remediation retest from the CLI:

```bash
PYTHONPATH=src python3 -m kali_claw retest run --help
```

Start the local fake model:

```bash
PYTHONPATH=src python3 -m kali_claw fake-model serve \
  --host 127.0.0.1 \
  --port 0
```

The v0.5.3-alpha acceptance target adds:

```bash
PYTHONPATH=src python3 scripts/verify_fake_model_multistage.py
```

The multi-stage verifier must use a temporary project, the local fake model, and the real Claude Code CLI adapter. It must cover `recon`, `asset-mapping`, and `threat-model`, required artifacts, evidence binding, and stage advancement. It must not contact a real target or remote model.

## 8. Security boundary

1. **Loopback only by default.** A non-loopback bind must be rejected.
2. **Same-origin only.** The server does not enable CORS.
3. **Session and CSRF.** State-changing requests require the local session cookie and matching CSRF token.
4. **No browser raw command execution.** The UI cannot submit arbitrary shell text.
5. **No direct target access.** The browser does not scan or connect to the target.
6. **No secret storage.** API keys, tokens, and credentials are not persisted in browser storage.
7. **No policy weakening.** The Policy page is read-only and cannot change sandbox, network, write, API-host, or budget boundaries.
8. **No authorization or scope bypass.** Project creation, stage execution, artifact submission, retest, and report operations continue to enforce authorization and scope.
9. **No high-risk bypass.** Exploitation and post-exploitation require human approval.
10. **No evidence rewriting.** Evidence, artifacts, and retests remain append-only.
11. **No arbitrary file read.** Artifact upload is bounded to stage-required destinations; report download is whitelist-only.
12. **No artifact overwrite.** Existing artifact destinations are rejected.
13. **No cross-project traversal.** Project, artifact, evidence, report, and retest paths remain project-relative and validated.
14. **No unbounded previews.** Raw-output previews are size-limited and must not expose secrets without redaction.
15. **No translation side effects.** Language changes display text only.
16. **No external translation.** All interface strings are local.
17. **No remote model in fake model verification.** The fake model is deterministic, loopback-only, and uses a dummy credential.
18. **Fail closed.** Missing sandbox support, invalid policy, oversized upload, invalid path, or server bind failure stops execution rather than downgrading the boundary.

The alpha has no multi-user authentication. It is intended for one operator on one local machine. Do not expose the port to another network.

## 9. Acceptance

The implementation is complete only when all of the following pass:

```bash
PYTHONPATH=src python3 -m kali_claw --version
PYTHONPATH=src python3 -m unittest discover -s tests
PYTHONPATH=src python3 -m kali_claw web serve --help
PYTHONPATH=src python3 scripts/verify_web_ui.py
PYTHONPATH=src python3 scripts/verify_web_i18n.py
PYTHONPATH=src python3 scripts/verify_web_v053.py
PYTHONPATH=src python3 scripts/verify_fake_model_multistage.py
```

Expected version:

```text
kali-claw 0.5.3a1
```

Additional v0.5.3-alpha acceptance requirements:

1. Policy page shows the effective boundary and sandbox availability.
2. Policy page has no mutation control and no API that weakens the policy.
3. Artifact upload submits a required artifact and returns path, size, SHA-256, and evidence ID.
4. Artifact upload rejects an oversized, non-UTF-8, duplicate, or out-of-stage destination.
5. Artifact upload rejects a high-risk stage without human approval.
6. Report download serves each whitelisted generated report as Markdown.
7. Report download rejects path traversal and unknown report filenames.
8. Remediation retest rejects an invalid verdict, invalid finding, empty summary, or wrong project stage.
9. Remediation retest creates evidence and updates the finding state.
10. Remediation retest completes the project after the required result is recorded.
11. Existing Web UI and bilingual acceptance checks remain green.
12. Fake model multi-stage verification completes three consecutive stages with the real Claude Code adapter.
13. Fake model verification records required artifacts, evidence, and stage advancement.
14. No test claims success for a skipped or unavailable boundary.

## 10. Current status

| Task package | Scope | Status |
|---|---|---|
| P1 | Web backend API for policy, upload, retest, and report download | Complete |
| P2 | Web frontend pages and bilingual controls | Complete |
| P3 | End-to-end acceptance and fake model multi-stage verification | Complete |
| P4 | Version and delivery documentation | Complete |

Integrated verification:

- Unit and integration tests: `Ran 216 tests / OK (skipped=13)`
- Web UI acceptance: `python3 scripts/verify_web_ui.py` — `24/24 passed`
- Bilingual UI acceptance: `python3 scripts/verify_web_i18n.py` — `36/36 passed`
- v0.5.3 Web closure acceptance: `python3 scripts/verify_web_v053.py` — `50/50 passed`
- Fake model multi-stage acceptance: `python3 scripts/verify_fake_model_multistage.py` — `22/22 passed`
- JavaScript syntax: `app.js`, `i18n.js`, and `markdown.js` — passed
- Wheel: `kali_claw-0.5.3a1-py3-none-any.whl` built and install-verified in a clean venv
- Wheel SHA-256: `027670b828623d120e447df5b29c205f493373c6e38bd1f62a0fea3115416649`

## 11. Limitations

- Local single-user alpha; no remote deployment.
- No TLS or multi-user authentication.
- Artifact upload supports one UTF-8 text file per submission.
- Report download supports only the whitelisted `report/final-report.md`.
- Policy inspection is read-only and does not create a remote-management capability.
- Remediation retest is operator-driven; it does not autonomously decide that a finding is fixed.
- Generated reports remain drafts requiring human review.
- Fake model verification is a test harness, not a production model provider.
- Interface-language switching only; no report translation or machine translation.

## 12. Version strategy

Each delivered update increments the final version segment:

```text
v0.5.3-alpha → v0.5.4-alpha
```

Python package versions use the `a1` suffix:

```text
0.5.3a1 → 0.5.4a1
```

Every delivered update must update `VERSION`, `pyproject.toml`, and `src/kali_claw/__init__.py` together, and must update the relevant README, CHANGELOG, quickstart, user guide, status document, and release note.

## 13. Upgrade notes

Existing v0.5.2-alpha projects remain compatible. No project migration is required for policy inspection, artifact upload, report download, or remediation retest.

Before upgrading, preserve:

- authorization records
- scope records
- artifacts
- evidence index and raw output
- finding registry
- reports
- retest records

Do not manually edit generated project state while the Web server is running.
