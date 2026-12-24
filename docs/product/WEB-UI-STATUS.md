# Web UI Workbench Status

> Current target: **v0.5.12-alpha** / Python package version `0.5.12a1`.
> Status: **backend, frontend, acceptance, documentation, and version complete and integrated**.
> Primary user: one authorized penetration testing engineer on one local machine.

## 0. v0.5.12-alpha target and status

v0.5.12-alpha hardens authorization decision and delivery trust:

1. **Approval identity binding** — renewal requests and decisions record the effective local system user and numeric UID; a claimed name that does not match the effective user is rejected.
2. **Offline audit verification** — signed authorization audit exports verify offline as JSON or machine-verifiable Markdown, through the API or CLI.
3. **Read-only delivery package** — reports, a privacy-safe evidence index, and the signed audit chain export as one signed ZIP and verify offline.
4. **Bilingual delivery UI** — identity, verification guide, and package controls have Chinese/English parity.

The current branch integrates these changes and passes:

- full unit tests: `Ran 431 tests / OK`
- existing Web UI acceptance: 24/24
- bilingual acceptance: 36/36
- existing v0.5.5 baseline acceptance: 48/48
- existing v0.5.6 coverage-task acceptance: 39/39
- existing v0.5.7 humanized UI acceptance: 12/12
- existing v0.5.8 authorization lifecycle acceptance: 15/15
- existing v0.5.9 authorization observability acceptance: 20/20
- existing v0.5.10 authorization operations regression: 28/28
- existing v0.5.11 renewal approval / signed audit / read-only acceptance: 31/31
- new v0.5.12 approval identity / offline verification / read-only delivery acceptance: 33/33

Delivery artifact:

```text
kali_claw-0.5.12a1-py3-none-any.whl
SHA-256: c74b262603477656591e5fc6ef3c40c11a990ca665ea3592e1d85a1fa6a9e6fe
```

## 0.0. v0.5.11-alpha target and status

v0.5.11-alpha hardens the authorization operations loop:

1. **Pending renewal approval** — renewal requests stay pending until explicit human approval; rejection leaves the active authorization unchanged.
2. **Signed authorization audit export** — export payloads include a payload hash, manifest, HMAC-SHA256 signature, signature status, and verification checklist.
3. **Report read-only mode** — expired or not-yet-valid authorization with a readable record permits existing report viewing/export and blocks new report generation, execution, retest, and new evidence.
4. **Bilingual operations UI** — approval, signed export, and read-only controls have Chinese/English parity.

The current branch integrates these changes and passes:

- full unit tests: `Ran 410 tests / OK`
- existing Web UI acceptance: 24/24
- bilingual acceptance: 36/36
- existing v0.5.5 baseline acceptance: 48/48
- existing v0.5.6 coverage-task acceptance: 39/39
- existing v0.5.7 humanized UI acceptance: 12/12
- existing v0.5.8 authorization lifecycle acceptance: 15/15
- existing v0.5.9 authorization observability acceptance: 20/20
- existing v0.5.10 authorization operations regression: 28/28
- new v0.5.11 renewal approval / signed audit / read-only acceptance: 31/31

Delivery artifact:

```text
kali_claw-0.5.11a1-py3-none-any.whl
SHA-256: 822a6c359709afd0e40451fb24b2c662bec355941c69918c4513ef049d056e22
```

## 0.0. v0.5.10-alpha target and status

v0.5.10-alpha closes the authorization operations loop:

1. **Authorization renewal** — create a new project-local authorization record while preserving the previous record.
2. **Renewal audit event** — append `authorization-renewed` to the existing hash-chained authorization audit log.
3. **Authorization audit export** — export the validated audit chain as JSON or Markdown.
4. **Report boundary** — expired authorization blocks target interaction and retest, but keeps evidence-based report generation and export available.
5. **Bilingual operations UI** — Dashboard and Project Overview show the boundary and renewal controls.

The current branch integrates these changes and passes:

- full unit tests: `Ran 391 tests / OK`
- existing Web UI acceptance: 24/24
- bilingual acceptance: 36/36
- existing v0.5.5 baseline acceptance: 48/48
- existing v0.5.6 coverage-task acceptance: 39/39
- existing v0.5.7 humanized UI acceptance: 12/12
- existing v0.5.8 authorization lifecycle acceptance: 15/15
- existing v0.5.9 authorization observability acceptance: 20/20
- new v0.5.10 authorization renewal acceptance: 27/27

Delivery artifact:

```text
kali_claw-0.5.10a1-py3-none-any.whl
SHA-256: b3170efc5b6a2721a909bdd825b59889c3d1ae39e54fe23fa348b08d01b21244
```

## 0.0. v0.5.9-alpha target and status

v0.5.9-alpha adds authorization observability:

1. **Expiring-soon warning** — valid authorization with 60 minutes or less remaining is highlighted without being blocked.
2. **Lifecycle status fields** — status exposes window start, window end, remaining seconds, warning state, and audit summary.
3. **Authorization audit log** — each project records append-only, hash-chained lifecycle events.
4. **Audit privacy boundary** — records contain lifecycle metadata only, never authorization text or local paths.
5. **Bilingual observability UI** — Dashboard and Project Overview show lifecycle and audit data.

The current branch integrates these changes and passes:

- full unit tests: `Ran 371 tests / OK`
- existing Web UI acceptance: 24/24
- bilingual acceptance: 36/36
- existing v0.5.5 baseline acceptance: 48/48
- existing v0.5.6 coverage-task acceptance: 39/39
- existing v0.5.7 humanized UI acceptance: 12/12
- existing v0.5.8 authorization lifecycle acceptance: 15/15
- new v0.5.9 authorization observability acceptance: 20/20

Delivery artifact:

```text
kali_claw-0.5.9a1-py3-none-any.whl
SHA-256: b2e38a618efc0fb61d677d7c16f5df7e0026a88c41caec1d7e2f18ad059b0ffa
```

## 0.0. v0.5.8-alpha target and status

v0.5.8-alpha hardens the authorization lifecycle:

1. **Runtime authorization window** — authorization is checked continuously, not only at project creation.
2. **Authorization mode persistence** — projects record external, web-local, CTF, lab, or profile authorization.
3. **Unique CTF/Lab authorization records** — generated records no longer overwrite each other.
4. **Fail-closed lifecycle states** — not-yet-valid and expired authorizations block execution.

The current branch integrates these changes and passes:

- full unit tests: `Ran 349 tests / OK`
- existing Web UI acceptance: 24/24
- bilingual acceptance: 36/36
- existing v0.5.5 baseline acceptance: 48/48
- existing v0.5.6 coverage-task acceptance: 39/39
- new v0.5.8 authorization lifecycle acceptance: 15/15

Delivery artifact:

```text
kali_claw-0.5.8a1-py3-none-any.whl
SHA-256: 69985a5168ab809267c3641cc5eb8e9fe0d47fdc3c51e26647b30f20ade9992b
```

## 0.0. v0.5.6-alpha target and status

v0.5.6-alpha extends the integrated v0.5.5-alpha browser workbench with two focused workflow closures:

1. **Coverage Tasks** — create, list, and update append-only tasks for uncovered in-scope endpoints.
2. **Evidence Failure boundary** — return sanitized, fail-closed errors for unknown or tampered evidence reads.

Target API:

- `POST /api/projects/{project_id}/coverage/tasks`
- `GET /api/projects/{project_id}/coverage/tasks`
- `POST /api/projects/{project_id}/coverage/tasks/status`
- `GET /api/projects/{project_id}/evidence/{evidence_id}`

The current branch integrates these endpoints and pages. The detailed v0.5.5-alpha sections below describe the preserved implemented baseline; the v0.5.6 contract is defined in this section and in [RELEASE-v0.5.6-alpha](../releases/RELEASE-v0.5.6-alpha.md).

## 0.1. v0.5.6-alpha target scope

- **Coverage Tasks page**:
  - select one uncovered in-scope endpoint;
  - create an append-only task with `asset_id`, `reason`, and `action`;
  - list tasks and status history;
  - update status, for example `open` → `in_progress`;
  - reject unknown assets, duplicate endpoint tasks, and invalid transitions.
- **Evidence Failure page**:
  - show a sanitized error for unknown evidence IDs;
  - show a sanitized error for missing raw output or SHA-256 mismatch;
  - never return `framed_output` or `boundary_nonce` on failure;
  - render the failure with text only.
- **Bilingual contract**:
  - new UI text must exist in both `zh-CN` and `en-US`;
  - language remains URL-based and must not use browser storage.

## 0.2. v0.5.6-alpha acceptance

After integration, the following must pass in addition to the v0.5.5 acceptance set:

```bash
PYTHONPATH=src python3 scripts/verify_web_v056.py
```

Required outcomes:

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

Current observed status on this branch:

```text
kali-claw 0.5.6a1
verify_web_v055.py: 48/48 passed
verify_web_v056.py: 39/39 passed
```

The integrated branch also passes `Ran 336 tests / OK`, Web UI acceptance 24/24, and bilingual acceptance 36/36.

Delivery artifact:

```text
kali_claw-0.5.6a1-py3-none-any.whl
SHA-256: b2b99ace4d5635757ec768f3880392f884dc72a6474ad57bbf9e49fa4bfdc909
```

## 1. Product objective

v0.5.5-alpha keeps the v0.5.4-alpha local, single-user, bilingual browser workbench and adds the missing evidence and asset traceability layer:

1. inspect the deterministic asset graph computed from raw observations;
2. inspect endpoint coverage based on evidence and finding anchors;
3. read one evidence record through a hash-verified, untrusted-output boundary;
4. anchor evidence or findings to computed assets without inventing a second asset model.

The Web UI remains a view and orchestration layer over the existing Python domain model. It does not create a second execution path and does not replace the CLI.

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
  - computed asset graph
  - endpoint coverage
  - untrusted evidence viewer
  - asset anchoring
- A local same-origin JSON API that wraps the existing Python service layer.
- Deterministic Chinese/English interface-language switching.
- A deterministic local fake model used only for full-stage acceptance testing.

### Out of scope for v0.5.5-alpha

- Multi-tenant access.
- Remote network exposure.
- User accounts, roles, or team collaboration.
- TLS termination.
- Direct browser-to-target scanning.
- Browser-side raw shell execution.
- A second agent runtime or a new autonomous execution model.
- Editing or deleting historical evidence, artifacts, anchors, or asset observations.
- Manually authoring an asset hierarchy or a coverage percentage.
- Replacing formal PTES or DJCP deliverables with unreviewed UI output.
- Publishing the Web UI as a hosted service.
- Machine translation, report translation, or automatic language detection.
- Remote model calls during fake model verification.

## 3. Runtime architecture

| Layer | v0.5.5-alpha contract |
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
| Domain logic | Existing `kali_claw` service layer, artifact broker, evidence store, finding registry, report generator, retest service, and asset graph |
| Writes | No browser-side reimplementation of authorization, scope, artifact, evidence, finding, report, retest, or asset logic |
| Secrets | Not stored in the browser and not logged by the Web server |
| High-risk stages | `exploitation` and `post-exploitation` still require human approval |
| Failure mode | Validation, authorization, policy, or boundary failure returns an error; it does not silently retry or downgrade |
| Request limit | JSON bodies 4 MiB; batch multipart bodies 16 MiB; each artifact file 4 MiB |
| Workspace scan | Project discovery is limited to 10,000 directories |
| Agent jobs | At most 4 queued or running agent jobs per server session |

## 4. Interface-language contract

The v0.5.5-alpha UI retains the v0.5.2-alpha language contract:

1. Default language is `zh-CN`.
2. Supported values are exactly `zh-CN` and `en-US`.
3. The URL parameter is `lang` and is case-sensitive.
4. Missing or unsupported values fall back to `zh-CN`.
5. Refresh and in-app navigation preserve the selected language.
6. The URL is the source of truth; no persistent browser-storage preference is added.
7. Navigation, page titles, field labels, buttons, status labels, help text, and common errors are localized.
8. User input, project data, target values, artifact content, evidence records, findings, generated reports, command output, logs, stack traces, and unknown server errors are not translated.
9. Unknown errors retain the post-redaction server message.
10. Language switching has no side effect on authorization, scope, artifact, evidence, finding, report, retest, asset, or anchor state.

## 5. Page contract

v0.5.5-alpha extends the thirteen v0.5.4-alpha pages with three new pages and one cross-page write capability. The complete target page set is:

1. Dashboard
2. Project Overview
3. Stage Board
4. Scope
5. Policy
6. Evidence
7. Artifact
8. Artifact Upload
9. Finding
10. Remediation Retest
11. Report
12. Report Download
13. Agent Run
14. Asset Graph
15. Coverage
16. Untrusted Evidence Viewer

### Dashboard

- Project count
- Current stage
- Evidence count
- Finding count
- Report availability
- Asset graph and coverage summary

### Project Overview

- Project identity
- Authorization state
- Current stage
- Scope summary
- Artifact and evidence status
- Asset graph and coverage summary

### Stage Board

- All ten sequential workflow stages
- Required artifacts per stage
- Current completion state
- High-risk human-approval state

### Scope

- Authorized targets
- In-scope and out-of-scope asset counts
- Scope-check results

### Policy

- Effective sandbox, network, write-path, API-host, and budget boundary
- Read-only; cannot weaken runtime policy

### Evidence

- Evidence list
- Evidence ID, stage, skill, tool, target, judgement, and hash
- Link to the Untrusted Evidence Viewer

### Artifact

- Required artifact state
- Submit path and status

### Artifact Upload

- Single and batch artifact upload
- Destination, size, SHA-256, evidence ID, and result status

### Finding

- Finding list and creation
- Evidence binding
- Asset anchoring field

### Remediation Retest

- Retest list and creation
- Verdict, finding, summary, raw output, and stage

### Report

- Report generation
- Report availability

### Report Download

- Complete report list
- Single report download
- ZIP report download

### Agent Run

- Agent and stage selection
- Job submission and status polling

### Asset Graph

- Deterministic asset hierarchy computed from raw observations
- Asset types: root domain, subdomain, IP, service, app, endpoint
- Parent relation, in-scope state, observation count, source, and anchor count
- Tree and Mermaid views
- Append-only observation log

### Coverage

- In-scope endpoint count
- Tested endpoint count
- Coverage percentage
- Untested endpoint list
- Dangling anchor list
- Anchored out-of-scope asset list
- Anchor count

### Untrusted Evidence Viewer

- Single evidence record selection
- SHA-256 verification result
- Framed raw output with a fresh per-read nonce
- Neutralized forged boundary markers
- Read-only view; no modification to stored evidence

## 6. API contract

The v0.5.5-alpha backend must expose the following additional local same-origin API endpoints. They are contracts for the pending backend task package, not claims that the current branch already implements them.

### 6.1 Asset observation import

`POST /api/projects/{project_id}/assets/observations`

Request:

- one or more raw observations
- optional source label

Response:

- created asset IDs
- updated asset IDs
- conflict list
- total asset count
- observation count

Behavior:

- observations must be a sequence, not a single object
- at least one observation is required
- asset type, dedupe key, and parent relation are computed server-side
- user-supplied asset type or parent is not trusted
- duplicate observations update `last_seen` and observation count
- existing assets are never rewritten
- observations and assets are append-only

### 6.2 Asset list

`GET /api/projects/{project_id}/assets`

Query:

- optional asset type filter
- optional in-scope-only filter

Response:

- asset ID
- type
- value
- parent ID
- in-scope state
- observation count
- sources
- anchor count

### 6.3 Asset graph

`GET /api/projects/{project_id}/assets/graph`

Query:

- `format=json`
- `format=mermaid`
- `format=tree`

Response:

- full append-only graph document or a renderable view

### 6.4 Asset coverage

`GET /api/projects/{project_id}/assets/coverage`

Response:

- in-scope endpoint denominator
- tested endpoint numerator
- coverage percentage
- untested endpoint list
- dangling anchor asset IDs
- anchored out-of-scope asset IDs
- total asset count
- anchor count

Behavior:

- coverage counts only in-scope endpoints with at least one evidence or finding anchor
- running a tool is not sufficient
- out-of-scope anchored assets never enter the denominator
- dangling anchors are reported, not silently discarded

### 6.5 Untrusted evidence view

`GET /api/projects/{project_id}/evidence/{evidence_id}`

Response:

- evidence record
- framed output
- integrity state
- boundary nonce

Behavior:

- the server recomputes the raw output SHA-256 before returning data
- a fresh 128-bit nonce is generated for every read
- forged boundary markers inside the raw output are neutralized
- unknown evidence ID, missing raw file, or hash mismatch returns an error
- the stored raw output and evidence index are never modified
- the browser must render the framed output as text, not as Markdown or executable HTML

### 6.6 Asset anchor

`POST /api/projects/{project_id}/assets/anchor`

Request:

- asset ID
- record type: `evidence` or `finding`
- record ID
- optional note

Behavior:

- the asset must already exist in the computed graph
- the evidence or finding record must already exist
- the anchor log is append-only
- re-anchoring the same triple is idempotent and does not create a duplicate entry
- unknown asset or record ID fails closed

## 7. Security boundaries

v0.5.5-alpha must not bypass:

1. authorization
2. project scope
3. local session and CSRF
4. sandbox policy
5. high-risk human approval
6. append-only evidence
7. append-only asset observations and anchors
8. artifact destination validation
9. report path validation
10. SHA-256 verification
11. untrusted-output framing

Additional boundaries:

- Web server binds to loopback by default and fails closed otherwise.
- Same-origin only; CORS is not enabled.
- Browser does not run raw shell commands.
- Browser does not directly connect to the target.
- Secrets are not stored in browser storage.
- Asset, coverage, evidence, and anchor state is not persisted in `localStorage` or `sessionStorage`.
- Asset type, hierarchy, and coverage are computed server-side.
- Coverage is derived from evidence and finding anchors, not from tool execution history.
- Untrusted raw output is data, not instructions.
- The Untrusted Evidence Viewer uses a fresh nonce per read and neutralizes forged markers.
- The Untrusted Evidence Viewer must render framed output with `textContent` or an equivalent text-only path, not `innerHTML`.
- Reading evidence never modifies the stored file.
- Policy page is read-only.
- Remediation retest records are append-only.
- Fake model is loopback-only and deterministic.
- Unknown errors retain the post-redaction server message.

## 8. Acceptance

The implementation is complete only when all of the following pass:

```bash
PYTHONPATH=src python3 -m kali_claw --version
PYTHONPATH=src python3 -m unittest discover -s tests
PYTHONPATH=src python3 -m kali_claw web serve --help
PYTHONPATH=src python3 scripts/verify_web_ui.py
PYTHONPATH=src python3 scripts/verify_web_i18n.py
PYTHONPATH=src python3 scripts/verify_web_v053.py
PYTHONPATH=src python3 scripts/verify_web_v054.py
PYTHONPATH=src python3 scripts/verify_web_v055.py
PYTHONPATH=src python3 scripts/verify_asset_graph.py
PYTHONPATH=src python3 scripts/verify_evidence_show.py
PYTHONPATH=src python3 scripts/verify_fake_model_multistage.py
PYTHONPATH=src python3 scripts/verify_fake_model_fullstage.py
```

Expected version:

```text
kali-claw 0.5.5a1
```

Additional v0.5.5-alpha acceptance requirements:

1. Asset Graph page imports raw observations and displays only computed assets.
2. Asset Graph page rejects an empty observation list.
3. Asset Graph page never accepts a user-supplied asset type or parent relation.
4. Asset Graph page exposes in-scope and out-of-scope state.
5. Coverage page shows the correct denominator, numerator, and percentage.
6. Coverage page does not count a tool run without an evidence or finding anchor.
7. Coverage page reports dangling anchors and anchored out-of-scope assets.
8. Untrusted Evidence Viewer verifies SHA-256 before returning raw output.
9. Untrusted Evidence Viewer uses a fresh nonce per read.
10. Untrusted Evidence Viewer neutralizes forged boundary markers.
11. Untrusted Evidence Viewer rejects unknown evidence IDs and hash mismatches.
12. Untrusted Evidence Viewer does not modify the stored raw output or evidence index.
13. Asset anchoring accepts only existing assets and existing evidence or finding records.
14. Asset anchoring is append-only and idempotent for the same triple.
15. Existing Web UI, bilingual, v0.5.3, v0.5.4, and fake model acceptance checks remain green.

## 9. Current status

| Task package | Scope | Status |
|---|---|---|
| P1 | Web backend API for asset graph, coverage, untrusted evidence view, and anchoring | Complete |
| P2 | Web frontend pages and bilingual controls | Complete |
| P3 | End-to-end acceptance and full-stage regression | Complete |
| P4 | Version and delivery documentation | Complete |

Domain-layer and CLI foundation already present in the current code baseline:

- `src/kali_claw/assets.py`
- `src/kali_claw/evidence.py`
- `src/kali_claw/untrusted.py`
- `src/kali_claw/cli.py`
- `scripts/verify_asset_graph.py`
- `scripts/verify_evidence_show.py`

Integrated verification:

- Unit and integration tests: `Ran 320 tests / OK (skipped=13)`
- Web UI acceptance: `24/24 passed`
- Bilingual UI acceptance: `36/36 passed`
- v0.5.5 asset-traceability acceptance: `48/48 passed`
- Wheel: `kali_claw-0.5.5a1-py3-none-any.whl` built and install-verified in a clean venv
- Wheel SHA-256: `e7ac54b946a4f41285ea5340f0e1355ccd7a32fbcedd18dcfdd0389ea506534c`

This document remains the authoritative contract for v0.5.5-alpha Web UI scope and acceptance.

## 10. Limitations

- Local single-user alpha.
- No TLS or multi-user authentication.
- Asset graph and coverage are computed from imported observations, not from a live network scan.
- Coverage measures anchored in-scope endpoints, not overall test quality or exploit success.
- Untrusted evidence framing protects the read path; it is not a full sandbox replacement.
- Asset observation and anchor logs are append-only and can grow on large projects.
- Report and evidence content still require human review before formal delivery.
- Fake model verification is deterministic acceptance only.

## 11. Version strategy

Each delivered update increments the final version segment:

```text
v0.5.5-alpha → v0.5.6-alpha
```

Python package versions use the `a1` suffix:

```text
0.5.5a1 → 0.5.6a1
```

Every delivered update must update `VERSION`, `pyproject.toml`, and `src/kali_claw/__init__.py` together, and must update the relevant README, CHANGELOG, quickstart, user guide, status document, and release note.

## 12. Upgrade notes

Existing v0.5.4-alpha projects remain compatible. No project migration is required for the asset graph, coverage, untrusted evidence view, or asset anchoring contract.

Before upgrading, preserve:

- authorization records
- scope records
- artifacts
- evidence index and raw output
- finding registry
- reports
- retest records
- asset graph and observation log

Do not manually edit generated project state while the Web server is running.
