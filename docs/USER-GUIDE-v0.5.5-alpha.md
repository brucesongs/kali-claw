# kali-claw v0.5.5-alpha User Guide

> Status: **documentation and version contract complete; implementation packages pending integration**.
> Release target: **v0.5.5-alpha** / Python package version `0.5.5a1`.
> Primary user: one authorized penetration testing engineer on one local machine.

This guide defines the v0.5.5-alpha product contract, page behavior, API behavior, CLI equivalents, security boundary, and acceptance requirements. It extends the integrated v0.5.4-alpha Web workbench with the computed asset graph, endpoint coverage, untrusted evidence viewer, and asset anchoring capabilities.

## 1. Product objective

kali-claw v0.5.5-alpha keeps the existing authorized, full-cycle workflow and adds the missing evidence-to-asset traceability layer.

The release answers four questions:

1. Which assets did the engagement actually discover?
2. Which in-scope endpoints have evidence or findings anchored to them?
3. Can an engineer read one raw evidence record without treating attacker-controlled text as instructions?
4. Can evidence and findings be bound to a computed asset without inventing a second asset model?

The product remains a local, single-user browser workbench over the existing Python domain layer. It is not a hosted service and not a second execution model.

Together, these four answers reduce two common failure modes: hallucinated asset trees and coverage claims that are not backed by evidence.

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
| Writes | No browser-side reimplementation of authorization, scope, artifact, evidence, finding, report, retest, asset, or anchor logic |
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
- Asset anchoring field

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

The Asset Graph page is the primary way to inspect the computed asset model.

It shows:

- asset ID
- asset type
- value
- parent relation
- in-scope state
- observation count
- sources
- anchor count

It supports:

- raw observation import
- asset type filtering
- in-scope-only filtering
- tree view
- Mermaid view
- JSON export

It does not allow:

- manually creating an asset
- manually selecting an asset type
- manually selecting a parent
- editing or deleting an asset
- editing or deleting an observation

### Coverage

The Coverage page is the primary way to inspect anchor-based process coverage.

It shows:

- in-scope endpoint count
- tested endpoint count
- coverage percentage
- untested endpoint list
- dangling anchor list
- anchored out-of-scope asset list
- anchor count

It does not allow:

- manually entering a coverage percentage
- counting a tool run without an anchor
- counting an out-of-scope asset in the denominator
- silently discarding a dangling anchor

### Untrusted Evidence Viewer

The Untrusted Evidence Viewer is the only browser path for reading one raw evidence record.

It shows:

- evidence record metadata
- integrity state
- SHA-256 verification result
- framed raw output
- boundary nonce

It enforces:

- a fresh nonce for every read
- neutralization of forged boundary markers
- fail-closed behavior for unknown IDs, missing files, or hash mismatches
- read-only behavior; stored evidence is never modified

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

## 7. CLI and verification contract

The browser pages wrap the same domain model that the CLI already exercises.

Asset graph:

```bash
PYTHONPATH=src python3 -m kali_claw asset add \
  --project projects/example-web-test \
  --observation https://example.com/login \
  --source recon

PYTHONPATH=src python3 -m kali_claw asset list \
  --project projects/example-web-test

PYTHONPATH=src python3 -m kali_claw asset graph \
  --project projects/example-web-test \
  --format mermaid

PYTHONPATH=src python3 -m kali_claw asset coverage \
  --project projects/example-web-test
```

Untrusted evidence:

```bash
PYTHONPATH=src python3 -m kali_claw evidence show \
  --project projects/example-web-test \
  --id EV-0001
```

Asset anchoring:

```bash
PYTHONPATH=src python3 -m kali_claw asset anchor \
  --project projects/example-web-test \
  --asset-id "endpoint:https://example.com/login" \
  --evidence EV-0001
```

These commands remain the authoritative domain behavior. The Web UI must not implement a second version of them.

## 8. Security boundaries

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

## 10. Current status

| Task package | Scope | Status |
|---|---|---|
| P1 | Web backend API for asset graph, coverage, untrusted evidence view, and anchoring | Pending integration |
| P2 | Web frontend pages and bilingual controls | Pending integration |
| P3 | End-to-end acceptance and full-stage regression | Pending integration |
| P4 | Version and delivery documentation | Complete |

Domain-layer and CLI foundation already present in the current code baseline:

- `src/kali_claw/assets.py`
- `src/kali_claw/evidence.py`
- `src/kali_claw/untrusted.py`
- `src/kali_claw/cli.py`
- `scripts/verify_asset_graph.py`
- `scripts/verify_evidence_show.py`

## 11. Limitations

- Local single-user alpha.
- No TLS or multi-user authentication.
- Asset graph and coverage are computed from imported observations, not from a live network scan.
- Coverage measures anchored in-scope endpoints, not overall test quality or exploit success.
- Untrusted evidence framing protects the read path; it is not a full sandbox replacement.
- Asset observation and anchor logs are append-only and can grow on large projects.
- Report and evidence content still require human review before formal delivery.
- Fake model verification is deterministic acceptance only.

## 12. Version strategy

Each delivered update increments the final version segment:

```text
v0.5.5-alpha → v0.5.6-alpha
```

Python package versions use the `a1` suffix:

```text
0.5.5a1 → 0.5.6a1
```

Every delivered update must update `VERSION`, `pyproject.toml`, and `src/kali_claw/__init__.py` together, and must update the relevant README, CHANGELOG, quickstart, user guide, status document, and release note.

## 13. Upgrade notes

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
