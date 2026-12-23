# kali-claw v0.5.11-alpha User Guide

> Release target: **v0.5.11-alpha** / Python package version `0.5.11a1`.

This guide is the user contract for v0.5.11-alpha. It extends v0.5.10-alpha without weakening authorization, scope, session, CSRF, sandbox, human approval, append-only evidence, or SHA-256 verification.

## 1. Product objective

v0.5.11-alpha makes authorization operations auditable and fail closed:

1. renewal cannot activate implicitly;
2. renewal decisions are recorded as request and decision events;
3. audit export is tamper-evident and signed;
4. inactive authorization enters a clear report read-only mode.

## 2. Authorization renewal request

### 2.1 Create a request

```text
POST /api/projects/{project_id}/authorization/renew
```

Input:

- `start_time` — ISO-8601 time with timezone;
- `end_time` — ISO-8601 time with timezone, later than `start_time`;
- `emergency_contact` — optional if the current project already has one;
- `authorization_content` — optional local record content.

The endpoint:

- requires a Web session and CSRF token;
- validates the proposed time window;
- stages the proposed authorization payload under the project directory;
- appends `authorization-renewal-requested` to the authorization audit log;
- returns `202` with request metadata;
- does not update the active authorization.

### 2.2 List requests

```text
GET /api/projects/{project_id}/authorization/renewal-requests
```

The response includes request ID, status, mode, proposed window, request time, and decision metadata. It does not include authorization text or local paths.

### 2.3 Approve

```text
POST /api/projects/{project_id}/authorization/renew/approve
```

Required:

- `request_id`;
- `approved_by`.

Optional:

- `approval_note`.

Approval:

- re-reads the staged payload;
- verifies its SHA-256;
- creates a new project-local authorization record;
- preserves the previous authorization file;
- updates `project.json` and `authorization.md`;
- appends approval events to the request log and authorization audit log;
- returns metadata only.

### 2.4 Reject

```text
POST /api/projects/{project_id}/authorization/renew/reject
```

Required:

- `request_id`;
- `rejected_by`.

Optional:

- `rejection_reason`.

Rejection records the decision and leaves the active authorization unchanged.

## 3. Signed authorization audit export

Export endpoint:

```text
GET /api/projects/{project_id}/authorization/audit/export
```

The response contains:

- schema version;
- event count;
- hash-chain result;
- latest event ID and observation time;
- export time;
- audit records;
- signature status;
- HMAC-SHA256 algorithm;
- verification checklist;
- `integrity` block with payload hash, manifest, and signature.

The project-local signing key is stored with restrictive permissions and is never returned by the API. The signature covers the complete export payload and integrity metadata except the signature value.

Before the UI creates a JSON or Markdown download, it requires:

- `hash_chain_valid = true`;
- `signature_valid = true`.

If either check fails, the UI reports verification failure and does not create the file.

The export is an integrity control, not a legal signature. It does not prove external authorization or provide third-party non-repudiation.

## 4. Report read-only mode

### 4.1 Readable but inactive authorization

For `expired` and `not-yet-valid` authorization with an existing, non-empty, hash-matching authorization file:

| Operation | Allowed |
|---|---:|
| View project status | Yes |
| View evidence and existing reports | Yes |
| Download existing reports | Yes |
| Generate a new report | No |
| Run a stage or tool | No |
| Add execution evidence | No |
| Run a retest | No |

The backend exposes:

```text
report_read_only
report_generation_allowed
report_export_allowed
target_interaction_allowed
new_execution_evidence_allowed
retest_allowed
```

The frontend uses these backend fields. It does not infer read-only status from browser time or authorization status.

### 4.2 Unreadable authorization

For `missing`, `invalid`, `invalid-window`, or `hash-mismatch`:

- report listing and download are blocked;
- report generation is blocked;
- target interaction is blocked;
- retest and new evidence are blocked.

## 5. Web UI changes

v0.5.11-alpha adds:

- a pending renewal request table;
- reviewer and approval-note fields;
- approve and reject actions;
- approval result feedback;
- signed audit export status;
- hash-chain and signature status pills;
- verification checklist;
- a report read-only banner;
- disabled execution, retest, artifact, upload, and report-generation controls in read-only mode.

All new UI text has Chinese and English keys. The UI continues to use `textContent`, local static resources, and no browser storage.

## 6. Acceptance criteria

1. package version is `0.5.11a1`;
2. Web display version is `v0.5.11-alpha`;
3. renewal request requires session and CSRF;
4. a new renewal request does not activate authorization;
5. pending requests are listable without exposing authorization text or paths;
6. approval requires a non-empty reviewer;
7. approval changes the active authorization and preserves the old file;
8. rejection leaves the active authorization unchanged;
9. request and decision events are append-only and hash-chained;
10. audit export requires a session;
11. audit export has a valid HMAC-SHA256 signature and verification checklist;
12. tampering with the export fails verification;
13. expired or not-yet-valid authorization enters report read-only mode;
14. report read-only mode blocks new report generation;
15. report read-only mode preserves existing report download;
16. target interaction, retest, and new evidence remain blocked;
17. Chinese and English keys have parity;
18. local static resources load;
19. the frontend does not use browser storage.

## 7. Verification

Observed on the integrated branch:

```text
full unit tests: Ran 410 tests / OK
verify_web_ui.py: 24/24 passed
verify_web_i18n.py: 36/36 passed
verify_web_v055.py: 48/48 passed
verify_web_v056.py: 39/39 passed
verify_web_v057.py: 12/12 passed
verify_web_v058.py: 15/15 passed
verify_web_v059.py: 20/20 passed
verify_web_v0510.py: 28/28 passed
verify_web_v0511.py: 31/31 passed
ruff check src tests scripts: all checks passed
node --check app.js: passed
node --check i18n.js: passed
wheel installation smoke: kali-claw 0.5.11a1
```

## 8. Limitations

- The signing key is project-local; moving a project without its key makes local signature verification unavailable.
- HMAC-SHA256 does not provide public verifiability or non-repudiation.
- Authorization times use the local system clock.
- The request and audit logs are local to the project.
- Renewal approval records a human decision, not an external authorization signature.
- Existing report download still requires a readable authorization record.
- Formal reports still require human review.

## 9. Upgrade notes

From v0.5.10-alpha:

1. Update the package.
2. Existing projects remain readable.
3. No data migration is required.
4. Existing audit logs remain readable.
5. A project-local signing key is created on first audit export.
6. Previously expired projects now enter report read-only mode instead of allowing new report generation.

## 10. Packaging

Python wheel:

```text
kali_claw-0.5.11a1-py3-none-any.whl
```

SHA-256:

```text
519dd60f54eb9a79faff523015f6b2c4baa9e8ba7cff10047a25ccbd6b2d7b02
```

## 11. Documentation

- [Quickstart](QUICKSTART-v0.5.11-alpha.md)
- [Release Note](releases/RELEASE-v0.5.11-alpha.md)
- [Web UI Status](product/WEB-UI-STATUS.md)
- [Workbench MVP Status](product/WORKBENCH-MVP-STATUS.md)

This document is the authoritative contract for v0.5.11-alpha scope and acceptance.
