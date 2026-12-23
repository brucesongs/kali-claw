# kali-claw v0.5.11-alpha Release Note

> Release target: **v0.5.11-alpha** / Python package version `0.5.11a1`.
> Status: backend, frontend, acceptance, documentation, and version complete and integrated.

## 1. Release objective

v0.5.11-alpha hardens the authorization operations loop:

1. renewal becomes a pending request with explicit human approval or rejection;
2. authorization audit export is signed and fail-closed;
3. inactive authorization enters report read-only mode.

This release does not remove or weaken authorization checks.

## 2. Target capabilities

### 2.1 Pending renewal approval

New and changed endpoints:

```text
POST /api/projects/{project_id}/authorization/renew
GET  /api/projects/{project_id}/authorization/renewal-requests
POST /api/projects/{project_id}/authorization/renew/approve
POST /api/projects/{project_id}/authorization/renew/reject
```

Behavior:

- renewal request returns `202` and leaves the active authorization unchanged;
- request state is append-only and hash-chained in `authorization/renewal-requests.jsonl`;
- proposed payload is staged under `authorization/renewal-requests/`;
- approval verifies the staged payload hash before activation;
- approval preserves the prior authorization file;
- rejection does not change the active authorization;
- authorization audit records `authorization-renewal-requested`, `authorization-renewal-approved`, or `authorization-renewal-rejected`.

### 2.2 Signed audit export

The audit export now includes:

- a payload hash;
- a manifest of signed fields;
- an HMAC-SHA256 signature;
- signature status;
- verification checklist;
- the append-only audit records.

The signing key is project-local, created with restrictive permissions, and never returned. The UI verifies the returned hash-chain and signature state before creating JSON or Markdown downloads.

### 2.3 Report read-only mode

For expired or not-yet-valid authorization with a readable record:

- existing report listing and download remain available;
- new report generation is blocked;
- target interaction is blocked;
- retest is blocked;
- new execution evidence is blocked.

For missing, invalid, invalid-window, or hash-mismatch authorization, report read and generation are blocked.

## 3. Web UI

- Adds a pending renewal request table.
- Adds reviewer and approval-note inputs.
- Adds approve and reject actions.
- Adds signed audit export status and verification checklist.
- Adds a report read-only banner.
- Disables target-interaction forms and report generation in read-only mode.
- Keeps bilingual Chinese/English copy.
- Keeps local-only static resources and no browser storage.

## 4. Acceptance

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

## 5. Packaging

Wheel:

```text
kali_claw-0.5.11a1-py3-none-any.whl
```

SHA-256:

```text
822a6c359709afd0e40451fb24b2c662bec355941c69918c4513ef049d056e22
```

## 6. Security and privacy boundaries

This release does not bypass:

- authorization;
- project scope;
- Web session and CSRF;
- sandbox policy;
- high-risk human approval;
- append-only evidence;
- append-only coverage tasks;
- SHA-256 verification;
- untrusted-output framing.

Renewal and audit APIs do not return:

- authorization document content;
- local absolute paths;
- target credentials;
- raw tool output.

## 7. Known limitations

- HMAC-SHA256 export signatures are project-local integrity controls, not legal signatures.
- Moving a project without its signing key prevents local signature verification.
- Authorization timestamps use the local system clock.
- Renewal approval does not verify an external authorization signature.
- Report read-only mode requires a readable authorization record.
- Formal reports still require human review.

## 8. Upgrade guide

From v0.5.10-alpha:

1. install `kali_claw-0.5.11a1-py3-none-any.whl` or update the source checkout;
2. existing projects remain readable;
3. no data migration is required;
4. the project-local audit export key is created on first export;
5. expired projects now enter report read-only mode;
6. renewal requests must be approved before activation.

## 9. Compatibility

- Python: 3.11 or newer
- Runtime dependencies: none
- Web binding: loopback only
- Project schema: unchanged
- Existing project and audit files: compatible

## 10. Documentation

- [Quickstart](../QUICKSTART-v0.5.11-alpha.md)
- [User Guide](../USER-GUIDE-v0.5.11-alpha.md)
- [Web UI Status](../product/WEB-UI-STATUS.md)
- [Workbench MVP Status](../product/WORKBENCH-MVP-STATUS.md)

This document is the authoritative contract for v0.5.11-alpha scope and acceptance.
