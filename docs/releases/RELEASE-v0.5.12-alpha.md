# kali-claw v0.5.12-alpha Release Note

> Release target: **v0.5.12-alpha** / Python package version `0.5.12a1`.
> Status: backend, frontend, acceptance, documentation, and version complete and integrated.

## 1. Release objective

v0.5.12-alpha hardens authorization decision and delivery trust:

1. renewal approvals and rejections are bound to the effective local system user and UID;
2. signed authorization audit exports verify offline as JSON or Markdown;
3. reports, a privacy-safe evidence index, and the signed audit chain export as a verifiable read-only package.

This release does not remove or weaken authorization checks.

## 2. Target capabilities

### 2.1 Approval identity binding

New endpoint:

```text
GET /api/projects/{project_id}/authorization/approval-identity
```

Behavior:

- derives the effective account name and UID;
- verifies that the account resolves to the UID;
- returns non-secret HMAC key metadata;
- disables UI approval until identity and key checks pass;
- rejects a renewal decision whose claimed name does not match the effective user;
- records requester, approver, and rejector identity type and UID.

### 2.2 Offline audit verification

New and changed CLI:

```text
kali-claw authorization-audit verify
```

New and changed API:

```text
GET  /api/projects/{project_id}/authorization/audit/export?format=markdown
POST /api/projects/{project_id}/authorization/audit/verify
```

Verification covers:

- payload SHA-256;
- HMAC-SHA256 signature;
- complete event hash chain;
- event count;
- latest event ID.

Markdown exports include a machine-verifiable envelope, not only human-readable text.

### 2.3 Read-only delivery package

New Web endpoints:

```text
GET /api/projects/{project_id}/reports/read-only-package
GET /api/projects/{project_id}/reports/read-only-package/download
```

New CLI:

```text
kali-claw delivery export
kali-claw delivery verify
```

The package contains:

- signed delivery manifest;
- signed authorization audit export;
- privacy-safe evidence index;
- generated report files.

The package excludes:

- HMAC key bytes;
- raw tool output;
- authorization document content;
- target credentials;
- local absolute paths.

## 3. Web UI

- Adds an approval identity panel.
- Adds key ID, fingerprint, algorithm, and binding status.
- Disables renewal decisions until identity binding is valid.
- Adds an offline verification guide export.
- Adds a read-only delivery package panel.
- Shows package hash and signature status.
- Shows the package file manifest.
- Adds bilingual Chinese/English copy.
- Keeps local-only static resources and no browser storage.

## 4. Acceptance

Observed on the integrated branch:

```text
full unit tests: Ran 430 tests / OK
verify_web_ui.py: 24/24 passed
verify_web_i18n.py: 36/36 passed
verify_web_v055.py: 48/48 passed
verify_web_v056.py: 39/39 passed
verify_web_v057.py: 12/12 passed
verify_web_v058.py: 15/15 passed
verify_web_v059.py: 20/20 passed
verify_web_v0510.py: 28/28 passed
verify_web_v0511.py: 31/31 passed
verify_web_v0512.py: 33/33 passed
ruff check src tests scripts: all checks passed
node --check app.js: passed
node --check i18n.js: passed
wheel installation smoke: kali-claw 0.5.12a1
```

## 5. Packaging

Wheel:

```text
kali_claw-0.5.12a1-py3-none-any.whl
```

SHA-256:

```text
c74b262603477656591e5fc6ef3c40c11a990ca665ea3592e1d85a1fa6a9e6fe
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

Identity, audit, and delivery APIs do not return:

- authorization document content;
- HMAC key bytes;
- local absolute paths;
- target credentials;
- raw tool output.

## 7. Known limitations

- HMAC-SHA256 is a project-local integrity control, not legal non-repudiation.
- Standalone offline verification requires the project or a separately protected key file.
- Local system identity is not multi-user authentication.
- Authorization timestamps use the local system clock.
- Formal reports still require human review.

## 8. Upgrade guide

From v0.5.11-alpha:

1. install `kali_claw-0.5.12a1-py3-none-any.whl` or update the source checkout;
2. existing projects remain readable;
3. no data migration is required;
4. old schema-v1 renewal logs remain readable;
5. new renewal events use schema v2 and record local identity;
6. the audit key is created on first export if absent.

## 9. Compatibility

- Python: 3.11 or newer
- Runtime dependencies: none
- Web binding: loopback only
- Project schema: unchanged
- Renewal request log: schema v1 and v2 records supported
- Existing project and audit files: compatible

## 10. Documentation

- [Quickstart](../QUICKSTART-v0.5.12-alpha.md)
- [User Guide](../USER-GUIDE-v0.5.12-alpha.md)
- [Web UI Status](../product/WEB-UI-STATUS.md)
- [Workbench MVP Status](../product/WORKBENCH-MVP-STATUS.md)

This document is the authoritative contract for v0.5.12-alpha scope and acceptance.
