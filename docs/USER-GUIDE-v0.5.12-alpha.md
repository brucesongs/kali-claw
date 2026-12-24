# kali-claw v0.5.12-alpha User Guide

> Status: **backend, frontend, acceptance, documentation, and version complete and integrated**.
> Release target: **v0.5.12-alpha** / Python package version `0.5.12a1`.

This guide explains the v0.5.12-alpha authorization identity, offline verification, and read-only delivery behavior.

## 1. Product boundary

kali-claw remains a local, single-user workbench for an authorized penetration testing engineer. It does not remove authorization, scope, sandbox, CSRF, high-risk approval, or append-only evidence controls.

## 2. Approval identity binding

### 2.1 What is bound

For each renewal decision, kali-claw derives:

- effective account name;
- effective numeric UID;
- identity type `system-user`.

The append-only request log records the requester, approver, or rejector identity. A claimed display name is accepted only when it matches the account resolved from the current UID.

### 2.2 Why this matters

Before v0.5.12, a renewal decision could record any non-empty reviewer string. That was an audit label, not an identity. Binding the name to the local UID prevents a simple typo or impersonation string from silently becoming an approval identity.

### 2.3 UI behavior

The Project Overview shows:

- local identity;
- key ID;
- key fingerprint;
- key algorithm;
- binding status.

Renewal approval buttons remain disabled until the backend reports a valid bound identity.

### 2.4 API

```text
GET /api/projects/{project_id}/authorization/approval-identity
```

The response contains non-secret key metadata only. It never contains HMAC key bytes.

## 3. Offline audit verification

### 3.1 Export formats

JSON:

```text
GET /api/projects/{project_id}/authorization/audit/export
```

Markdown:

```text
GET /api/projects/{project_id}/authorization/audit/export?format=markdown
```

The Markdown export contains readable metadata plus a machine-verifiable envelope.

### 3.2 CLI verification

With a project:

```bash
PYTHONPATH=src python3 -m kali_claw authorization-audit verify \
  --project PROJECT \
  --export authorization-audit.md
```

With a separately protected 32-byte key:

```bash
PYTHONPATH=src python3 -m kali_claw authorization-audit verify \
  --key-file KEY_FILE \
  --export authorization-audit.json
```

The command exits zero only when the payload hash, signature, event chain, event count, and latest event ID all verify.

### 3.3 Verification API

```text
POST /api/projects/{project_id}/authorization/audit/verify
```

The request can contain a JSON `document` or Markdown `markdown`. Tampered input returns a structured invalid result instead of exposing the signing key.

## 4. Read-only delivery package

### 4.1 Purpose

The package is a bounded delivery artifact for review. It packages reports, a privacy-safe evidence index, and the signed audit chain. It does not package executable workflow state.

### 4.2 Web UI

Open **Report Download** and inspect:

- package status;
- hash-chain status;
- signature status;
- signature algorithm;
- signed-at time;
- file count;
- file manifest.

Use **Export read-only delivery package** to download the ZIP.

### 4.3 CLI

Export:

```bash
PYTHONPATH=src python3 -m kali_claw delivery export \
  --project PROJECT \
  --output PACKAGE
```

Verify with the project:

```bash
PYTHONPATH=src python3 -m kali_claw delivery verify \
  --project PROJECT \
  --package PACKAGE
```

Verify with a standalone key:

```bash
PYTHONPATH=src python3 -m kali_claw delivery verify \
  --key-file KEY_FILE \
  --package PACKAGE
```

### 4.4 Package contract

Required members:

- `DELIVERY-MANIFEST.json`
- `authorization-audit.json`
- `evidence-index.json`
- at least one report file

The signed manifest records:

- package type;
- project ID;
- authorization status and mode;
- read-only boundary;
- report hashes and sizes;
- evidence index hash and record count;
- audit export hash and verification status;
- offline verification command;
- verification checklist.

Forbidden members:

- the HMAC signing key;
- raw tool output;
- authorization document content;
- target credentials;
- local absolute paths.

The evidence index replaces raw output paths with path, SHA-256, and size metadata. Raw output is deliberately excluded.

## 5. Authorization boundary

The package can be built when authorization is:

- `valid`;
- `expired`;
- `not-yet-valid`.

It is blocked when authorization is:

- `missing`;
- `invalid`;
- `invalid-window`;
- `hash-mismatch`.

When authorization is expired or not-yet-valid, the existing v0.5.11 report read-only boundary remains in force: existing reports can be exported, but new report generation, target interaction, retest, and new execution evidence are blocked.

## 6. Security model

- All Web requests continue to require the local session and same-origin protections.
- State-changing requests continue to require CSRF.
- Renewal decisions continue to use the project write lock.
- Audit and renewal logs remain append-only and hash-chained.
- The signing key is created with exclusive semantics and `0600` permissions.
- The UI uses only `textContent` for new identity and delivery data.
- The UI does not use `localStorage`, `sessionStorage`, `document.cookie`, or browser time to decide authorization state.

## 7. Failure behavior

The following fail closed:

- a claimed approval name that does not match the effective UID;
- a renewal request payload hash mismatch;
- an audit export signature mismatch;
- an audit event-count mismatch;
- a package manifest signature mismatch;
- a report hash mismatch;
- an evidence index hash mismatch;
- an unexpected package member;
- a package that includes raw output or the signing key.

## 8. Known limitations

- The key is an HMAC integrity key, not an external certificate.
- The standalone verifier must protect the key file separately.
- System identity is local; this is not multi-user authentication.
- Authorization timestamps use the local clock.
- The package is an evidence and report delivery aid, not a legal conclusion.
- Human review is still required before formal use.
