# kali-claw v0.5.12-alpha Quickstart

> Status: **backend, frontend, acceptance, documentation, and version complete and integrated**.
> Release target: **v0.5.12-alpha** / Python package version `0.5.12a1`.
> Primary user: one authorized penetration testing engineer on one local machine.

v0.5.12-alpha closes three delivery-trust gaps on top of v0.5.11-alpha:

- renewal decisions are bound to the **effective local system user and UID**, not merely a typed reviewer string;
- signed authorization audit exports can be verified **offline** as JSON or machine-verifiable Markdown;
- reports, a safe evidence index, and the signed audit chain can be exported as one **read-only delivery package** and verified offline.

## 1. Prerequisites

- macOS or Linux
- Python 3.11 or newer
- a local source checkout or installed package
- an explicit project workspace root
- authorization for every target in the project

No remote model, public listener, database, container runtime, or new Python dependency is required.

## 2. Verify the version

```bash
PYTHONPATH=src python3 -m kali_claw --version
```

Expected:

```text
kali-claw 0.5.12a1
```

## 3. Start the local Web workbench

```bash
mkdir -p projects
PYTHONPATH=src python3 -m kali_claw web serve \
  --host 127.0.0.1 \
  --port 8765 \
  --root ./projects
```

Open:

```text
http://127.0.0.1:8765/?lang=zh-CN
http://127.0.0.1:8765/?lang=en-US
```

The service remains loopback-only and single-user.

## 4. Check approval identity binding

Open **Project Overview** and inspect **Approval identity binding**.

The backend returns:

- the effective local account name;
- the numeric UID;
- the identity type `system-user`;
- non-secret key ID, key fingerprint, and HMAC algorithm;
- binding and key validity.

The approval button stays disabled until the backend reports a valid bound identity. A typed name is accepted only when it exactly matches the effective local account for the current process.

## 5. Create and approve a renewal

1. Select **Renew authorization**.
2. Enter the proposed window and emergency contact.
3. Submit the request.
4. Enter the effective local account name in the reviewer field.
5. Choose **Approve** or **Reject**.

The append-only renewal request log records:

- requester type and UID;
- approver or rejector type and UID;
- the displayed name;
- the request and decision events.

The old authorization file is never overwritten. Approval is rejected if the claimed name does not match the effective UID.

## 6. Export and verify the audit offline

Open **Project Overview** and use:

- **Export JSON**
- **Export Markdown**
- **Export offline verification guide**

CLI verification:

```bash
PYTHONPATH=src python3 -m kali_claw authorization-audit verify \
  --project PROJECT \
  --export authorization-audit.json
```

Markdown is also supported:

```bash
PYTHONPATH=src python3 -m kali_claw authorization-audit verify \
  --project PROJECT \
  --export authorization-audit.md
```

The verifier checks:

- the payload SHA-256;
- the HMAC-SHA256 signature;
- every audit hash-chain link;
- event count and latest event ID.

## 7. Export and verify a read-only delivery package

Web:

```text
GET /api/projects/{project_id}/reports/read-only-package
GET /api/projects/{project_id}/reports/read-only-package/download
```

CLI:

```bash
PYTHONPATH=src python3 -m kali_claw delivery export \
  --project PROJECT \
  --output kali-claw-read-only-delivery.zip
```

Offline verification:

```bash
PYTHONPATH=src python3 -m kali_claw delivery verify \
  --project PROJECT \
  --package kali-claw-read-only-delivery.zip
```

The package contains:

- `DELIVERY-MANIFEST.json`;
- `authorization-audit.json`;
- a privacy-safe `evidence-index.json`;
- generated report Markdown files.

It excludes:

- the HMAC signing key;
- raw tool output;
- authorization document content;
- local absolute paths;
- target credentials.

## 8. Run acceptance

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
PYTHONPATH=src python3 scripts/verify_web_ui.py
PYTHONPATH=src python3 scripts/verify_web_i18n.py
PYTHONPATH=src python3 scripts/verify_web_v055.py
PYTHONPATH=src python3 scripts/verify_web_v056.py
PYTHONPATH=src python3 scripts/verify_web_v057.py
PYTHONPATH=src python3 scripts/verify_web_v058.py
PYTHONPATH=src python3 scripts/verify_web_v059.py
PYTHONPATH=src python3 scripts/verify_web_v0510.py
PYTHONPATH=src python3 scripts/verify_web_v0511.py
PYTHONPATH=src python3 scripts/verify_web_v0512.py
```

The v0.5.12 script covers:

- system-user identity binding;
- wrong-identity fail-closed behavior;
- offline JSON and Markdown audit verification;
- CLI audit and delivery verification;
- read-only package contents and privacy boundary;
- report and evidence-index hashes;
- package tamper detection;
- bilingual identity and delivery copy;
- local static resources;
- no browser storage or client-side authorization clock.

## 9. Limitations

- The HMAC key is project-local and is not a legal signature.
- A standalone offline verifier needs the project or a separately protected key file.
- The package does not include raw tool output by design.
- Authorization timestamps use the local system clock.
- Formal delivery still requires human review.
