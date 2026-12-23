# kali-claw v0.5.11-alpha Quickstart

> Status: **backend, frontend, acceptance, documentation, and version complete and integrated**.
> Release target: **v0.5.11-alpha** / Python package version `0.5.11a1`.
> Primary user: one authorized penetration testing engineer on one local machine.

v0.5.11-alpha closes three authorization operations gaps on top of v0.5.10-alpha:

- authorization renewal is now a **pending request** and becomes active only after explicit human approval or rejection;
- authorization audit export is **signed with a project-local HMAC-SHA256 key** and verified before the UI creates a download;
- inactive but readable authorization now enters **report read-only mode**: existing reports can be viewed and exported, while new report generation, execution, retest, and new evidence are blocked.

## 1. Prerequisites

- macOS or Linux
- Python 3.11 or newer
- a local `kali-claw` source checkout or installed package
- an explicit project workspace root
- authorization for every target you import

v0.5.11-alpha does not require:

- a remote model account
- a public listener
- a database
- a container runtime
- a new third-party Python dependency

## 2. Verify the version

```bash
PYTHONPATH=src python3 -m kali_claw --version
```

Expected:

```text
kali-claw 0.5.11a1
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

The service remains loopback-only and single-user. Do not expose it on another interface.

## 4. Create a renewal request

Open **Project Overview** and select **Renew authorization**.

Enter:

1. proposed window start;
2. proposed window end;
3. new emergency contact.

The frontend submits a project-local renewal request to:

```text
POST /api/projects/{project_id}/authorization/renew
```

The request returns `202` with a pending request record. It does **not** change the active authorization in `project.json`.

## 5. Approve or reject the request

Enter the reviewer and optional approval note, then choose **Approve** or **Reject**.

The frontend calls:

```text
GET  /api/projects/{project_id}/authorization/renewal-requests
POST /api/projects/{project_id}/authorization/renew/approve
POST /api/projects/{project_id}/authorization/renew/reject
```

Approval applies the proposed authorization and preserves the old authorization file. Rejection leaves the active authorization unchanged. Both decisions require a Web session, CSRF token, and a non-empty reviewer name.

## 6. Export a signed authorization audit

Open **Project Overview** and use:

- **Export JSON**
- **Export Markdown**

The UI first checks the backend-returned:

- hash-chain status;
- HMAC-SHA256 signature status;
- verification checklist.

If either the hash chain or signature is invalid, no download is created.

The signed export contains lifecycle metadata only. It does not contain authorization text, target credentials, raw output, or local filesystem paths.

## 7. Understand report read-only mode

When authorization is `expired` or `not-yet-valid` and its file/hash remain readable, the backend returns:

```text
report_read_only = true
report_generation_allowed = false
report_export_allowed = true
target_interaction_allowed = false
```

This means:

- existing reports can be listed and downloaded;
- new report generation is blocked;
- stage execution and tool runs are blocked;
- retest and new execution evidence are blocked.

When authorization is `missing`, `invalid`, `invalid-window`, or `hash-mismatch`, report access is blocked because the authorization record itself is not readable.

## 8. Verify the delivery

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
```

The v0.5.11 script covers:

- pending renewal requests;
- rejection without authorization change;
- explicit approval and activation;
- renewal privacy boundary;
- signed audit export;
- audit request/approval/rejection events;
- report read-only boundary;
- existing report export after expiry;
- bilingual renewal approval and signed-export copy;
- local static resources;
- no browser storage.

## 9. Limitations

- The audit export signature is a project-local HMAC, not an external legal signature or non-repudiation mechanism.
- Authorization timestamps use the local system clock.
- The audit log and signing key are local to the project.
- Renewal approval records a human decision; it does not verify an external authorization signature.
- Formal reports still require human review.

## 10. Documentation

- [USER-GUIDE-v0.5.11-alpha.md](USER-GUIDE-v0.5.11-alpha.md)
- [Release Note](releases/RELEASE-v0.5.11-alpha.md)
- [Web UI Status](product/WEB-UI-STATUS.md)
