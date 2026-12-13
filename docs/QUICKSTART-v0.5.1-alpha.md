# kali-claw v0.5.1-alpha Web UI Quickstart

> Release target: [v0.5.1-alpha](releases/RELEASE-v0.5.1-alpha.md)  
> Package version: `0.5.1a1`  
> Status: alpha, local Web UI workbench  
> Intended user: an authorized penetration testing engineer

This quickstart defines the local Web UI workflow for v0.5.1-alpha. It uses an authorized local project and does not contact an external target. The UI is for one operator on one machine.

## 1. Prerequisites

Required:

- Python 3.11 or newer
- A Git checkout of this repository
- A writable project directory
- Signed authorization for the engagement you record in kali-claw

Optional:

- A local browser
- The external agent adapter, only if you explicitly select `claude-code`

The Web UI has no additional Python runtime dependency in v0.5.1-alpha.

Local wheel:

```text
dist/kali_claw-0.5.1a1-py3-none-any.whl
SHA-256: 32349a8bb4ab23d1b13089ab18e7055055e602832e9efe914d2aa1b710940c4a
```

## 2. Verify the version

```bash
PYTHONPATH=src python3 -m kali_claw --version
```

Expected output:

```text
kali-claw 0.5.1a1
```

## 3. Create an authorized project

Use either the CLI or the Web UI project form. The CLI example below creates a local project record:

```bash
PYTHONPATH=src python3 -m kali_claw project init \
  --name "Web UI Alpha" \
  --client "Internal QA" \
  --target-type web \
  --scope example.com \
  --scope '*.example.com' \
  --authorization-file authorization.txt \
  --start-time "2026-12-13T09:00:00+08:00" \
  --end-time "2026-12-13T18:00:00+08:00" \
  --emergency-contact "Security duty desk" \
  --output projects/web-ui-alpha
```

The authorization file must be provided by the engagement owner. Do not invent authorization.

## 4. Start the local Web workbench

```bash
PYTHONPATH=src python3 -m kali_claw web serve \
  --root . \
  --host 127.0.0.1 \
  --port 8765
```

Open:

```text
http://127.0.0.1:8765/
```

The server must bind only to loopback. Do not expose this port to another network in the alpha.

## 5. Inspect the project

1. Open **Dashboard**.
2. Select or create a project.
3. Open **Project Overview**.
4. Confirm project name, client, target type, authorization window, and current stage.
5. Open **Stage Board**.
6. Confirm the ten-stage workflow and required artifacts.
7. Open **Scope**.
8. Confirm the authorization hash, allowed scope, and exclusions.
9. Run a scope check for an authorized target.

A target outside the project scope must be rejected.

## 6. Run a local stage

1. Open **Agent Run**.
2. Select a stage.
3. Review required artifacts.
4. Select `manual` or `stub` for the first local run.
5. Execute the stage.
6. Review the returned evidence or failure record.

For `exploitation` and `post-exploitation`, the UI must require a human-approval reference. A missing reference is an error, not a warning.

## 7. Submit an artifact

1. Open **Artifact**.
2. Select the current stage.
3. Choose the required artifact destination.
4. Paste or type the artifact content.
5. Confirm the returned artifact path, size, SHA-256, and evidence ID.

The UI must not allow overwriting an existing artifact.

## 8. Add a finding

1. Open **Finding**.
2. Create a finding bound to an existing evidence ID.
3. Review the finding registry.

A finding without valid evidence must be rejected. Remediation retest remains CLI-only in v0.5.1-alpha.

## 9. Generate and review the report

1. Open **Report**.
2. Generate the report.
3. Download the final report and supporting files.
4. Review every conclusion before external use.

The generated report is a draft. It is not a formal PTES or DJCP deliverable until a qualified human reviewer approves it. Remediation retest is not available in the Web UI in this alpha.

## 10. Acceptance commands

```bash
PYTHONPATH=src python3 -m kali_claw --version
PYTHONPATH=src python3 -m unittest discover -s tests
python3 scripts/verify_web_ui.py
PYTHONPATH=src python3 -m kali_claw web serve --help
```

Observed result:

```text
Ran 179 tests
OK (skipped=13)
Checks: 24/24 passed
Web UI acceptance: PASS
```

The complete v0.5.1-alpha acceptance list is [WEB-UI-STATUS.md](product/WEB-UI-STATUS.md).

## 11. Limitations

- Local single-user operation only.
- No TLS, remote access, or multi-user authentication.
- No browser-side target scanning.
- No direct raw shell command execution from the browser.
- No local file upload in v0.5.1-alpha; artifact content is submitted as text.
- The report remains a draft requiring human review.
- External agent support is explicit opt-in and inherits the existing sandbox and network policy.
