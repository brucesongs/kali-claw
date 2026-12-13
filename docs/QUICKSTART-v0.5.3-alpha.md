# kali-claw v0.5.3-alpha Quickstart

> Target: local single-user Web UI closure for the authorized testing workflow
> Version: `v0.5.3-alpha` / Python package `0.5.3a1`
> Interface language: `zh-CN` by default, explicit `en-US` switch
> Intended user: an authorized penetration testing engineer

This quickstart defines the v0.5.3-alpha local Web UI workflow. It keeps the v0.5.2-alpha bilingual workbench and adds policy inspection, remediation retest, artifact file upload, report download, and fake model multi-stage verification. It does not contact an external target and does not use a remote model.

Current documentation status: the version and delivery contract is complete; backend, frontend, and acceptance implementation packages are pending integration. Do not treat the target commands as already-passed results until they are executed after integration.

## 1. Prerequisites

Required:

- Python 3.11 or newer
- A Git checkout of this repository
- A writable local project directory
- Signed authorization for the engagement recorded in kali-claw
- A local browser

Optional:

- The external Claude Code CLI adapter, only when explicitly selected
- Node.js, only for JavaScript syntax checks

v0.5.3-alpha adds no new Python runtime dependency.

## 2. Verify the version

```bash
PYTHONPATH=src python3 -m kali_claw --version
```

Expected output:

```text
kali-claw 0.5.3a1
```

`VERSION`, `pyproject.toml`, and `src/kali_claw/__init__.py` must all contain `0.5.3a1`.

## 3. Start the local Web workbench

```bash
PYTHONPATH=src python3 -m kali_claw web serve \
  --root . \
  --host 127.0.0.1 \
  --port 8765
```

The server must bind only to loopback. Do not expose this alpha Web UI to a LAN, VPN, or public network.

Open the Chinese interface:

```text
http://127.0.0.1:8765/
http://127.0.0.1:8765/?lang=zh-CN
```

Open the English interface:

```text
http://127.0.0.1:8765/?lang=en-US
```

Language rules:

1. Default: `zh-CN`.
2. Supported values: `zh-CN` and `en-US`.
3. URL parameter: `lang`.
4. Missing or unsupported values fall back to `zh-CN`.
5. Refresh and in-app navigation preserve the selected language.
6. Language changes interface text only.
7. User input, project data, artifact content, evidence, findings, reports, command output, logs, stack traces, and unknown errors are not translated.

## 4. Inspect policy before execution

1. Select an authorized project.
2. Open **Policy**.
3. Confirm:
   - sandbox mode and availability
   - network mode
   - API host allowlist
   - write-path boundary
   - allowed, denied, and built-in tools
   - budget limit, if configured
   - project scope entries
4. Treat any `unavailable` or invalid sandbox result as a blocker.
5. Do not attempt to weaken the policy from the browser. The Policy page is read-only.

Equivalent CLI check:

```bash
PYTHONPATH=src python3 -m kali_claw policy show
PYTHONPATH=src python3 -m kali_claw policy show --project projects/example-web-test
```

## 5. Run a stage and upload an artifact

1. Create or select an authorized project.
2. Open **Stage Board** and confirm the current stage.
3. Open **Agent Run** and run `manual`, `stub`, or an explicitly selected external agent.
4. For `exploitation` or `post-exploitation`, enter a human-approval reference. A missing reference is an error.
5. Open **Artifact**.
6. Choose **Upload file**.
7. Select one UTF-8 Markdown or JSON artifact file.
8. Confirm the destination matches the current stage requirement.
9. Submit the artifact.
10. Record the returned artifact path, size, SHA-256, and evidence ID.

Upload constraints:

- one file per request
- 4 MiB maximum request size
- current-stage required destination only
- no overwrite of an existing artifact
- no arbitrary local path from the browser
- no bypass of high-risk human approval

## 6. Create a finding and download the report

1. Open **Finding**.
2. Create a finding bound to one or more valid evidence IDs.
3. Open **Report**.
4. Generate or regenerate the report.
5. Download:
   - `final-report.md`
6. Review the generated Markdown before delivery. Alpha reports are drafts, not final client deliverables.

Download constraints:

- only whitelisted generated report files
- no path traversal
- no arbitrary local file read
- no project state change from download

## 7. Perform a remediation retest

1. Complete the workflow through reporting.
2. Open **Remediation Retest**.
3. Select an eligible finding.
4. Select one verdict:
   - `remediated`
   - `still-vulnerable`
   - `not-verified`
5. Enter a non-empty result summary.
6. Paste the raw verification output.
7. Submit the retest.
8. Record the returned retest ID, evidence ID, and result path.
9. Regenerate the final report so it includes the retest result.

Retest constraints:

- evidence-bound
- append-only
- no edit or delete of historical retests
- invalid verdict, invalid finding, empty summary, or wrong stage fails closed
- `not-verified` does not mean the finding was fixed

Equivalent CLI help:

```bash
PYTHONPATH=src python3 -m kali_claw retest run --help
```

## 8. Run fake model multi-stage verification

The fake model is a deterministic local test harness. It is not a production model provider and must not be exposed remotely.

Start it locally:

```bash
PYTHONPATH=src python3 -m kali_claw fake-model serve \
  --host 127.0.0.1 \
  --port 0
```

Run the v0.5.3-alpha multi-stage target:

```bash
PYTHONPATH=src python3 scripts/verify_fake_model_multistage.py
```

The verifier must:

1. create a temporary project
2. start the local fake model
3. use the real Claude Code CLI adapter
4. execute three consecutive stages: `recon`, `asset-mapping`, and `threat-model`
5. submit every required artifact
6. bind artifacts to evidence
7. require human approval for high-risk stages
8. generate the final report
9. confirm terminal project state
10. clean up temporary state

It must not contact a real target, call a remote model, or log prompts, headers, or credentials.

## 9. Acceptance commands

```bash
PYTHONPATH=src python3 -m kali_claw --version
PYTHONPATH=src python3 -m unittest discover -s tests
PYTHONPATH=src python3 -m kali_claw web serve --help
PYTHONPATH=src python3 scripts/verify_web_ui.py
PYTHONPATH=src python3 scripts/verify_web_i18n.py
PYTHONPATH=src python3 scripts/verify_web_v053.py
PYTHONPATH=src python3 scripts/verify_fake_model_multistage.py
```

v0.5.3-alpha additionally requires:

1. Policy page and API are read-only.
2. Artifact upload returns artifact and evidence identity.
3. Invalid, duplicate, oversized, or out-of-stage uploads fail.
4. Report download serves only whitelisted generated files.
5. Remediation retest is evidence-bound and append-only.
6. Fake model multi-stage verification completes three consecutive stages.
7. Existing bilingual and Web UI acceptance checks remain green.

The authoritative contract is [WEB-UI-STATUS.md](product/WEB-UI-STATUS.md).

Observed result:

```text
kali-claw 0.5.3a1
Ran 216 tests
OK (skipped=13)
Checks: 24/24 passed
Web UI acceptance: PASS
Checks: 36/36 passed
Web i18n acceptance: PASS
Checks: 50/50 passed
Web v0.5.3 acceptance: PASS
Checks: 22/22 passed
Fake model multi-stage acceptance: PASS
```

## 10. Limitations

- Local single-user operation only.
- No TLS, remote access, or multi-user authentication.
- Artifact upload supports one UTF-8 text file per request.
- Report download supports only the generated `final-report.md`.
- Policy inspection does not provide remote policy management.
- Remediation retest does not autonomously verify a fix.
- Generated reports remain drafts requiring human review.
- Fake model verification is for deterministic acceptance only.

## 11. Documentation

- [USER-GUIDE-v0.5.3-alpha.md](USER-GUIDE-v0.5.3-alpha.md)
- [WEB-UI-STATUS.md](product/WEB-UI-STATUS.md)
- [RELEASE-v0.5.3-alpha.md](releases/RELEASE-v0.5.3-alpha.md)
- [Product documentation index](product/README.md)
