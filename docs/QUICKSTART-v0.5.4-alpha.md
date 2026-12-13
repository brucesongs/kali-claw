# kali-claw v0.5.4-alpha Quickstart

> Target: local single-user Web UI delivery closure for the authorized testing workflow
> Version: `v0.5.4-alpha` / Python package `0.5.4a1`
> Interface language: `zh-CN` by default, explicit `en-US` switch
> Intended user: an authorized penetration testing engineer

This quickstart defines the v0.5.4-alpha local Web UI workflow. It keeps the v0.5.3-alpha bilingual workbench and adds batch artifact upload, a complete report list, single report download, ZIP report download, and full-stage fake model verification. It does not contact an external target and does not use a remote model.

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

v0.5.4-alpha adds no new Python runtime dependency.

## 2. Verify the version

```bash
PYTHONPATH=src python3 -m kali_claw --version
```

Expected output:

```text
kali-claw 0.5.4a1
```

`VERSION`, `pyproject.toml`, and `src/kali_claw/__init__.py` must all contain `0.5.4a1`.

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

## 5. Run a stage and upload artifacts in one batch

1. Create or select an authorized project.
2. Open **Stage Board** and confirm the current stage.
3. Open **Agent Run** and run `manual`, `stub`, or an explicitly selected external agent.
4. For `exploitation` or `post-exploitation`, enter a human-approval reference. A missing reference is an error.
5. Open **Artifact Upload**.
6. Choose **Batch upload**.
7. Select every file that matches a currently missing required artifact for the selected stage.
8. Confirm the destination list matches the current stage requirement.
9. Submit the batch.
10. Record the returned artifact paths, sizes, SHA-256 values, and evidence IDs.

Batch constraints:

- one stage per request
- one file per currently missing required destination
- no extra or arbitrary destination
- 4 MiB maximum per file
- 16 MiB maximum total request size
- UTF-8 text only
- no duplicate destination
- no duplicate content hash inside the same batch
- no overwrite of an existing artifact
- no arbitrary local path from the browser
- no bypass of high-risk human approval
- all-or-nothing commit: any validation failure rejects the entire batch

## 6. Inspect the complete report list

After report generation, open **Report**.

The complete fixed report list is:

- `artifact-trail.md`
- `remediation-plan.md`
- `retest-results.md`
- `final-report.md`

For each report, the page must show:

- availability
- size
- SHA-256
- whether it is downloadable

The page must not show:

- absolute local paths
- authorization file paths
- secrets or credentials
- arbitrary local files outside the project report directory

## 7. Download one report

1. Open **Report**.
2. Select one available report.
3. Choose **Download**.
4. Confirm the browser download.

Single-download constraints:

- only whitelisted report filenames
- only files already generated in the project report directory
- no path traversal
- no absolute path
- no encoded path
- no symlink outside the project report directory
- no arbitrary local file read
- no project state change from download

## 8. Download the ZIP report bundle

1. Open **Report**.
2. Choose **Download ZIP**.
3. Confirm the browser download.

ZIP constraints:

- fixed response filename: `kali-claw-report.zip`
- only whitelisted report files that exist
- generated on the fly
- includes `manifest.json` with filename, size, and SHA-256
- does not include authorization files, secrets, credentials, raw evidence, or project-external files
- does not modify project state
- does not write the ZIP into the project tree

## 9. Perform a remediation retest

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

## 10. Run full-stage fake model verification

The fake model is a deterministic local test harness. It is not a production model provider and must not be exposed remotely.

Start it locally:

```bash
PYTHONPATH=src python3 -m kali_claw fake-model serve \
  --host 127.0.0.1 \
  --port 0
```

Run the v0.5.4-alpha full-stage target:

```bash
PYTHONPATH=src python3 scripts/verify_fake_model_fullstage.py
```

The verifier must:

1. create a temporary authorized project
2. start the local fake model
3. use the real Claude Code CLI adapter
4. cover all ten sequential stages from `project-scope` through `remediation-retest`
5. submit every required artifact
6. bind artifacts to evidence
7. require human approval for `exploitation` and `post-exploitation`
8. generate the complete report set
9. verify the report list, single download, and ZIP download
10. complete the remediation retest and terminal project state
11. clean up temporary state

It must not contact a real target, call a remote model, or log prompts, headers, or credentials.

## 11. Acceptance commands

```bash
PYTHONPATH=src python3 -m kali_claw --version
PYTHONPATH=src python3 -m unittest discover -s tests
PYTHONPATH=src python3 -m kali_claw web serve --help
PYTHONPATH=src python3 scripts/verify_web_ui.py
PYTHONPATH=src python3 scripts/verify_web_i18n.py
PYTHONPATH=src python3 scripts/verify_web_v053.py
PYTHONPATH=src python3 scripts/verify_web_v054.py
PYTHONPATH=src python3 scripts/verify_fake_model_multistage.py
PYTHONPATH=src python3 scripts/verify_fake_model_fullstage.py
```

v0.5.4-alpha additionally requires:

1. Batch upload accepts every currently missing required artifact for one stage.
2. Batch upload rejects duplicate, oversized, non-UTF-8, extra, out-of-stage, or unapproved submissions.
3. Any batch failure leaves no partially committed artifact or evidence.
4. Report list shows all available whitelisted reports with size and SHA-256.
5. Single report download serves only whitelisted generated files.
6. ZIP download contains only whitelisted reports and a generated manifest.
7. Full-stage fake model verification covers all ten stages and reaches terminal state.
8. Existing bilingual and Web UI acceptance checks remain green.

The authoritative contract is [WEB-UI-STATUS.md](product/WEB-UI-STATUS.md).

Observed result:

```text
kali-claw 0.5.4a1
Ran 240 tests
OK (skipped=13)
Checks: 24/24 passed
Web UI acceptance: PASS
Checks: 36/36 passed
Web i18n acceptance: PASS
Checks: 39/39 passed
Web v0.5.4 acceptance: PASS
Checks: 55/55 passed
Fake model full-stage acceptance: PASS
```

## 12. Limitations

- Local single-user operation only.
- No TLS, remote access, or multi-user authentication.
- Batch upload supports only current-stage required UTF-8 text artifacts.
- Report list and download support only whitelisted report filenames.
- ZIP download is a convenience bundle, not a signed client deliverable.
- Policy inspection is not remote policy management.
- Remediation retest is operator-driven.
- Generated reports remain drafts requiring human review.
- Fake model verification is for deterministic acceptance only.

## 13. Documentation

- [USER-GUIDE-v0.5.4-alpha.md](USER-GUIDE-v0.5.4-alpha.md)
- [WEB-UI-STATUS.md](product/WEB-UI-STATUS.md)
- [RELEASE-v0.5.4-alpha.md](releases/RELEASE-v0.5.4-alpha.md)
- [Product documentation index](product/README.md)
