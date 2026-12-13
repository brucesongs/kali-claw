# Release v0.5.4-alpha

- Release target: **v0.5.4-alpha**
- Python package version: **0.5.4a1**
- Date: **2026-12-14**
- Status: **documentation and version contract complete; implementation packages pending integration**
- Primary user: one authorized penetration testing engineer on one local machine

## 1. Release objective

v0.5.4-alpha closes the remaining browser delivery loop in the local Web workbench. It keeps the v0.5.3-alpha bilingual interface and adds:

1. batch artifact upload
2. complete report list
3. single report download
4. ZIP report download
5. full-stage fake model verification

The release does not change the product's core boundary: the Web UI is a local single-user workbench over the existing authorized workflow, not a hosted service and not a second execution model.

## 2. New capabilities

### 2.1 Batch artifact upload

The browser can submit every currently missing required artifact for one stage in a single bounded request.

Supported input:

- one stage
- repeated destination and file fields
- optional high-risk human approval

The upload path:

1. enforces the 16 MiB request limit and 4 MiB per-file limit
2. validates UTF-8 content
3. validates the current stage
4. validates each required destination
5. rejects duplicate destinations and duplicate content hashes
6. validates high-risk human approval
7. stores artifacts through the existing broker
8. computes SHA-256 and size from each stored file
9. binds each artifact to evidence
10. returns artifact and evidence identity

The browser cannot choose an arbitrary local path, cannot overwrite an existing artifact, and cannot cause a partial commit.

### 2.2 Complete report list

The browser can inspect the complete generated report set:

- `artifact-trail.md`
- `remediation-plan.md`
- `retest-results.md`
- `final-report.md`

For each report, the UI shows availability, size, SHA-256, and downloadable state. It does not expose absolute local paths or arbitrary local files.

### 2.3 Single report download

The browser can download one whitelisted generated Markdown report.

Download is whitelist-only and rejects:

- unknown filenames
- path traversal
- absolute paths
- encoded paths
- symlinks outside the project report directory
- files that have not been generated

Downloading does not change project state.

### 2.4 ZIP report download

The browser can download a fixed-name ZIP archive containing:

1. every currently available whitelisted report
2. `manifest.json` with filename, size, and SHA-256

The ZIP is generated on the fly, uses the fixed filename `kali-claw-report.zip`, and is not written into the project tree. It does not include authorization files, secrets, credentials, raw evidence, or project-external files.

### 2.5 Full-stage fake model verification

The local fake model can exercise the full authorized workflow across all ten sequential stages:

1. `project-scope`
2. `recon`
3. `asset-mapping`
4. `threat-model`
5. `vuln-analysis`
6. `vuln-verification`
7. `exploitation`
8. `post-exploitation`
9. `evidence-reporting`
10. `remediation-retest`

The target verifier must confirm:

1. every required artifact is submitted
2. artifacts bind to evidence
3. high-risk stages require human approval
4. the complete report set is generated
5. single report download works
6. ZIP report download works
7. remediation retest completes
8. the project reaches terminal state

The fake model uses loopback binding and a dummy credential. It does not contact a real target, call a remote model, or log prompts, headers, or credentials.

## 3. Security boundaries

v0.5.4-alpha must not bypass:

- authorization
- project scope
- local session and CSRF
- sandbox policy
- high-risk human approval
- append-only evidence
- artifact destination validation
- report path validation

Additional boundaries:

- Web server binds to loopback by default and fails closed otherwise.
- Same-origin only; CORS is not enabled.
- Browser does not run raw shell commands.
- Browser does not directly connect to the target.
- Secrets are not stored in browser storage.
- Batch upload is bounded and path-safe.
- Report list, single download, and ZIP download are whitelist-only.
- ZIP download does not modify project state or persist an archive in the project tree.
- Policy page is read-only.
- Retest records are append-only.
- Fake model is loopback-only and deterministic.
- Unknown errors retain the post-redaction server message.

## 4. Acceptance

Version:

```bash
PYTHONPATH=src python3 -m kali_claw --version
```

Expected:

```text
kali-claw 0.5.4a1
```

Required commands after implementation integration:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
PYTHONPATH=src python3 scripts/verify_web_ui.py
PYTHONPATH=src python3 scripts/verify_web_i18n.py
PYTHONPATH=src python3 scripts/verify_web_v053.py
PYTHONPATH=src python3 scripts/verify_web_v054.py
PYTHONPATH=src python3 scripts/verify_fake_model_multistage.py
PYTHONPATH=src python3 scripts/verify_fake_model_fullstage.py
```

Required v0.5.4-alpha checks:

1. Batch upload accepts every currently missing required artifact for one stage.
2. Batch upload rejects duplicate, oversized, non-UTF-8, extra, out-of-stage, or unapproved submissions.
3. Any batch failure leaves no partially committed artifact or evidence.
4. Report list shows all available whitelisted reports with size and SHA-256.
5. Single report download serves only whitelisted generated files.
6. ZIP download contains only whitelisted reports and a generated manifest.
7. ZIP download does not modify project state or persist an archive in the project tree.
8. Full-stage fake model verification covers all ten stages and reaches terminal state.
9. Existing Web UI and bilingual checks remain green.

Observed:

```text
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

Wheel:

```text
kali_claw-0.5.4a1-py3-none-any.whl
SHA-256: 9b88b303b1875460aad3c4c32db128a38006985707bc1f25640bc2f99a1e1f01
```

## 5. Limitations

- Local single-user alpha.
- No TLS, remote access, or multi-user authentication.
- Batch upload supports only current-stage required UTF-8 text artifacts.
- Report list and download support only whitelisted report filenames.
- ZIP download is a convenience bundle, not a signed client deliverable.
- Policy inspection is not remote policy management.
- Remediation retest is operator-driven.
- Reports remain drafts requiring human review.
- Fake model output is deterministic test data, not security evidence.

## 6. Version strategy

The next delivered update increments the final segment:

```text
v0.5.4-alpha → v0.5.5-alpha
```

Python package versions follow:

```text
0.5.4a1 → 0.5.5a1
```

## 7. Documentation

- [QUICKSTART-v0.5.4-alpha.md](../QUICKSTART-v0.5.4-alpha.md)
- [USER-GUIDE-v0.5.4-alpha.md](../USER-GUIDE-v0.5.4-alpha.md)
- [WEB-UI-STATUS.md](../product/WEB-UI-STATUS.md)
- [Product documentation index](../product/README.md)
- [Release index](README.md)
