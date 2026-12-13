# Release v0.5.3-alpha

- Release target: **v0.5.3-alpha**
- Python package version: **0.5.3a1**
- Date: **2026-12-13**
- Status: **documentation and version contract complete; implementation packages pending integration**
- Primary user: one authorized penetration testing engineer on one local machine

## 1. Release objective

v0.5.3-alpha closes the remaining browser workflow gaps in the local Web workbench. It keeps the v0.5.2-alpha bilingual interface and adds:

1. read-only policy inspection
2. evidence-bound remediation retest
3. artifact file upload
4. safe report download
5. fake model multi-stage verification

The release does not change the product's core boundary: the Web UI is a local single-user workbench over the existing authorized workflow, not a hosted service and not a second execution model.

## 2. New capabilities

### 2.1 Policy page

The browser can inspect the effective runtime policy:

- sandbox mode and availability
- network mode
- API host allowlist
- write-path boundary
- allowed, denied, and built-in tools
- optional budget
- project scope entries

The page is read-only. It cannot weaken `build_policy()` and cannot disable the sandbox, widen network access, add arbitrary write paths, remove API restrictions, or bypass scope.

### 2.2 Remediation retest page

The browser can record an evidence-bound remediation retest for an eligible finding.

Supported verdicts:

- `remediated`
- `still-vulnerable`
- `not-verified`

The operation:

1. validates the project stage
2. validates the finding
3. validates the verdict
4. writes evidence-managed raw output
5. creates a retest record
6. updates the finding state
7. completes the retest stage

Historical retests remain append-only. `not-verified` is not treated as a successful fix.

### 2.3 Artifact file upload

Artifact submission now supports one local UTF-8 file in addition to pasted content.

The upload path:

1. enforces the 4 MiB request limit
2. validates the current stage
3. validates the required destination
4. validates high-risk human approval
5. stores the artifact through the existing broker
6. computes SHA-256 and size from the stored file
7. binds the artifact to evidence
8. returns artifact and evidence identity

The browser cannot choose an arbitrary local path and cannot overwrite an existing artifact.

### 2.4 Report download

The browser can download generated report files:

- `final-report.md`

Download is whitelist-only and rejects unknown names, path traversal, absolute paths, encoded paths, and files that have not been generated. Downloading does not change project state.

### 2.5 Fake model multi-stage verification

The local fake model can exercise the real Claude Code CLI adapter across all ten workflow stages.

The target verifier must confirm:

1. three consecutive stages execute
2. every required artifact is submitted
3. artifacts bind to evidence
4. high-risk stages require human approval
5. the report is generated
6. the project reaches terminal state

The fake model uses loopback binding and a dummy credential. It does not contact a real target, call a remote model, or log prompts, headers, or credentials.

## 3. Security boundaries

v0.5.3-alpha must not bypass:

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
- Artifact upload is bounded and path-safe.
- Report download is whitelist-only.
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
kali-claw 0.5.3a1
```

Required commands after implementation integration:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
PYTHONPATH=src python3 scripts/verify_web_ui.py
PYTHONPATH=src python3 scripts/verify_web_i18n.py
PYTHONPATH=src python3 scripts/verify_web_v053.py
PYTHONPATH=src python3 scripts/verify_fake_model_multistage.py
```

Required v0.5.3-alpha checks:

1. Policy API is read-only and reflects the effective boundary.
2. Artifact upload returns artifact path, size, SHA-256, and evidence ID.
3. Invalid, duplicate, oversized, or out-of-stage uploads fail.
4. High-risk upload without approval fails.
5. Report download serves only whitelisted generated files.
6. Report path traversal fails.
7. Retest rejects invalid verdict, finding, summary, or stage.
8. Retest creates evidence and updates the finding.
9. Fake model multi-stage verification completes three consecutive stages.
10. Existing Web UI and bilingual checks remain green.

Observed:

```text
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

## 5. Limitations

- Local single-user alpha.
- No TLS, remote access, or multi-user authentication.
- One UTF-8 text artifact file per upload.
- Only the generated `final-report.md` can be downloaded.
- Policy inspection is not remote policy management.
- Remediation retest is operator-driven.
- Reports remain drafts requiring human review.
- Fake model output is deterministic test data, not security evidence.
- A local wheel is built and install-verified, but it is not published to PyPI.

Wheel:

```text
kali_claw-0.5.3a1-py3-none-any.whl
SHA-256: 027670b828623d120e447df5b29c205f493373c6e38bd1f62a0fea3115416649
```

## 6. Version strategy

The next delivered update increments the final segment:

```text
v0.5.3-alpha → v0.5.4-alpha
```

Python package versions follow:

```text
0.5.3a1 → 0.5.4a1
```

## 7. Documentation

- [QUICKSTART-v0.5.3-alpha.md](../QUICKSTART-v0.5.3-alpha.md)
- [USER-GUIDE-v0.5.3-alpha.md](../USER-GUIDE-v0.5.3-alpha.md)
- [WEB-UI-STATUS.md](../product/WEB-UI-STATUS.md)
- [Product documentation index](../product/README.md)
- [Release index](README.md)
