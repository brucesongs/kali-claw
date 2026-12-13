# kali-claw v0.5.2-alpha Web UI i18n Quickstart

> Release target: [v0.5.2-alpha](releases/RELEASE-v0.5.2-alpha.md)
> Package version: `0.5.2a1`
> Status: alpha, local Web UI workbench with Chinese/English interface switching
> Intended user: an authorized penetration testing engineer

This quickstart defines the v0.5.2-alpha local Web UI workflow. It keeps the v0.5.1-alpha single-user, loopback-only workbench and adds deterministic interface-language switching. It does not contact an external target and does not use a remote translation service.

## 1. Prerequisites

Required:

- Python 3.11 or newer
- A Git checkout of this repository
- A writable local project directory
- Signed authorization for the engagement recorded in kali-claw

Optional:

- A local browser
- The external agent adapter, only when you explicitly select `claude-code`

v0.5.2-alpha adds no new Python runtime dependency for interface-language switching.

Local wheel:

```text
dist/kali_claw-0.5.2a1-py3-none-any.whl
SHA-256: 4ab043f9bf1000fb0e16222b42a1a6c8b145937afe87a0c66c177e3de3dffc89
```

## 2. Verify the version

```bash
PYTHONPATH=src python3 -m kali_claw --version
```

Expected output:

```text
kali-claw 0.5.2a1
```

`VERSION`, `pyproject.toml`, and `src/kali_claw/__init__.py` must all contain `0.5.2a1`.

## 3. Start the local Web workbench

```bash
PYTHONPATH=src python3 -m kali_claw web serve \
  --root . \
  --host 127.0.0.1 \
  --port 8765
```

The server must bind only to loopback. Do not expose this alpha Web UI to a LAN, VPN, or public network.

## 4. Select the interface language

Open the default Chinese interface:

```text
http://127.0.0.1:8765/
http://127.0.0.1:8765/?lang=zh-CN
```

Open the English interface:

```text
http://127.0.0.1:8765/?lang=en-US
```

Language rules:

1. Default language: `zh-CN`.
2. Supported values: `zh-CN` and `en-US`.
3. URL parameter: `lang`.
4. Missing or unsupported values fall back to `zh-CN`.
5. Refreshing the page keeps the selected language.
6. Switching pages inside the single-page workbench keeps the selected language.
7. The language selection changes interface text only.
8. The URL is the source of truth; no persistent browser-storage preference is added.
9. The parameter and values are case-sensitive: `lang`, `zh-CN`, and `en-US`.

## 5. Confirm the untranslated boundary

Switching from `zh-CN` to `en-US` must not change:

- user input
- project and client names
- target addresses and scope entries
- artifact content
- evidence records and raw output
- findings
- generated report content
- command output, logs, stack traces, and unknown errors

Unknown errors keep the original server message. The UI must not invent a translated diagnosis or hide the original error.

The server must still redact secrets before returning the error. “Original message” means the post-redaction message.

## 6. Run the local workflow

1. Create or select an authorized project.
2. Inspect Project Overview, Stage Board, and Scope.
3. Run a `manual` or `stub` stage.
4. Submit the required artifact for the current stage.
5. Confirm the returned artifact path, SHA-256, and evidence ID.
6. Create an evidence-bound finding.
7. Generate and review the report.

For `exploitation` and `post-exploitation`, the UI requires a human-approval reference in both languages. A missing reference is an error, not a warning.

## 7. Check localized common errors

Exercise these checks in both languages:

1. Submit an empty required field.
2. Submit a POST without a CSRF token.
3. Check a target outside the authorized scope.
4. Attempt a stage that is not currently allowed.
5. Attempt an artifact that is not required for the current stage.
6. Attempt a finding with an invalid evidence ID.
7. Attempt `exploitation` without a human-approval reference.

The UI should display the localized message for these known categories.

## 8. Acceptance commands

```bash
PYTHONPATH=src python3 -m kali_claw --version
PYTHONPATH=src python3 -m unittest discover -s tests
python3 scripts/verify_web_ui.py
python3 scripts/verify_web_i18n.py
PYTHONPATH=src python3 -m kali_claw web serve --help
```

v0.5.2-alpha additionally requires:

1. `/?lang=zh-CN` and `/?lang=en-US` render their respective interface languages.
2. Refreshing either URL preserves the language.
3. In-app navigation preserves the language.
4. An unsupported language value falls back to `zh-CN`.
5. Common errors are localized.
6. Unknown errors remain in their original form.
7. Project, artifact, evidence, finding, and report data remain unchanged after switching.

The authoritative contract is [WEB-UI-STATUS.md](product/WEB-UI-STATUS.md).

Observed result:

```text
kali-claw 0.5.2a1
Ran 194 tests
OK (skipped=13)
Checks: 24/24 passed
Web UI acceptance: PASS
Checks: 36/36 passed
Web i18n acceptance: PASS
```

## 9. Limitations

- Local single-user operation only.
- No TLS, remote access, or multi-user authentication.
- Only interface text is localized.
- No automatic language detection.
- No machine translation.
- No translation of user input, project data, evidence, findings, or reports.
- No remote translation service or external CDN.
- Generated reports remain drafts requiring human review.
