# kali-claw v0.5.2-alpha Release Note

> Date: 2026-12-13
> Package version: `0.5.2a1`
> Status: alpha, local Web UI workbench with Chinese/English interface switching
> Primary user: one authorized penetration testing engineer on one local machine

## 1. Overview

v0.5.2-alpha keeps the v0.5.1-alpha local browser workbench and adds deterministic Chinese/English interface-language switching. This release does not replace the CLI, does not introduce a second agent runtime, and does not relax authorization, scope, sandbox, CSRF, append-only evidence, or human-approval controls.

This documentation task defines the v0.5.2-alpha contract and version metadata. Implementation task packages are integrated and verified separately.

## 2. Interface-language scope

### Default and URL parameter

- Default language: `zh-CN`
- Supported languages: `zh-CN`, `en-US`
- URL parameter: `lang`
- Chinese: `/?lang=zh-CN`
- English: `/?lang=en-US`
- Missing or unsupported value: fall back to `zh-CN`
- Refresh and in-app navigation: preserve the selected language
- URL is the source of truth; no persistent browser-storage preference
- Parameter and values are case-sensitive: `lang`, `zh-CN`, `en-US`

### Localized interface text

- Navigation labels
- Page titles
- Section headings
- Field labels
- Action buttons
- Empty, loading, and status labels
- Stage and high-risk warnings
- Form help text
- Locally generated validation messages
- Common Web workbench errors

### Localized common errors

- Required-field validation
- Invalid request format
- Missing or invalid CSRF token
- Session expired or unavailable
- Authorization missing, invalid, or expired
- Target outside scope
- Invalid stage or project state
- Missing high-risk human approval
- Invalid, duplicate, or out-of-bounds artifact destination
- Invalid evidence reference
- Report generation failure
- Local server or job unavailable

### Non-translated content

- User input and form values
- Project and client names
- Target addresses and scope entries
- Authorization records
- Artifact content
- Evidence records and raw output
- Finding records
- Generated report content
- Command output
- Log messages
- Stack traces
- Unknown server errors

Unknown errors must retain the original server message. The UI must not invent a translated diagnosis, hide the error, or replace it with a generic success message.

The server must still apply secret redaction before returning an unknown error. “Original message” means the post-redaction server message.

## 3. Documentation

- [QUICKSTART-v0.5.2-alpha.md](../QUICKSTART-v0.5.2-alpha.md)
- [USER-GUIDE-v0.5.2-alpha.md](../USER-GUIDE-v0.5.2-alpha.md)
- [WEB-UI-STATUS.md](../product/WEB-UI-STATUS.md)
- Updated [README](../../README.md)
- Updated [CHANGELOG](../../CHANGELOG.md)
- Updated [product documentation index](../product/README.md)
- Updated [release index](README.md)

## 4. Acceptance

### Version

```bash
PYTHONPATH=src python3 -m kali_claw --version
```

Expected:

```text
kali-claw 0.5.2a1
```

`VERSION`, `pyproject.toml`, and `src/kali_claw/__init__.py` must all contain `0.5.2a1`.

### Existing Web UI acceptance

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
python3 scripts/verify_web_ui.py
python3 scripts/verify_web_i18n.py
```

All tests must pass. Skipped tests must remain reported as skipped, not passed.

Observed:

```text
Ran 194 tests
OK (skipped=13)
Checks: 24/24 passed
Web UI acceptance: PASS
Checks: 36/36 passed
Web i18n acceptance: PASS
```

### v0.5.2-alpha i18n acceptance

1. `/` and `/?lang=zh-CN` render Chinese interface text.
2. `/?lang=en-US` renders English interface text.
3. Refreshing either URL preserves the language.
4. In-app navigation preserves the language.
5. An unsupported `lang` value falls back to `zh-CN`.
6. Required-field and CSRF errors are localized in both languages.
7. Authorization and scope errors are localized in both languages.
8. High-risk approval errors are localized in both languages.
9. Unknown errors retain the server-provided original text.
10. Project, artifact, evidence, finding, and report content remain unchanged after language switching.
11. No remote translation API, external CDN, or external language resource is requested.

## 5. Security boundaries

- Default loopback bind only.
- Local session cookie and CSRF token for state-changing requests.
- Same-origin only; no CORS.
- No browser raw shell execution.
- No direct browser-to-target connection.
- No secret storage in browser storage.
- No edit or delete for existing evidence or artifacts.
- No bypass of authorization, scope, or high-risk human approval.
- No translation side effects on domain records.
- No external translation dependency.
- No persistent browser-storage language preference.
- Invalid language values fall back to `zh-CN` and must not create path, URL, or HTML injection.
- Unknown errors remain untranslated but must not expose unredacted secrets.
- Fail closed when policy or sandbox support is unavailable.

## 6. Limitations

- Local single-user alpha; no remote deployment.
- No TLS or multi-user authentication.
- Interface-language switching only; no report translation.
- No machine translation or automatic browser-language detection.
- No translation of user input, project data, evidence, findings, or reports.
- Remediation retest and policy inspection remain CLI-only.
- Generated reports remain drafts requiring human review.
- A local wheel is built and install-verified, but it is not published to PyPI.

Wheel:

```text
kali_claw-0.5.2a1-py3-none-any.whl
SHA-256: 4ab043f9bf1000fb0e16222b42a1a6c8b145937afe87a0c66c177e3de3dffc89
```

## 7. Version strategy

Each delivered update increments the final version segment:

```text
v0.5.2-alpha → v0.5.3-alpha
```

Python package versions use the `a1` suffix:

```text
0.5.2a1 → 0.5.3a1
```

Every delivered update must update `VERSION`, `pyproject.toml`, and `src/kali_claw/__init__.py` together, and must update the relevant README, CHANGELOG, quickstart, user guide, status document, and release note.

## 8. Upgrade notes

Existing v0.5.1-alpha local projects remain compatible. Interface language is display state and does not require a project migration.

Before upgrading, preserve:

- authorization records
- scope records
- artifacts
- evidence index and raw output
- finding registry
- reports
- retest records

Do not manually edit generated project state while the Web server is running.
