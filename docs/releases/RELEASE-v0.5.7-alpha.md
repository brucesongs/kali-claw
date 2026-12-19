# Release v0.5.7-alpha

- Release target: **v0.5.7-alpha**
- Python package version: **0.5.7a1**
- Date: **2026-12-19**
- Status: **backend, frontend, acceptance, documentation, and version complete and integrated**
- Primary user: one authorized penetration testing engineer on one local machine

## 1. Release objective

v0.5.7-alpha makes the integrated browser workbench easier to operate:

1. **Sidebar navigation** — group pages by overview, authorization, assets, evidence, reports, and execution.
2. **Simplified project creation** — remove the authorization-document textarea; the frontend generates a local authorization record from project details.
3. **Optional CLI authorization profile** — reuse a local authorization profile to reduce repetitive input.
4. **CTF mode** — `project init --ctf` generates a local authorization record and a 24-hour window automatically.
5. **Lab mode** — `project init --lab` generates a separate local lab authorization record.
6. **Security-first palette** — use a green-led palette with blue and amber supporting colors instead of the previous black-blue theme.

This release does not change the product's core boundary: the Web UI is a local single-user workbench over the existing authorized workflow, not a hosted service and not a second execution model.

## 2. Target capabilities

### 2.0 Humanized Web UI

- Desktop layout uses a persistent sidebar.
- Navigation groups are ordered by workflow phase.
- Project creation no longer asks for pasted authorization-document text.
- The frontend derives a local authorization record from project name, client, scope, window, and emergency contact.
- The visual theme uses a dark green base with green, blue, and amber accents.

### 2.1 Coverage Tasks

The browser can turn an uncovered in-scope endpoint into a tracked task.

Supported input:

- one computed asset ID
- reason
- action

Target API:

```text
POST /api/projects/{project_id}/coverage/tasks
GET  /api/projects/{project_id}/coverage/tasks
POST /api/projects/{project_id}/coverage/tasks/status
```

Behavior:

- the asset must already exist in the computed graph;
- the task starts in `open`;
- duplicate endpoint tasks are rejected;
- status updates append history;
- unsupported transitions such as `deleted` are rejected;
- the task log is append-only.

### 2.2 Evidence Failure boundary

The browser can fail closed when an evidence read cannot be verified.

Failure cases:

- unknown evidence ID;
- missing raw output file;
- SHA-256 mismatch.

Behavior:

- the request still requires a local session;
- the response returns a sanitized error;
- the response must not return `framed_output` or `boundary_nonce`;
- the frontend renders the failure with text only.

## 3. Security boundaries

v0.5.7-alpha must not bypass:

- authorization
- project scope
- local session and CSRF
- sandbox policy
- high-risk human approval
- append-only evidence
- append-only coverage tasks
- SHA-256 verification
- untrusted-output framing

Additional boundaries:

- Web server binds to loopback by default and fails closed otherwise.
- Same-origin only; CORS is not enabled.
- Browser does not run raw shell commands.
- Browser does not directly connect to the target.
- Secrets are not stored in browser storage.
- Coverage tasks reference only computed assets.
- Coverage tasks are workflow aids, not evidence.
- Evidence failure responses never return raw output.
- Static assets remain local.
- Language state uses the URL, not browser storage.

## 4. Acceptance

Version:

```bash
PYTHONPATH=src python3 -m kali_claw --version
```

Expected:

```text
kali-claw 0.5.7a1
```

Required commands after implementation integration:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
PYTHONPATH=src python3 scripts/verify_web_ui.py
PYTHONPATH=src python3 scripts/verify_web_i18n.py
PYTHONPATH=src python3 scripts/verify_web_v053.py
PYTHONPATH=src python3 scripts/verify_web_v054.py
PYTHONPATH=src python3 scripts/verify_web_v055.py
PYTHONPATH=src python3 scripts/verify_web_v056.py
PYTHONPATH=src python3 scripts/verify_asset_graph.py
PYTHONPATH=src python3 scripts/verify_evidence_show.py
PYTHONPATH=src python3 scripts/verify_fake_model_multistage.py
PYTHONPATH=src python3 scripts/verify_fake_model_fullstage.py
```

Additional v0.5.7-alpha acceptance requirements:

1. Coverage reports expose uncovered in-scope endpoints.
2. Coverage task creation rejects unknown assets.
3. Coverage task creation rejects duplicate endpoints.
4. Coverage task status updates append history.
5. Coverage task status updates reject invalid transitions.
6. Evidence unknown-ID failure returns a sanitized error.
7. Evidence tampered-output failure returns a sanitized error.
8. Evidence failure responses omit `framed_output` and `boundary_nonce`.
9. Evidence failure rendering is text-only.
10. New UI text exists in both `zh-CN` and `en-US`.
11. Existing v0.5.5 acceptance checks remain green.

## 5. Limitations

- Implementation packages are complete and integrated.
- Coverage tasks do not automatically execute tests.
- Coverage tasks do not change the v0.5.5 coverage denominator.
- Evidence failure messages are intentionally minimal.
- No new CLI commands are planned for coverage tasks.
- The Web UI remains local and single-user.
- Formal reports still require human review.

## 6. Version strategy

Each delivered update increments the final version segment:

```text
v0.5.5-alpha → v0.5.7-alpha
```

Python package versions use the `a1` suffix:

```text
0.5.5a1 → 0.5.7a1
```

Every delivered update must update `VERSION`, `pyproject.toml`, and `src/kali_claw/__init__.py` together, and must update the relevant README, CHANGELOG, quickstart, user guide, status document, and release note.

## 7. Documentation

- [QUICKSTART-v0.5.7-alpha.md](../QUICKSTART-v0.5.7-alpha.md)
- [USER-GUIDE-v0.5.7-alpha.md](../USER-GUIDE-v0.5.7-alpha.md)
- [WEB-UI-STATUS.md](../product/WEB-UI-STATUS.md)
- [Product Documentation](../product/README.md)

## 8. Current status

| Task package | Scope | Status |
|---|---|---|
| P1 | Web backend API for coverage tasks and evidence failure responses | Complete |
| P2 | Web frontend pages and bilingual controls | Complete |
| P3 | End-to-end acceptance and regression checks | Complete |
| P4 | Version and delivery documentation | Complete |

Observed on the current documentation branch:

```text
PYTHONPATH=src python3 -m kali_claw --version
kali-claw 0.5.7a1

PYTHONPATH=src python3 scripts/verify_web_v055.py
Checks: 48/48 passed
Web v0.5.6 acceptance: PASS

PYTHONPATH=src python3 scripts/verify_web_v056.py
Checks: 39/39 passed
Web v0.5.7-alpha acceptance: PASS

PYTHONPATH=src python3 scripts/verify_web_v057.py
Checks: 12/12 passed
Web v0.5.7-alpha humanized UI acceptance: PASS
```

The integrated branch also passes the full unit-test suite (`Ran 344 tests / OK`), the existing Web UI acceptance (24/24), and the bilingual acceptance (36/36).

Delivery artifact:

```text
kali_claw-0.5.7a1-py3-none-any.whl
SHA-256: 422c882cd9d7774200686fc055e1df79016e716ddf8e8f45ba9d0c8ab8cd5a64
```

This document remains the authoritative contract for v0.5.7-alpha scope and acceptance.
