# Release v0.5.5-alpha

- Release target: **v0.5.5-alpha**
- Python package version: **0.5.5a1**
- Date: **2026-12-18**
- Status: **documentation and version contract complete; implementation packages pending integration**
- Primary user: one authorized penetration testing engineer on one local machine

## 1. Release objective

v0.5.5-alpha extends the v0.5.4-alpha browser workbench from report delivery to evidence and asset traceability. It keeps the local single-user, bilingual interface and adds:

1. Asset Graph page
2. Coverage page
3. Untrusted Evidence Viewer page
4. Asset anchoring

The release does not change the product's core boundary: the Web UI is a local single-user workbench over the existing authorized workflow, not a hosted service and not a second execution model.

This closes the gap between raw tool output and a defensible coverage statement: the graph is computed, coverage is anchor-based, and evidence is read through a verified boundary.

## 2. New capabilities

### 2.1 Asset Graph page

The browser can inspect a deterministic asset graph computed from raw observations.

Supported input:

- one or more raw observations
- optional source label

The page shows:

- asset ID
- asset type
- value
- parent relation
- in-scope state
- observation count
- sources
- anchor count

Asset types:

- root domain
- subdomain
- IP
- service
- app
- endpoint

The upload path:

1. rejects an empty observation list
2. computes asset type, dedupe key, and parent relation server-side
3. rejects a user-supplied asset type or parent relation
4. merges duplicate observations without rewriting existing assets
5. appends the observation to an append-only log
6. returns created and updated asset IDs
7. returns conflicts without silently overwriting hierarchy

The browser cannot manually create an asset, choose an asset type, choose a parent, edit an asset, or delete an asset.

### 2.2 Coverage page

The browser can inspect endpoint coverage based on evidence and finding anchors.

Coverage definition:

```text
coverage = in-scope endpoints with an evidence or finding anchor
           ---------------------------------------------------
           total in-scope endpoints
```

The page shows:

- in-scope endpoint denominator
- tested endpoint numerator
- coverage percentage
- untested endpoint list
- dangling anchor list
- anchored out-of-scope asset list
- anchor count

Rules:

- Running a tool is not enough; only anchored evidence or findings count as tested.
- Out-of-scope assets never enter the denominator.
- Dangling anchors are reported, not silently discarded.
- Coverage is not manually editable.

### 2.3 Untrusted Evidence Viewer page

The browser can read one evidence record through a hash-verified, untrusted-output boundary.

The read path:

1. selects one evidence ID
2. recomputes the raw output SHA-256
3. compares the computed hash with the evidence index
4. generates a fresh 128-bit nonce for this read
5. frames the raw output between the nonce boundary markers
6. neutralizes any forged boundary markers inside the raw output
7. returns the record, framed output, integrity state, and nonce

Failure behavior:

- unknown evidence ID
- missing raw output file
- hash mismatch
- any attempt to modify stored evidence

The read path never modifies the stored raw output or evidence index.

### 2.4 Asset anchoring

The browser can bind evidence or finding records to computed assets.

Supported paths:

1. write-time anchoring during `evidence add` or `finding add`
2. post-hoc anchoring through `asset anchor`

The anchor contract:

- the asset must already exist in the computed graph
- the evidence or finding record must already exist
- the anchor log is append-only
- re-anchoring the same asset, record type, and record ID is idempotent
- unknown asset or record ID fails closed
- out-of-scope anchors are reported separately and never enter the coverage denominator

## 3. Security boundaries

v0.5.5-alpha must not bypass:

- authorization
- project scope
- local session and CSRF
- sandbox policy
- high-risk human approval
- append-only evidence
- append-only asset observations and anchors
- artifact destination validation
- report path validation
- SHA-256 verification
- untrusted-output framing

Additional boundaries:

- Web server binds to loopback by default and fails closed otherwise.
- Same-origin only; CORS is not enabled.
- Browser does not run raw shell commands.
- Browser does not directly connect to the target.
- Secrets are not stored in browser storage.
- Asset, coverage, evidence, and anchor state is not persisted in `localStorage` or `sessionStorage`.
- Asset type, hierarchy, and coverage are computed server-side.
- Coverage is derived from evidence and finding anchors, not from tool execution history.
- Untrusted raw output is data, not instructions.
- The Untrusted Evidence Viewer uses a fresh nonce per read and neutralizes forged markers.
- The Untrusted Evidence Viewer must render framed output with `textContent` or an equivalent text-only path, not `innerHTML`.
- Reading evidence never modifies the stored file.
- Policy page is read-only.
- Remediation retest records are append-only.
- Fake model is loopback-only and deterministic.
- Unknown errors retain the post-redaction server message.

## 4. Acceptance

Version:

```bash
PYTHONPATH=src python3 -m kali_claw --version
```

Expected:

```text
kali-claw 0.5.5a1
```

Required commands after implementation integration:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
PYTHONPATH=src python3 -m kali_claw web serve --help
PYTHONPATH=src python3 scripts/verify_web_ui.py
PYTHONPATH=src python3 scripts/verify_web_i18n.py
PYTHONPATH=src python3 scripts/verify_web_v053.py
PYTHONPATH=src python3 scripts/verify_web_v054.py
PYTHONPATH=src python3 scripts/verify_web_v055.py
PYTHONPATH=src python3 scripts/verify_asset_graph.py
PYTHONPATH=src python3 scripts/verify_evidence_show.py
PYTHONPATH=src python3 scripts/verify_fake_model_multistage.py
PYTHONPATH=src python3 scripts/verify_fake_model_fullstage.py
```

Additional v0.5.5-alpha acceptance requirements:

1. Asset Graph page imports raw observations and displays only computed assets.
2. Asset Graph page rejects an empty observation list.
3. Asset Graph page never accepts a user-supplied asset type or parent relation.
4. Asset Graph page exposes in-scope and out-of-scope state.
5. Coverage page shows the correct denominator, numerator, and percentage.
6. Coverage page does not count a tool run without an evidence or finding anchor.
7. Coverage page reports dangling anchors and anchored out-of-scope assets.
8. Untrusted Evidence Viewer verifies SHA-256 before returning raw output.
9. Untrusted Evidence Viewer uses a fresh nonce per read.
10. Untrusted Evidence Viewer neutralizes forged boundary markers.
11. Untrusted Evidence Viewer rejects unknown evidence IDs and hash mismatches.
12. Untrusted Evidence Viewer does not modify the stored raw output or evidence index.
13. Asset anchoring accepts only existing assets and existing evidence or finding records.
14. Asset anchoring is append-only and idempotent for the same triple.
15. Existing Web UI, bilingual, v0.5.3, v0.5.4, and fake model acceptance checks remain green.

## 5. Limitations

- Local single-user alpha.
- No TLS or multi-user authentication.
- Asset graph and coverage are computed from imported observations, not from a live network scan.
- Coverage measures anchored in-scope endpoints, not overall test quality or exploit success.
- Untrusted evidence framing protects the read path; it is not a full sandbox replacement.
- Asset observation and anchor logs are append-only and can grow on large projects.
- Report and evidence content still require human review before formal delivery.
- Fake model verification is deterministic acceptance only.

## 6. Version strategy

Each delivered update increments the final version segment:

```text
v0.5.5-alpha → v0.5.6-alpha
```

Python package versions use the `a1` suffix:

```text
0.5.5a1 → 0.5.6a1
```

Every delivered update must update `VERSION`, `pyproject.toml`, and `src/kali_claw/__init__.py` together, and must update the relevant README, CHANGELOG, quickstart, user guide, status document, and release note.

## 7. Documentation

- [QUICKSTART-v0.5.5-alpha.md](../QUICKSTART-v0.5.5-alpha.md)
- [USER-GUIDE-v0.5.5-alpha.md](../USER-GUIDE-v0.5.5-alpha.md)
- [WEB-UI-STATUS.md](../product/WEB-UI-STATUS.md)
- [Product Documentation](../product/README.md)

## 8. Current status

| Task package | Scope | Status |
|---|---|---|
| P1 | Web backend API for asset graph, coverage, untrusted evidence view, and anchoring | Complete |
| P2 | Web frontend pages and bilingual controls | Complete |
| P3 | End-to-end acceptance and full-stage regression | Complete |

Observed:

```text
Ran 320 tests
OK (skipped=13)
Checks: 24/24 passed
Web UI acceptance: PASS
Checks: 36/36 passed
Web i18n acceptance: PASS
Checks: 48/48 passed
Web v0.5.5 acceptance: PASS
```

Wheel:

```text
kali_claw-0.5.5a1-py3-none-any.whl
SHA-256: e7ac54b946a4f41285ea5340f0e1355ccd7a32fbcedd18dcfdd0389ea506534c
```
| P4 | Version and delivery documentation | Complete |

Domain-layer and CLI foundation already present in the current code baseline:

- `src/kali_claw/assets.py`
- `src/kali_claw/evidence.py`
- `src/kali_claw/untrusted.py`
- `src/kali_claw/cli.py`
- `scripts/verify_asset_graph.py`
- `scripts/verify_evidence_show.py`

This document remains the authoritative contract for v0.5.5-alpha scope and acceptance.
