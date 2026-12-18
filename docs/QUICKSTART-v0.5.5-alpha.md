# kali-claw v0.5.5-alpha Quickstart

> Status: **documentation and version contract complete; implementation packages pending integration**.
> Release target: **v0.5.5-alpha** / Python package version `0.5.5a1`.
> Primary user: one authorized penetration testing engineer on one local machine.

This quickstart shows the target v0.5.5-alpha browser workflow and the equivalent CLI commands that already exercise the same domain model. The browser steps describe the contract that the Web backend and frontend task packages must implement.

## 1. Prerequisites

- macOS or Linux
- Python 3.11 or newer
- A local `kali-claw` source checkout or installed package
- An explicit project workspace root
- Authorization for every target you import

v0.5.5-alpha does not require:

- a remote model account
- a public network listener
- a database server
- a container runtime

## 2. Verify the version

```bash
PYTHONPATH=src python3 -m kali_claw --version
```

Expected:

```text
kali-claw 0.5.5a1
```

## 3. Start the local Web workbench

```bash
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

The service is local and single-user. It must not be exposed to a network interface other than loopback.

## 4. Create a project

Browser path:

1. Open **Dashboard**.
2. Select **New Project**.
3. Enter the project name, client, engagement dates, target type, and authorized scope.
4. Submit the form.

CLI equivalent:

```bash
PYTHONPATH=src python3 -m kali_claw project init \
  --name "Example Web Test" \
  --client "Example Client" \
  --output projects/example-web-test \
  --target-type web \
  --scope example.com \
  --authorization-file ./authorization.pdf \
  --start-time 2026-12-18T09:00:00+08:00 \
  --end-time 2026-12-19T18:00:00+08:00 \
  --emergency-contact "security@example.com"
```

## 5. Import asset observations

Browser path:

1. Open **Asset Graph**.
2. Select the project.
3. Paste raw observations, one per line or as JSON objects.
4. Optional: set the observation source, for example `recon`.
5. Submit the batch.

CLI equivalent:

```bash
PYTHONPATH=src python3 -m kali_claw asset add \
  --project projects/example-web-test \
  --observation https://example.com/login \
  --observation https://api.example.com/login \
  --source recon
```

Rules:

- The observation list cannot be empty.
- Asset type, dedupe key, and parent relation are computed by the server.
- You cannot manually set an asset type or parent relation.
- Existing assets are never rewritten.
- The observation log is append-only.

## 6. Inspect the asset graph

Browser path:

1. Open **Asset Graph**.
2. Select the project.
3. Review the root domain, subdomain, IP, service, app, and endpoint hierarchy.
4. Use **Tree** or **Mermaid** to inspect relationships.
5. Review in-scope and out-of-scope state.

CLI equivalent:

```bash
PYTHONPATH=src python3 -m kali_claw asset list \
  --project projects/example-web-test

PYTHONPATH=src python3 -m kali_claw asset graph \
  --project projects/example-web-test \
  --format tree

PYTHONPATH=src python3 -m kali_claw asset graph \
  --project projects/example-web-test \
  --format mermaid
```

## 7. Inspect endpoint coverage

Browser path:

1. Open **Coverage**.
2. Select the project.
3. Review:
   - in-scope endpoints
   - tested endpoints
   - coverage percentage
   - untested endpoints
   - dangling anchors
   - anchored out-of-scope assets

CLI equivalent:

```bash
PYTHONPATH=src python3 -m kali_claw asset coverage \
  --project projects/example-web-test
```

Coverage rule:

```text
coverage = in-scope endpoints with an evidence or finding anchor
           ---------------------------------------------------
           total in-scope endpoints
```

Running a tool is not enough. Only anchored evidence or findings count as tested.

## 8. Add evidence and anchor it

Browser path:

1. Open **Evidence**.
2. Select **Add Evidence**.
3. Fill the stage, skill, tool, target, command, result summary, and raw output.
4. Select an asset ID from the computed asset graph.
5. Submit the record.

CLI equivalent:

```bash
PYTHONPATH=src python3 -m kali_claw evidence add \
  --project projects/example-web-test \
  --stage recon \
  --skill recon-osint \
  --tool nmap \
  --tool-version 7.94 \
  --target example.com \
  --command "nmap -sV example.com" \
  --raw-output ./nmap.txt \
  --result-summary "One endpoint confirmed" \
  --judgement asset-confirmed \
  --asset-id "endpoint:https://example.com/login"
```

Rules:

- The asset ID must already exist in the computed graph.
- An empty or unknown asset ID is rejected.
- The evidence record is append-only.
- High-risk stages still require human approval.

## 9. View one evidence record safely

Browser path:

1. Open **Untrusted Evidence Viewer**.
2. Select the project.
3. Enter or select an evidence ID, for example `EV-0001`.
4. Review:
   - integrity state
   - SHA-256 verification result
   - framed raw output
   - boundary nonce

CLI equivalent:

```bash
PYTHONPATH=src python3 -m kali_claw evidence show \
  --project projects/example-web-test \
  --id EV-0001
```

Rules:

- The raw output hash is recomputed before the content is returned.
- A fresh 128-bit nonce is generated for each read.
- Forged boundary markers inside the raw output are neutralized.
- Unknown evidence, a missing file, or a hash mismatch fails closed.
- Reading never modifies the stored raw output or evidence index.

## 10. Anchor an existing evidence or finding record

Browser path:

1. Open **Asset Graph** or **Evidence**.
2. Select **Anchor**.
3. Choose an asset ID from the computed graph.
4. Choose `evidence` or `finding`.
5. Enter the record ID.
6. Optional: add a note.
7. Submit the anchor.

CLI equivalent:

```bash
PYTHONPATH=src python3 -m kali_claw asset anchor \
  --project projects/example-web-test \
  --asset-id "endpoint:https://example.com/login" \
  --evidence EV-0001
```

Rules:

- The asset and record must already exist.
- The anchor log is append-only.
- Re-anchoring the same asset, record type, and record ID is idempotent.
- Out-of-scope anchors are reported, but they do not enter the coverage denominator.

## 11. Acceptance commands

Run:

```bash
PYTHONPATH=src python3 -m kali_claw --version
PYTHONPATH=src python3 -m unittest discover -s tests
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

Expected version:

```text
kali-claw 0.5.5a1
```

Observed result:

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

## 12. Limitations

- The Web UI remains local and single-user.
- Asset graph and coverage are based on imported observations, not an automatic live scan.
- Coverage is an anchor-based process metric, not a quality or exploitability score.
- Untrusted evidence framing protects the read path; it does not replace the sandbox.
- The asset observation and anchor logs are append-only and can grow.
- Formal reports still require human review.

## 13. Documentation

- [User Guide](USER-GUIDE-v0.5.5-alpha.md)
- [Release Note](releases/RELEASE-v0.5.5-alpha.md)
- [Web UI Status](product/WEB-UI-STATUS.md)
- [Product Documentation](product/README.md)
