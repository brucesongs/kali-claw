# kali-claw v0.5.0-alpha Quickstart

> Release: [v0.5.0-alpha](releases/RELEASE-v0.5.0-alpha.md)  
> Package version: `0.5.0a1`  
> Status: alpha, local wheel verified
> Intended user: an authorized penetration testing engineer

This quickstart produces a complete local workflow with deterministic placeholder artifacts. It does **not** prove a security finding and does **not** contact `example.com`.

## 1. Prerequisites

Required:

- Python 3.11 or newer
- A Git checkout of this repository
- A writable temporary directory

No third-party Python package is required for the CLI or unit test suite.

Optional, only for the external `claude-code` adapter:

- macOS with `sandbox-exec`
- Claude Code CLI 2.1.140 or newer
- A valid API key in the environment expected by the adapter

This alpha builds a local wheel for verification but does not publish it to PyPI or GitHub Releases.

Local wheel:

```text
dist/kali_claw-0.5.0a1-py3-none-any.whl
SHA-256: 350ce34327b806c268f1bf06a837a2a8cae31ce351feee98ce8909dffdfc8c90
```

## 2. Run from source

```bash
git clone <repository-url> kali-claw
cd kali-claw
PYTHONPATH=src python3 -m kali_claw --version
```

Expected output:

```text
kali-claw 0.5.0a1
```

Run the unit tests:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

Observed on the release branch:

```text
Ran 159 tests
OK (skipped=13)
```

The 13 skipped tests require permissions that this execution context does not provide. They are not counted as passes.

## 3. Complete a local stub workflow

The following sequence uses `stub`, a deterministic adapter that writes placeholder artifacts. It exercises project initialization, stage ordering, evidence, findings, report generation, and retest without a model or target connection.

```bash
SMOKE=/tmp/kali-claw-alpha-smoke
rm -rf "$SMOKE"
mkdir -p "$SMOKE"
printf 'Signed alpha authorization\n' > "$SMOKE/authorization.txt"

PYTHONPATH=src python3 -m kali_claw project init \
  --name "Alpha Smoke" \
  --client "Internal QA" \
  --target-type web \
  --scope example.com \
  --scope '*.example.com' \
  --authorization-file "$SMOKE/authorization.txt" \
  --start-time "2026-12-12T09:00:00+08:00" \
  --end-time "2026-12-12T18:00:00+08:00" \
  --emergency-contact "Security duty desk" \
  --output "$SMOKE/project"

for stage in recon asset-mapping threat-model vuln-analysis vuln-verification; do
  PYTHONPATH=src python3 -m kali_claw run "$stage" \
    --project "$SMOKE/project" \
    --agent stub \
    --target example.com
done

PYTHONPATH=src python3 -m kali_claw run exploitation \
  --project "$SMOKE/project" \
  --agent stub \
  --target example.com \
  --human-approval APPROVAL-alpha-smoke

PYTHONPATH=src python3 -m kali_claw run post-exploitation \
  --project "$SMOKE/project" \
  --agent stub \
  --target example.com \
  --human-approval APPROVAL-alpha-smoke

PYTHONPATH=src python3 -m kali_claw report generate \
  --project "$SMOKE/project"

printf 'Alpha retest raw output\n' > "$SMOKE/retest.txt"

PYTHONPATH=src python3 -m kali_claw finding add \
  --project "$SMOKE/project" \
  --title "Alpha smoke finding" \
  --risk low \
  --asset example.com \
  --skill web-sqli \
  --evidence EV-0001

PYTHONPATH=src python3 -m kali_claw retest run \
  --project "$SMOKE/project" \
  --finding F-0001 \
  --verdict remediated \
  --result-summary "Alpha smoke remediation recorded" \
  --raw-output "$SMOKE/retest.txt"

PYTHONPATH=src python3 -m kali_claw report generate \
  --project "$SMOKE/project"

PYTHONPATH=src python3 -m kali_claw project status \
  --project "$SMOKE/project"
```

Observed result:

- Current stage: `complete`
- Completed stages: all 10 workflow stages
- Evidence records: 8
- Findings: 1
- Report ready: yes

The generated report is a draft with placeholder data. Review it before treating any part as engagement output.

## 4. Inspect the workflow contract

```bash
PYTHONPATH=src python3 -m kali_claw stage list
PYTHONPATH=src python3 -m kali_claw skill list --project "$SMOKE/project"
PYTHONPATH=src python3 -m kali_claw skill recommend \
  --project "$SMOKE/project" \
  --stage asset-mapping
PYTHONPATH=src python3 -m kali_claw scope check \
  --project "$SMOKE/project" \
  --target https://www.example.com
```

The first `skill prompt` command requires an in-scope target:

```bash
PYTHONPATH=src python3 -m kali_claw skill prompt \
  --project "$SMOKE/project" \
  --stage asset-mapping \
  --target example.com
```

## 5. Submit a controlled artifact

`artifact submit` accepts only the current stage's required artifacts, rejects overwrites, and requires explicit approval for exploitation and post-exploitation. This example submits the first recon artifact in a new project:

```bash
ART=/tmp/kali-claw-alpha-artifact
rm -rf "$ART"
mkdir -p "$ART"
printf 'Signed artifact authorization\n' > "$ART/authorization.txt"

PYTHONPATH=src python3 -m kali_claw project init \
  --name "Artifact Smoke" \
  --client "Internal QA" \
  --target-type web \
  --scope example.com \
  --authorization-file "$ART/authorization.txt" \
  --start-time "2026-12-12T09:00:00+08:00" \
  --end-time "2026-12-12T18:00:00+08:00" \
  --emergency-contact "Security duty desk" \
  --output "$ART/project"

PYTHONPATH=src python3 -m kali_claw artifact submit \
  --project "$ART/project" \
  --stage recon \
  --destination recon/recon-report.md \
  --content "# Recon Report"
```

For an existing required artifact, the command fails instead of replacing it. A fresh project is used above because the completed smoke project has already passed the `recon` stage.

## 6. Record a real tool run

The tool runner uses an argv array and does not invoke a shell. This safe local example uses `python3`; it does not contact the target:

```bash
TOOL=/tmp/kali-claw-alpha-tool
rm -rf "$TOOL"
mkdir -p "$TOOL"
printf 'Signed tool authorization\n' > "$TOOL/authorization.txt"
PYTHON_VERSION="$(python3 --version)"

PYTHONPATH=src python3 -m kali_claw project init \
  --name "Tool Smoke" \
  --client "Internal QA" \
  --target-type web \
  --scope example.com \
  --authorization-file "$TOOL/authorization.txt" \
  --start-time "2026-12-12T09:00:00+08:00" \
  --end-time "2026-12-12T18:00:00+08:00" \
  --emergency-contact "Security duty desk" \
  --output "$TOOL/project"

PYTHONPATH=src python3 -m kali_claw tool run \
  --project "$TOOL/project" \
  --stage recon \
  --skill recon-osint \
  --tool python3 \
  --tool-version "$PYTHON_VERSION" \
  --target example.com \
  --command "python3 -c 'print(\"kali-claw-alpha-tool-smoke\")'" \
  --timeout 10
```

Before running a real security tool, confirm authorization, scope, timing, impact, and the client's prohibited-action list. Do not use this alpha against systems you are not explicitly authorized to test.

## 7. Optional external agent boundary

Inspect the effective policy:

```bash
PYTHONPATH=src python3 -m kali_claw policy show
PYTHONPATH=src python3 -m kali_claw policy show --project "$SMOKE/project"
```

Run an external agent only after prerequisites are satisfied:

```bash
PYTHONPATH=src python3 -m kali_claw run recon \
  --project "$SMOKE/project" \
  --agent claude-code \
  --network scoped \
  --sandbox required \
  --max-budget-usd 5
```

Defaults and boundaries:

| Control | Alpha behavior |
|---|---|
| Agent | Default is `manual`; `claude-code` is explicit opt-in |
| Network | Default `scoped`: model API hosts plus project-authorized hosts |
| OS sandbox | Default `required` on macOS; unavailable sandbox is fail closed |
| Environment | Child process receives only allowlisted variables |
| Secrets | Auth values are redacted before evidence storage |
| File writes | Project directory and one-run scratch directory only |
| Artifacts | External agents submit through `artifact submit`, not direct writes |
| High-risk stages | `exploitation` and `post-exploitation` require human approval |

Do not use `--network open` or `--sandbox off` outside an isolated debugging environment.

## 8. Boundary acceptance

On a normal macOS shell:

```bash
python3 scripts/verify_agent_boundary.py
```

Expected:

- Exit code 0
- 16 checks printed as `PASS`
- One stage evidence record with `boundary:seatbelt/network-scoped`

Observed on the integrated release branch: 16/16 checks passed in a normal macOS shell.

Inside a nested sandbox, the script may return exit code 2 with `SKIP: OS sandbox unavailable`. That result means the boundary was not verified; rerun it outside the nested sandbox.

## 9. Limitations

1. The alpha wheel was built locally, installed in a clean venv, and uploaded to the GitHub Release; it was not published to PyPI.
2. `stub` output is deterministic placeholder data and contains no security conclusion.
3. The external-agent sandbox relies on macOS seatbelt. Other platforms fail closed.
4. The fake-model CLI path is verified, but a real external model-provider response is not verified in this release.
5. DNS names are not resolved to IP addresses; CIDR entries match IP literals only.
6. The credential read restriction covers common credential directories, not a complete filesystem allowlist.
7. Reports are drafts and do not constitute a formal DJCP assessment conclusion.
8. CyberGym integration remains a future vulnerability-verification module, not part of this alpha workflow.

## 10. Cleanup

The smoke project may contain authorization text, raw output, and report data. Do not commit generated project directories to Git:

```bash
rm -rf "$SMOKE"
```

If the directory contains client data, follow your organization's data-retention and destruction policy instead of using the command above.
