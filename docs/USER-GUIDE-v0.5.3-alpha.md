# kali-claw v0.5.3-alpha User Guide

> Product: standard-driven, full-cycle penetration testing workbench
> Version: `v0.5.3-alpha` / Python package `0.5.3a1`
> Interface: local single-user Web UI with `zh-CN` and `en-US`
> User: one authorized penetration testing engineer on one local machine

This guide explains how to use the v0.5.3-alpha Web UI to run an authorized engagement from project setup through remediation retest. It assumes the operator already holds signed authorization and understands the target scope.

Current documentation status: the v0.5.3-alpha version and delivery contract is complete; implementation packages are pending integration. This guide defines the target operator workflow and the boundaries that the implementation must preserve.

## 1. Safety model

Before every session, confirm:

1. The engagement is authorized and within its time window.
2. The target entered into the project is within the authorized scope.
3. The Web server binds only to `127.0.0.1`.
4. The effective policy is available and valid.
5. `exploitation` and `post-exploitation` have a recorded human-approval reference.
6. Evidence, artifacts, findings, reports, and retests are treated as append-only records.

The Web UI does not provide a raw shell input, does not directly connect to the target from the browser, and does not weaken the runtime policy. It is a local workbench, not a hosted or multi-user service.

## 2. Start the workbench

```bash
PYTHONPATH=src python3 -m kali_claw web serve \
  --root . \
  --host 127.0.0.1 \
  --port 8765
```

Open:

```text
http://127.0.0.1:8765/?lang=zh-CN
http://127.0.0.1:8765/?lang=en-US
```

The selected language is retained by the URL. It changes interface text only and never rewrites project, artifact, evidence, finding, report, or retest data.

## 3. Dashboard

Use Dashboard to:

- create a project
- select the active project
- inspect project count, current stage, evidence count, finding count, and retest count
- identify authorization state
- move directly to the current workflow page

A project is not a scanning target. It is the local record of an authorized engagement, its scope, stage state, artifacts, evidence, findings, reports, and retests.

## 4. Project Overview

Project Overview shows:

- project and client identity
- target type
- authorization window
- current stage
- completed stages
- blocked reason
- artifact, evidence, finding, report, and retest counts
- generated report links

If authorization is missing, expired, or invalid, stop and resolve the authorization record before continuing.

## 5. Scope

Use Scope to:

- inspect authorization metadata and hash
- confirm the start and end time
- confirm the emergency contact
- review allowed and prohibited scope entries
- check whether one target is in scope

An out-of-scope target must be rejected. Do not attempt to work around the scope result by changing target spelling, DNS aliases, or project metadata.

## 6. Policy

Policy is a read-only boundary view.

It shows:

- sandbox mode
- sandbox availability and detail
- network mode
- API host allowlist
- write-path boundary
- allowed, denied, and built-in tools
- maximum budget, if configured
- project scope entries

Use Policy before any external agent run. If sandbox support is unavailable or the policy is invalid, treat the run as blocked. Do not use the browser to relax the boundary.

The page does not offer controls that can:

- disable the sandbox
- widen network access
- add arbitrary write paths
- remove API host restrictions
- increase the budget
- bypass project scope

## 7. Stage Board

Stage Board shows the ten-stage workflow and each stage's required artifacts.

For each stage, confirm:

- current state
- required artifact destination
- high-risk flag
- blocked reason
- next available action

Use Agent Run to execute the stage and Artifact to submit the required artifact. Stage state changes only after the required artifact and evidence are accepted.

## 8. Agent Run

Agent Run queues a stage job.

1. Select the stage.
2. Select the agent:
   - `manual`
   - `stub`
   - an explicitly selected `claude-code`
3. Select the target and skill when applicable.
4. For `exploitation` or `post-exploitation`, enter a human-approval reference.
5. Submit the job.
6. Poll the job status.
7. Review the result, artifacts, evidence, and failure class.

The browser does not run arbitrary shell commands. External agent execution continues to use the existing adapter and `build_policy()` boundary.

## 9. Artifact

Artifact supports two submission modes.

### Paste content

1. Open Artifact.
2. Select the current stage.
3. Confirm the required destination.
4. Paste UTF-8 Markdown or JSON content.
5. Enter human approval when required.
6. Submit.

### Upload a file

1. Open Artifact.
2. Select the current stage.
3. Confirm the required destination.
4. Select one local UTF-8 file.
5. Enter human approval when required.
6. Submit.

After submission, record:

- artifact path
- artifact size
- SHA-256
- evidence ID
- high-risk approval reference, if applicable

The server chooses the final project-relative path. The browser cannot supply an arbitrary local path. Existing artifacts are not overwritten. A failed evidence binding must not leave an untracked artifact.

## 10. Evidence

Evidence lists the append-only evidence records for the project.

For each record, review:

- evidence ID
- stage
- skill
- tool and version
- target
- command
- result summary
- judgement
- SHA-256
- raw-output path
- operator
- timestamps

Retest evidence appears with stage `remediation-retest`. There is no edit or delete action for evidence. If a record is wrong, add a new evidence record and document the correction in the report; do not rewrite history.

## 11. Finding

Finding creation is evidence-bound.

Required information:

- title
- risk
- asset
- skill
- one or more valid evidence IDs
- description

After creation, the finding registry can show:

- finding ID
- risk
- asset
- status
- latest retest verdict
- evidence references

A finding without evidence is not accepted.

## 12. Report

Use Report to generate or regenerate the project report.

Generated files:

- `final-report.md`

Download is whitelist-only. The UI must reject:

- unknown filenames
- path traversal
- absolute paths
- encoded paths
- files that have not been generated

Generated reports are drafts. A human must review scope, evidence, limitations, findings, remediation guidance, and retest results before client delivery.

## 13. Remediation Retest

Use Remediation Retest only after reporting and only for an eligible finding.

### Inputs

1. Select a finding.
2. Select a verdict:
   - `remediated`
   - `still-vulnerable`
   - `not-verified`
3. Enter a non-empty result summary.
4. Paste the raw verification output.
5. Optionally identify the operator.
6. Submit.

### Outputs

- retest ID
- finding ID
- verdict
- evidence ID
- result path
- current project stage

### Verdict meaning

- `remediated`: the retest evidence supports that the finding is fixed.
- `still-vulnerable`: the retest evidence confirms the vulnerability remains.
- `not-verified`: the retest could not establish a conclusion. It does not mean the finding was fixed.

The retest is append-only. Existing retests cannot be edited or deleted. Invalid verdicts, invalid findings, empty summaries, and wrong project stages fail closed.

## 14. Fake model multi-stage verification

The fake model is a deterministic local harness for integration checks. It is not a production model provider.

Start it locally:

```bash
PYTHONPATH=src python3 -m kali_claw fake-model serve \
  --host 127.0.0.1 \
  --port 0
```

Run:

```bash
PYTHONPATH=src python3 scripts/verify_fake_model_multistage.py
```

Use it to verify that the real Claude Code CLI adapter can:

1. execute three consecutive stages: `recon`, `asset-mapping`, and `threat-model`
2. submit each required artifact
3. bind artifacts to evidence
4. enforce high-risk human approval
5. generate the final report
6. reach terminal project state

Do not use the fake model as evidence of a real vulnerability, and do not expose its port to another machine.

## 15. Language switching

To switch interface language:

```text
/?lang=zh-CN
/?lang=en-US
```

The language changes:

- navigation labels
- page titles
- field labels
- buttons
- status labels
- help text
- common validation and API errors

The language does not change:

- user input
- project and client names
- target addresses
- artifact content
- evidence and raw output
- findings
- generated reports
- command output
- logs
- stack traces
- unknown errors

## 16. Failure handling

Common failures and required responses:

| Failure | Required response |
|---|---|
| Authorization missing or expired | Stop work and resolve authorization |
| Target outside scope | Do not execute the target |
| Sandbox unavailable | Treat external agent execution as blocked |
| Invalid CSRF or session | Refresh the session and retry only the same operation |
| High-risk approval missing | Obtain approval before submission |
| Duplicate artifact destination | Add a new record through the supported workflow; do not overwrite |
| Oversized upload | Reduce or split the evidence according to the workflow; do not bypass the limit |
| Invalid finding or evidence reference | Correct the reference and resubmit |
| Wrong retest stage | Complete the required prior stages |
| Report generation failure | Fix the underlying project state; do not manually fabricate report files |
| Unknown server error | Preserve the post-redaction message and investigate |

## 17. Limitations

- One local operator and one workspace root per server session.
- No remote access, TLS, or multi-user authentication.
- Artifact upload is limited to one UTF-8 text file per request.
- Report download is limited to the generated `final-report.md`.
- Policy inspection is read-only.
- Remediation retest is operator-driven.
- Reports are drafts until reviewed.
- Fake model output is test data, not security evidence.

## 18. Documentation

- [QUICKSTART-v0.5.3-alpha.md](QUICKSTART-v0.5.3-alpha.md)
- [WEB-UI-STATUS.md](product/WEB-UI-STATUS.md)
- [RELEASE-v0.5.3-alpha.md](releases/RELEASE-v0.5.3-alpha.md)
- [Product documentation index](product/README.md)
