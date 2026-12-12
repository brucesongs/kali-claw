# kali-claw v0.5.0-alpha Release Note

> **Release label**: v0.5.0-alpha  
> **Python package version**: `0.5.0a1`  
> **Release date**: 2026-12-12  
> **Previous release**: v0.4.2 (2026-12-04)  
> **Release type**: alpha  
> **Distribution**: source checkout only; no wheel in this release

## 1. Overview

v0.5.0-alpha is the first source-run alpha of the standard-driven, full-cycle penetration testing workbench. It closes MVP Increments 1–8 into a workflow that a penetration testing engineer can initialize, execute with deterministic stub artifacts, inspect, report, and retest locally.

The alpha is for evaluation and feedback. It is not production-ready and must not be represented as a formal assessment tool.

## 2. Released workflow

### Project and state

- Authorized project initialization with scope, time window, prohibited actions, and emergency contact.
- A 10-stage artifact-driven state machine:
  `project-scope`, `recon`, `asset-mapping`, `threat-model`, `vuln-analysis`, `vuln-verification`, `exploitation`, `post-exploitation`, `evidence-reporting`, `remediation-retest`.
- Scope matching for exact hosts, URL hosts, wildcard subdomains, IPv4/IPv6 CIDRs, and exclusions.

### Execution

- `manual`, `stub`, and explicit opt-in `claude-code` agent adapters.
- Target-type and stage-aware skill selection across 8 target types and 10 stages.
- Structured stage prompts with required artifacts, evidence contract, and safety boundaries.
- A real-tool runner using argv arrays, without a shell.

### Evidence and reporting

- Append-only evidence records with raw output and SHA-256 hashes.
- Evidence-bound findings and remediation retests.
- Draft report generation, including executive summary, findings, evidence index, remediation plan, and retest results.
- Project-tree audit before and after external-agent execution.

### External-agent boundary

- Environment allowlist and secret redaction.
- Default `network scoped` mode: model API hosts plus project-authorized hosts.
- Default macOS seatbelt sandbox with project and one-run scratch writes only.
- Explicit human approval for exploitation and post-exploitation.
- Artifact broker that prevents direct external-agent artifact writes and rejects overwrites.

## 3. Documentation

New or updated documents:

- [Quickstart v0.5.0](../QUICKSTART-v0.5.0.md)
- [Alpha sprint plan](../product/ALPHA-SPRINT-PLAN.md)
- [Workbench MVP status](../product/WORKBENCH-MVP-STATUS.md)
- [CHANGELOG](../../CHANGELOG.md)
- [README](../../README.md)

## 4. Acceptance

### Unit tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

Observed:

```text
Ran 138 tests
OK (skipped=9)
```

The nine skipped tests require loopback socket binding, which was not permitted in the release documentation environment.

### Stub end-to-end

Observed on the release branch:

- All 10 stages completed.
- 8 evidence records created.
- 1 evidence-bound finding created.
- 1 remediation retest recorded.
- Final report regenerated with retest results.
- Final project status: `complete`.

The quickstart reproduces this path without a model account or target connection.

### External-agent boundary

The boundary verifier contains 16 checks and is expected to exit 0 on a normal macOS shell:

```bash
python3 scripts/verify_agent_boundary.py
```

It was not rerun successfully in the nested documentation worktree because `sandbox-exec` cannot be nested; the observed result was exit code 2 with `SKIP: OS sandbox unavailable`. This is not counted as a pass. Historical Increment 7 verification on the development host reported all 16 checks as passing.

### Real model path

Claude Code CLI 2.1.140 argument compatibility was previously verified. A successful model response was not verified in this release because the available gateway was rate-limited and no fake model API was merged into this branch.

## 5. Security boundaries

1. **Authorization first** — projects store an authorization document hash and block execution when the document is missing, empty, or altered.
2. **Scope-derived egress** — the default external-agent network mode permits the model API and project-authorized hosts, not arbitrary internet access.
3. **Fail closed** — unavailable sandbox, proxy, scratch, or authentication state prevents execution.
4. **No shell for tool runs** — command strings are parsed as argv; wrappers and implicit redirection are rejected.
5. **Artifact control** — external agents must use `artifact submit`; existing artifacts cannot be overwritten.
6. **High-risk approval** — exploitation and post-exploitation require an explicit approval reference.
7. **Audit and redaction** — policy, proxy decisions, project-tree changes, and partial failure output are retained; auth values are redacted.

## 6. Limitations

1. No wheel is built or distributed.
2. The external-agent filesystem/network sandbox is macOS-only; other platforms fail closed.
3. The alpha does not verify a successful real model response.
4. DNS names are not resolved to IP addresses; CIDR entries match IP literals only.
5. Credential-directory read denial covers common locations, not a complete filesystem allowlist.
6. Stub artifacts are placeholders and carry no security meaning.
7. Reports are drafts and do not replace human review.
8. DJCP output is not a formal assessment conclusion.
9. CyberGym is not integrated into this alpha workflow; it remains the future vulnerability-verification module.

## 7. Known follow-up

1. Merge the fake model API, delivery script, and artifact-evidence task packages after their acceptance and reflection records are complete.
2. Add a repeatable one-command release verification flow.
3. Bind artifact submissions directly to evidence records.
4. Verify a full Claude Code stage through a local fake model API.
5. Add wheel packaging only after source-run acceptance is stable.

## 8. Upgrade notes

There is no v0.4.2 package upgrade path because this alpha is source-run only. Use the v0.5.0 quickstart from a clean checkout.
