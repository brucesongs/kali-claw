# v0.5.0-alpha One-Day Sprint Plan

> Date: 2026-12-12  
> Baseline commit: `aea72ad`  
> Release target: **v0.5.0-alpha** / Python package version `0.5.0a1`  
> Sprint objective: close the implemented workbench increments into an evaluable alpha, not to declare production readiness.

## 1. Sprint boundary

### In scope

1. Turn the existing full-cycle CLI into a source-run alpha that can be installed from a checkout and exercised without external services.
2. Make the alpha usable with a deterministic `stub` agent and an explicit, opt-in external `claude-code` agent.
3. Define acceptance commands, limitations, and security boundaries before broader distribution.
4. Record the task packages and reflection protocol used to coordinate the parallel work.

### Out of scope

1. A local wheel is built and install-verified, but no package is published in this alpha.
2. No GitHub release, PR merge, tag, or repository visibility change from this task package.
3. No real-target testing; the documented smoke flow uses `example.com` and deterministic placeholder artifacts.
4. No formal DJCP assessment conclusion and no replacement for a licensed assessor.
5. No content-marketing deliverable in this repository.

## 2. Task packages

The sprint was split into four independently reviewable packages. They start from the same baseline and are intended to be merged only after each package passes its own acceptance and reflection loop.

| Package | Workstream | Primary output | Acceptance gate |
|---|---|---|---|
| **P1 — fake model API** | Remove the dependency on a live model account while preserving the real Claude Code CLI path | Local deterministic API and tests for a successful `stream-json` result event | One real `claude-code` stage completes through the adapter, writes through `artifact submit`, and produces evidence |
| **P2 — delivery script** | Make acceptance repeatable with one command | Release verification script that runs unit tests, CLI checks, and the stub end-to-end flow | The command exits non-zero on any failure and prints a machine-readable summary |
| **P3 — artifact evidence binding** | Close the traceability gap between submitted artifacts and evidence records | Immutable artifact/evidence linkage and tests | Every accepted `artifact submit` result has a queryable evidence reference; overwrite attempts fail |
| **P4 — release documentation** | Make the alpha safe to evaluate and honest about limits | README, CHANGELOG, status, quickstart, release note, and this plan | Commands are executable, claims match observed results, limitations are explicit |

### Current branch status

This document was authored in the P4 documentation worktree. At the time this file was written, P1, P2, and P3 were assigned to separate worktrees but their changes were not present in this branch. Therefore this release documentation does not claim those packages are complete. Their status must be updated only after their branches are reviewed and merged.

## 3. Parallel execution rules

1. Each package owns a small, independently testable change.
2. No package may silently rewrite shared schemas or command contracts.
3. No package may weaken the default external-agent boundary.
4. Documentation claims must point to code, tests, or a command result.
5. A package is not complete when code is written; it is complete when its acceptance command passes and the three reflections below have been applied.

## 4. Triple reflection protocol

After every task package, perform exactly three reflections in this order:

### R1 — Correctness

Questions:

1. Can every factual claim be traced to code, a command, or a test result?
2. Do version numbers, command names, option names, and paths match the implementation?
3. Are skipped or unavailable checks reported as skipped rather than passed?
4. Does the result survive a clean checkout or a fresh temporary project?

Required action: correct the implementation or documentation before proceeding. Do not substitute an estimate for an unverified claim.

### R2 — Product value

Questions:

1. Can a penetration testing engineer get from checkout to a useful first workflow in one short session?
2. Is the next user action explicit?
3. Does the change advance authorization, evidence, findings, reporting, or retest rather than only adding internal structure?
4. Is the alpha boundary clear enough that the user does not mistake placeholder output for a security result?

Required action: remove friction that blocks the end-to-end workflow and make the first successful path prominent.

### R3 — Security and operations

Questions:

1. Does the change preserve fail-closed behavior for unavailable sandbox, proxy, scratch, or authorization state?
2. Are secrets excluded from child environments and redacted from evidence?
3. Is the default network mode still scope-derived rather than open?
4. Are high-risk actions still blocked without explicit human approval?
5. Can failures be diagnosed without exposing sensitive data?

Required action: strengthen the boundary or document a concrete limitation. Never describe an unverified security control as complete.

## 5. P4 reflection record

The initial documentation draft had five defects:

1. Version metadata remained at `0.4.2`, which contradicted the v0.5.0-alpha release.
2. The existing status note said “138 tests / 138 passed”, but the observed result was `Ran 138 tests ... OK (skipped=9)`.
3. No quickstart gave a copyable path from checkout to a complete stub workflow.
4. The release note did not explicitly state that no wheel was built.
5. The sprint plan risked implying that P1–P3 had completed even though their branches were not merged.

### R1 result

- Package version metadata was updated consistently to `0.5.0a1`.
- Test reporting now distinguishes executed, passed, and skipped counts.
- The quickstart records the observed stub result: complete workflow, 8 evidence records, 1 finding, and a final report.
- P1–P3 are marked as separate, not merged, and are not claimed as complete.

### R2 result

- The quickstart now starts with a local, deterministic end-to-end path that does not require a model account.
- The README links the alpha quickstart and release note before the historical project narrative.
- The status page separates “implemented in this release” from “required after alpha”.

### R3 result

- The release documents state that `stub` output is placeholder data and is not a security conclusion.
- The default external-agent mode is documented as `network scoped` plus `sandbox required`.
- `network open`, non-macOS sandbox use, real-model success, and wheel installation are explicitly listed as limitations.
- The quickstart tells users not to commit generated project directories that may contain client data.

### Reflection refinements

After applying the three reflections, the documentation was corrected again:

1. The unit-test skip reason is now specific: loopback socket binding is not permitted, not a generic environment capability.
2. The artifact and tool examples now use fresh projects; the earlier examples would have failed on a project whose `recon` stage was already complete.
3. The tool example now uses `python3` with a captured version string. `printf --version` is not portable and does not provide a useful version.
4. The complete stub workflow was rerun after changing package metadata, so the reported result uses `0.5.0a1`.

## 6. P4 verification record

| Check | Command | Observed result |
|---|---|---|
| Package version | `PYTHONPATH=src python3 -m kali_claw --version` | `kali-claw 0.5.0a1` |
| Unit tests | `PYTHONPATH=src python3 -m unittest discover -s tests` | `Ran 159 tests / OK (skipped=13)` |
| Delivery acceptance | `python3 scripts/verify_delivery.py` | `21/21 passed` |
| Stub end-to-end | Quickstart stage sequence | 10 stages complete, 8 evidence records, 1 finding, report ready |
| Artifact broker | Quickstart §5 | Required artifact accepted with size and SHA-256 |
| Tool runner | Quickstart §6 | `python3` exited 0 and produced `EV-0001` |
| Boundary script | `python3 scripts/verify_agent_boundary.py` | 16/16 passed in a normal macOS shell |
| Fake-model CLI path | `python3 scripts/verify_fake_model_e2e.py` | 11/11 passed on the integrated release branch |
| Document links | Local Markdown link check | No missing local links |

## 7. Post-alpha sequence

1. Extend the fake-model path beyond `recon` to multiple consecutive stages.
2. Run the delivery command on a clean checkout.
3. Evaluate PyPI publication after alpha feedback.
4. Keep CyberGym as the vulnerability verification module; do not restore it as the primary product narrative.
