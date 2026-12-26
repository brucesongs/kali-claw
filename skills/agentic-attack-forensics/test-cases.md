
**Objective**: Validate authorized behavior with evidence-backed, reproducible outcomes.
# Agentic Attack Forensics — Test Cases

## TC-01: Evidence inventory completeness

**Given** agent, tool, cloud, model, endpoint, and network logs
**When** the forensic workflow is executed
**Then** each source has an evidence ID, time range, record count, hash, limitations, and custodian

## TC-02: Time normalization

**Given** events in multiple local time zones
**When** the master timeline is built
**Then** all events are normalized to UTC while preserving original timestamps

## TC-03: Identity correlation

**Given** a user, service principal, runner, token, and container ID
**When** events are joined
**Then** the identity map preserves original IDs and effective permissions

## TC-04: Agent execution reconstruction

**Given** an agent execution log
**When** the timeline is rebuilt
**Then** session, run, trace, model call, and tool call relationships are visible

## TC-05: Tool-call graph

**Given** tool-call telemetry
**When** the event graph is generated
**Then** each tool call has actor, identity, tool, target, status, duration, and approval state

## TC-06: Cloud permission probing

**Given** cloud audit logs
**When** permission-probe events are extracted
**Then** role, policy, resource, decision, identity, source, and follow-on actions are represented

## TC-07: Model provider correlation

**Given** model API or gateway logs
**When** correlated with agent events
**Then** request volume, model, identity, runner, errors, and cost anomalies are linked

## TC-08: Burst clustering

**Given** one-minute event records
**When** clustered by identity, runner, and session
**Then** the result shows event count, distinct tools, distinct targets, and error count

## TC-09: Retry and alternate path detection

**Given** failed tool calls followed by alternate tool calls
**When** the graph is analyzed
**Then** the retry path is preserved and labeled

## TC-10: Defense impairment detection

**Given** security tool or logging change events
**When** correlated with the attack timeline
**Then** the report identifies disabled tools, log changes, and evidence gaps

## TC-11: ATT&CK v19 mapping

**Given** confirmed reconstructed activity
**When** mapping to ATT&CK
**Then** only evidence-supported techniques are mapped and uncertain mappings are marked

## TC-12: Final forensic report

**Given** all analysis results
**When** the report is generated
**Then** it separates proven facts, inferences, and gaps, and includes recommended actions

## Test matrix

| Test | Scope | Expected result | Priority |
|---|---|---|---|
| TC-01 | Evidence inventory | Complete artifact metadata | HIGH |
| TC-02 | Time | UTC normalization | HIGH |
| TC-03 | Identity | Cross-source correlation | HIGH |
| TC-04 | Agent execution | Full run reconstruction | HIGH |
| TC-05 | Tool calls | Graph with approvals | HIGH |
| TC-06 | Cloud audit | Permission probing | HIGH |
| TC-07 | Model logs | Provider correlation | MEDIUM |
| TC-08 | Burst behavior | Clustered timeline | HIGH |
| TC-09 | Retries | Alternate paths | MEDIUM |
| TC-10 | Defense | Impairment evidence | HIGH |
| TC-11 | ATT&CK | Evidence-backed mapping | HIGH |
| TC-12 | Reporting | Clear conclusions | HIGH |

