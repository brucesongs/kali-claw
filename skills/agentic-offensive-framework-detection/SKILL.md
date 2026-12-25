---
name: agentic-offensive-framework-detection
description: "Authorized defensive detection and response for agentic offensive frameworks such as ARTEX, CAIRN, PentAGI, HexStrike, and Cyber Strike AI — covering high-frequency bursts, cloud permission probing, API call spikes, tool-call telemetry, MITRE ATT&CK v19 mapping, Sigma/Elastic/Splunk/Falco detections, false-positive tuning, and forensic evidence collection."
origin: agent-plan-2026-12
version: "0.2.0.2"
compatibility:
  - openclaw
  - claude-code
  - cursor
  - windsurf
allowed-tools:
  - Bash
  - Read
  - Write
  - Edit
  - Glob
  - Grep
  - WebFetch
metadata:
  domain: defense-detection
  category: ai-agent-monitoring
  tool_count: 11
  guide_count: 4
  mitre: "T1595-Active Scanning, T1526-Cloud Service Discovery, T1078-Valid Accounts, T1059-Command and Scripting Interpreter"
  last_reviewed: "2026-12-25"
  keywords:
    - agentic security
    - ARTEX
    - CAIRN
    - PentAGI
    - HexStrike
    - Cyber Strike AI
    - tool-call telemetry
    - Sigma
    - Elastic Security
    - Splunk
    - Falco
    - MITRE ATT&CK v19
    - evidence collection
---

# Skill: Agentic Offensive Framework Detection

> **Supplementary Files**:
> - `payloads.md` — Defensive detection query patterns, log-field checks, Sigma/Elastic/Splunk/Falco templates, and evidence bundle templates
> - `test-cases.md` — 12 structured validation cases for telemetry coverage, burst detection, cloud permission probing, tool-call abuse, detection quality, and response readiness
> - `guides/01-framework-behavior-signatures.md` — Observable behavior of agentic offensive frameworks and how to distinguish them from ordinary automation
> - `guides/02-siem-and-cloud-detection.md` — Sigma, Elastic, Splunk, and Falco implementation patterns for AI control-plane and tool-call telemetry
> - `guides/03-response-and-evidence-collection.md` — Containment, scoping, forensic preservation, and report structure for authorized response
> - `guides/04-detection-tuning-and-validation.md` — Baseline construction, false-positive reduction, purple-team validation, and coverage measurement

## Summary

This skill detects and responds to unauthorized use of agentic offensive frameworks in **authorized, defensive environments**. It focuses on five representative families: ARTEX, CAIRN, PentAGI, HexStrike, and Cyber Strike AI. These frameworks can drive reconnaissance, vulnerability scanning, tool invocation, and report generation with limited human intervention. Their distinctive signals are usually not a single malicious payload, but a **pattern of high-frequency bursts**, unusual model/API consumption, cloud permission probing, repeated tool calls, and rapid branching from discovery to exploitation attempts.

**Tools**: Sigma, Elastic Security (EQL/ES|QL), Splunk, Falco, jq, Python, kubectl, AWS CloudTrail, Azure Activity Log, Google Cloud Audit Logs, OpenTelemetry, GitHub Actions logs, process/EDR telemetry

**Domain**: defense-detection

**MITRE ATT&CK v19 mapping**: T1595 Active Scanning, T1526 Cloud Service Discovery, T1078 Valid Accounts, T1059 Command and Scripting Interpreter. Mappings should be revalidated against the current ATT&CK STIX/JSON matrix before production use.

## Description

Agentic offensive frameworks change the operational tempo and telemetry shape of an intrusion. Instead of one operator issuing a small number of commands, an agent may issue hundreds of model calls, tool calls, and cloud API requests in a few minutes. The framework may:

- Enumerate cloud permissions before acting
- Call model APIs in bursts
- Invoke tools such as shells, browsers, scanners, file readers, and HTTP clients
- Retry failed actions and branch across alternate paths
- Produce large intermediate artifacts and autonomous reports

For defenders, this creates both an opportunity and a trap. The volume of telemetry is high, but many events resemble ordinary automation, CI/CD, or developer activity. A naïve detector that pages on every burst will fail. The useful approach is to correlate **identity + source process + model API + tool call + cloud control-plane action + egress** and to distinguish legitimate automation from behavior that lacks a corresponding change ticket, service identity, or allow-listed runner.

## Use Cases

1. **Authorized detection engineering** — Build and tune detections for agentic offensive framework behavior in lab or production monitoring
2. **SOC triage** — Investigate a suspected unauthorized ARTEX, CAIRN, PentAGI, HexStrike, or Cyber Strike AI run
3. **Cloud control-plane monitoring** — Detect permission probing, role discovery, and unusual API-call volume
4. **AI platform protection** — Monitor model API call spikes, tool-call logs, and anomalous autonomous workflows
5. **Forensic response** — Preserve and correlate process, application, API, and cloud evidence
6. **Purple-team validation** — Exercise detections against approved framework test traffic

## Core Tools

| Tool | Purpose | Command Example |
|------|---------|-----------------|
| **Sigma** | Portable detection logic and ATT&CK mapping | `sigma check rule.yml` |
| **Elastic Security** | Sequence and threshold analytics on ECS fields | See `guides/02-siem-and-cloud-detection.md` |
| **Splunk** | Correlate bursts across identity, process, and API telemetry | `index=cloud | stats count by user, source_ip` |
| **Falco** | Host and container syscall/runtime detection | `falco -c falco.yaml` |
| **jq** | Normalize JSON tool-call and agent logs | `jq '.tool_calls[] | {name, arguments}'` |
| **Python** | Correlate logs and calculate burst metrics | `python3 correlate.py --window 5m` |
| **OpenTelemetry** | Standardize trace IDs across services and tool calls | Instrument model gateway and tool runtime |
| **AWS CloudTrail** | Cloud permission and API-call evidence | `aws cloudtrail lookup-events` |
| **Azure Activity Log** | Entra/Azure permission and role evidence | `az monitor activity-log list` |
| **Google Cloud Audit Logs** | IAM and API evidence | `gcloud logging read` |
| **kubectl** | Kubernetes workload and pod identity evidence | `kubectl get pod -o wide` |

## Methodology

### Defensive Detection Chain

```
Scope → Telemetry Inventory → Baseline → Detection Design → Correlation
     → Tuning → Purple-Team Validation → Response → Evidence → Post-Incident Improvement
```

**1. Scope and authorization**

Document the environments, identities, model gateways, tool runtimes, cloud accounts, and time windows in scope. Confirm that the activity being tested or investigated is authorized and that no third-party systems are touched.

**2. Telemetry inventory**

Before writing detections, establish what is actually observable:

- Model API gateway logs
- Agent framework logs
- Tool-call or function-call traces
- Process execution and parent/child relationships
- Container runtime events
- Cloud control-plane audit logs
- DNS, HTTP, and egress telemetry
- Source-control and CI/CD activity
- Identity provider sign-in and token issuance events

Missing telemetry should be recorded as a control gap, not assumed to indicate safety.

**3. Baseline**

For each identity and runner, record normal request rates, tool-call mix, cloud API call volume, working hours, network egress, and repository activity. A detection threshold without a baseline is only a guess.

**4. Detection design**

Prefer combinations over single events:

- `identity + source process + model API burst + tool call`
- `service account + permission-denied spike + successful unusual API`
- `container + shell/tool execution + external model endpoint`
- `runner + unexpected repository checkout + scanner invocation`
- `user + rapid tool-call branching + new credential use`

**5. Correlation**

Use stable identifiers where available: trace ID, request ID, session ID, pod UID, cloud principal ARN, repository commit, and process GUID. Correlation across time and identity is more reliable than matching framework names alone.

**6. Tuning**

Measure precision and recall against captured authorized and unauthorized test traffic. Remove detections that cannot be validated, and tune thresholds to the environment rather than copying generic values.

**7. Purple-team validation**

Exercise each rule in an isolated, authorized lab. Record the exact telemetry generated, the expected alert, and any coverage gaps.

**8. Response and evidence**

If activity is confirmed unauthorized, preserve evidence before making disruptive changes when safe, then contain the identity, process, runner, or integration.

## Practical Steps

### Exercise 1: Inventory AI and tool telemetry

```bash
# Normalize model gateway and tool-call records
jq -c 'select(.tool_calls != null) |
  {time, trace_id, user, session_id, model, tool_calls}' \
  model-gateway.jsonl > tool-calls.jsonl

# Count calls by tool and identity
jq -r '.tool_calls[]? | [.name, input.user] | @tsv' tool-calls.jsonl |
  sort | uniq -c | sort -nr
```

### Exercise 2: Establish a five-minute burst baseline

```python
from collections import defaultdict
from datetime import datetime, timedelta
import json

window = timedelta(minutes=5)
events = []

with open("tool-calls.jsonl") as f:
    for line in f:
        row = json.loads(line)
        events.append((datetime.fromisoformat(row["time"]), row["user"]))

events.sort()
counts = defaultdict(int)
for event_time, user in events:
    counts[user] += 1
    print(event_time, user, counts[user])
```

### Exercise 3: Detect cloud permission probing

```bash
# AWS example: look for a denied-then-successful discovery pattern
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=EventSource,AttributeValue=iam.amazonaws.com \
  --max-results 50 \
  | jq '.Events[] | {EventTime, EventName, Username, ErrorCode}'
```

### Exercise 4: Validate one Sigma rule

```bash
sigma check sigma/agentic_framework_api_burst.yml
sigma convert --target splunk sigma/agentic_framework_api_burst.yml
```

### Exercise 5: Correlate Falco and application telemetry

```bash
# Capture container process execution with context
journalctl -u falco --since "15 minutes ago" |
  grep -E 'spawned|execve|container'

# Join by time, container ID, and workload identity in the SIEM
```

## Defense Triple

### Defense Perspective

| Defense Measure | Description | Priority |
|-----------------|-------------|----------|
| Model gateway logging | Record identity, model, token counts, tool-call trace IDs, and outcome | CRITICAL |
| Tool-call audit trail | Persist every tool name, input summary, target, result status, and approval decision | CRITICAL |
| Least-privilege service identity | Restrict cloud and repository permissions for agent runners | CRITICAL |
| Egress allow-listing | Permit only required model and tool endpoints | HIGH |
| Human approval gates | Require explicit approval for destructive or external actions | HIGH |
| Rate and anomaly controls | Detect short-window bursts and repeated retries | HIGH |
| Runtime isolation | Run tools in dedicated, non-privileged containers or VMs | HIGH |
| Correlated identity telemetry | Map runner, pod, process, cloud principal, and user session | HIGH |
| Trace propagation | Carry trace IDs from model gateway through every tool invocation | MEDIUM |
| Detection-as-code review | Version, test, and peer-review detection rules | MEDIUM |

## Detection Methods

### High-frequency burst detection

Model API and tool-call volume should be measured over short rolling windows. Look for:

- More calls than the environment baseline within 1–5 minutes
- Rapid retries with the same tool or model
- Alternating reconnaissance and exploitation actions
- Parallel tool calls from one session or runner
- Repeated pagination or enumeration

### Cloud permission probing

Cloud audit logs may show clusters of:

- Role, policy, permission, and resource enumeration
- Denied actions followed by alternate API attempts
- Credential access or token issuance shortly after discovery
- Unusual regional API usage for the identity
- Control-plane calls from a workload that normally uses data-plane APIs

### Tool-call telemetry

Monitor the tool-call log for:

- Shell, browser, scanner, file, HTTP, and cloud tools invoked in rapid sequence
- Tool calls with unusually broad target ranges
- Tool inputs that request privilege, secrets, or credential discovery
- Repeated calls after permission-denied results
- Missing approval records for actions requiring approval

### Process and container correlation

Host and container telemetry can show:

- Unexpected Python or Node process trees from agent runtimes
- Child processes spawned by tool wrappers
- New binaries or scripts written before execution
- Network connections to model endpoints from unusual workloads
- Container escape indicators or privileged container use

### Sigma/Elastic/Splunk/Falco patterns

Detection examples are included in `payloads.md` and `guides/02-siem-and-cloud-detection.md`. They intentionally use normalized field names and require local field mapping to avoid false positives.

## Defense Evasion Techniques

This section records observed evasion **tendencies** so detections can cover them. It does not provide operational evasion instructions.

- **Legitimate automation camouflage** — Agentic activity may be disguised as CI/CD, developer automation, or an internal AI assistant. Correlate the runner, repository, change request, and approval record.
- **Distributed timing** — Activity may be spread over time rather than concentrated. Retain long-window baselines and identity-based scoring.
- **Alternate service identities** — A framework may switch to another token or service account. Monitor identity issuance and unusual first-use behavior.
- **Indirect tool invocation** — Tools may be reached through wrappers, MCP servers, scripts, or plug-ins rather than direct process names.
- **Telemetry avoidance** — Some framework components may not emit structured logs. Treat absent telemetry as a control gap and add gateway/runtime logging.
- **Benign-looking tool names** — A generic tool name can hide a privileged action. Log the effective action and target, not only the label.

## Evidence Collection

1. Record detection time, analyst, alert ID, and initial hypothesis
2. Preserve relevant raw logs with hashes and copy timestamps
3. Capture identity, runner, container, process, model gateway, tool-call, cloud audit, DNS, and source-control records
4. Build a time-ordered event table across local clocks
5. Preserve configuration, permissions, and images in their pre-response state when operationally safe
6. Document all containment actions and their timestamps
7. Distinguish observed facts from inference
8. Record detection gaps and recommended improvements

## References

- MITRE ATT&CK v19 Enterprise Matrix
- Sigma rule specification
- Elastic Common Schema
- Splunk Common Information Model
- Falco syscall and container rules
- AWS CloudTrail, Azure Activity Log, Google Cloud Audit Logs
- OWASP Top 10 for LLM Applications
- NIST Cybersecurity Framework 2.0

