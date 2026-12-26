# Agentic Attack Forensics — Forensic Payloads

This file contains defensive forensic templates, queries, and report patterns. It does not provide offensive tradecraft.

## 1. Evidence inventory template

```text
Incident ID:
Evidence ID:
Source system:
Source type: agent | tool | cloud | model | endpoint | network
Collection method:
Collector account:
Collection start UTC:
Collection end UTC:
Record count:
Size bytes:
SHA-256:
Time-zone source:
Coverage limitations:
Custodian:
Chain-of-custody reference:
```

## 2. Agent execution event template

```text
Event ID:
Timestamp UTC:
Timestamp original:
Event source:
Agent runner:
Identity:
Session ID:
Trace ID:
Run ID:
Model provider:
Model name:
Prompt summary redacted:
Tool name:
Tool category:
Input summary redacted:
Output summary redacted:
Approval record:
Effective permission:
Target resource:
Result status:
Duration:
Error code:
```

## 3. Cloud permission-probe record

```text
Timestamp UTC:
Cloud provider:
Account or tenant:
Identity:
Action:
Service:
Resource:
Decision:
Error code:
Source IP:
User agent:
Runner ID:
Change ticket:
Baseline status:
Follow-on action:
```

## 4. Burst clustering query pattern

```sql
SELECT
  identity,
  runner_id,
  session_id,
  date_trunc('minute', event_time) AS minute,
  count(*) AS event_count,
  count(DISTINCT tool_name) AS distinct_tools,
  count(DISTINCT target_resource) AS distinct_targets,
  sum(error_count) AS error_count
FROM agent_events
WHERE event_time >= :start_time
  AND event_time < :end_time
GROUP BY 1, 2, 3, 4
HAVING count(*) >= :baseline_threshold
   OR count(DISTINCT tool_name) >= :tool_threshold
ORDER BY minute DESC, event_count DESC;
```

## 5. Elastic-style forensic search pattern

```text
agent.execution: true
  AND event.category:("process" OR "network" OR "api" OR "cloud")
  AND event.provider:("agent" OR "tool" OR "cloudtrail" OR "azure_activity" OR "gcp_audit")
  AND (session.id:* OR trace.id:* OR run.id:*)
  AND @timestamp:[start TO end]
```

## 6. Splunk-style forensic search pattern

```spl
index=agentic OR index=cloud OR index=identity OR index=network
| eval utc_time=strptime(_time, "%s")
| bin _time span=1m
| stats
    count,
    dc(tool.name) AS distinct_tools,
    dc(cloud.resource) AS distinct_resources,
    dc(identity) AS distinct_identities
    by _time, session.id, run.id, host.name
| where count > 50 OR distinct_tools > 5 OR distinct_resources > 10
```

## 7. Sigma-compatible analytic concept

```yaml
title: Agentic Burst and Permission Probing Pattern
status: experimental
description: >-
  Forensic correlation of high-volume agentic activity, broad tool use,
  and cloud permission probing.
detection:
  selection:
    category: 'agent_execution'
    sub_category:
      - 'model_api_call'
      - 'tool_invocation'
      - 'cloud_permission_probe'
      - 'authorization_failure'
  condition: selection | count() by session > threshold
falsepositives:
  - Batch pipelines
  - CI/CD automation
  - Scheduled model processing
level: high
```

## 8. Attack-chain reconstruction table

```text
Step | Time UTC | Source | Identity | Event | Evidence ID | Confidence | ATT&CK
```

Use confidence values:

- `proven`: direct evidence
- `likely`: multiple correlated logs
- `possible`: partial evidence
- `unknown`: gap

## 9. Report summary template

```text
Incident:
Scope:
Time range:
Evidence sources:
First suspicious event:
First confirmed malicious event:
Affected identities:
Affected systems:
Permission probes:
Tool calls:
Successful actions:
Failed actions:
Exfiltration indicators:
Defense impairment:
Evidence gaps:
Recommended actions:
```

## 10. Chain-of-custody rule

Every artifact should have:

1. Unique evidence ID
2. Source and collection method
3. Original hash
4. Collector identity
5. Collection timestamp
6. Read-only storage location
7. Access log

