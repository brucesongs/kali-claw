---
name: agentic-attack-forensics
description: "Authorized forensic reconstruction of agentic offensive attacks across agent execution logs, tool-call logs, cloud audit logs, model provider logs, burst behavior timelines, permission probing traces, evidence chain preservation, and attack-chain rebuilding. Maps to CISA/FBI AOF guidance and MITRE ATT&CK v19."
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
  domain: forensics
  category: ai-agent-forensics
  tool_count: 10
  guide_count: 3
  mitre: "T1562-Impair Defenses, T1078-Valid Accounts, T1528-Steal Application Access Token, T1526-Cloud Service Discovery, T1059-Command and Scripting Interpreter, T1119-Automated Collection"
  last_reviewed: "2026-12-25"
  keywords:
    - agentic forensics
    - AOF forensics
    - CISA AOF guidance
    - FBI AOF
    - MITRE ATT&CK v19
    - agent execution logs
    - tool-call logs
    - cloud audit logs
    - model provider logs
    - burst timeline
    - permission probing
    - evidence chain
    - attack chain reconstruction
---

# Skill: Agentic Attack Forensics

> **Supplementary Files**:
> - `payloads.md` — Evidence field templates, log correlation queries, timeline builders, Sigma-compatible analytics patterns, and report templates
> - `test-cases.md` — 12 structured validation cases for evidence preservation, log coverage, burst clustering, permission probing, tool-call correlation, and attack-chain rebuilding
> - `guides/01-log-forensics-and-evidence-chain.md` — How to collect, normalize, hash, and preserve agent, tool, cloud, and model-provider logs
> - `guides/02-burst-and-event-clustering.md` — How to rebuild high-frequency agent timelines, cluster tool calls, and separate signal from noise
> - `guides/03-attack-chain-reconstruction.md` — How to rebuild an AOF intrusion from first permission probe through impact and exfiltration

## Summary

This skill performs **authorized forensic reconstruction of agentic offensive framework (AOF) attacks**. It is designed for incident responders, SOC analysts, and forensic investigators who must determine what an agentic attack did, which identities and tools it abused, which cloud APIs it probed, and how evidence should be preserved for legal, compliance, or internal review.

The scope covers:

- Agent execution logs
- Tool-call and trace logs
- Cloud audit logs
- Model provider and API gateway logs
- Burst behavior timelines
- Permission probing traces
- Event clustering
- Evidence chain preservation
- Attack-chain rebuilding

The skill is defensive and reconstructive. It does not provide offensive techniques. It is based on current guidance from CISA/FBI and international partners on malicious use of AOFs, and it maps reconstructed activity to MITRE ATT&CK v19 techniques.

## Core Tools

- SIEM platforms (Splunk, Elastic, Microsoft Sentinel)
- Cloud audit log platforms (AWS CloudTrail, Azure Activity Log, Google Cloud Audit Logs)
- Model provider or API gateway logs
- OpenTelemetry traces
- jq, Python, pandas, DuckDB
- Sigma-compatible detection and forensic rules
- Kubernetes and container runtime logs
- EDR and process telemetry
- DNS, proxy, and firewall logs
- Forensic evidence management systems

## Methodology

Use a structured forensic workflow rather than ad hoc log searches.

### 1. Establish scope and authorization

Before collection, document:

- Incident identifier
- Legal or incident-response authority
- In-scope environments
- In-scope identities
- Time range in UTC
- Data owners
- Evidence custodians
- Logging sources available
- Logging sources missing
- Privacy, cross-border, or contractual constraints

AOF forensics frequently crosses identity, cloud, SaaS, model provider, endpoint, and network boundaries. Scope should name those boundaries explicitly.

### 2. Preserve first, analyze second

Capture logs into a read-only evidence workspace before enrichment. Record:

- Source system
- Source time zone
- Collection start and end time
- Query or export used
- Record count
- Size and hash
- Collector account
- Chain-of-custody record

For cloud and SaaS logs, do not rely only on the source console export. Retain the native audit export, support bundle, or API response when available.

### 3. Build a master evidence inventory

Create an inventory that tracks every evidence source and its coverage:

| Field | Purpose |
|---|---|
| Evidence ID | Stable reference |
| Source system | Where data came from |
| Source type | Agent, tool, cloud, model, endpoint, network |
| Time range | Coverage start and end |
| Record count | Completeness check |
| Hash | Integrity |
| Custodian | Who owns it |
| Limitations | Retention gaps, truncation, redaction, missing fields |

### 4. Normalize time and identity

AOF activity can generate thousands of events across many services. Normalize all timestamps to UTC and preserve the original timestamp and clock source. Build a master identity map for:

- User accounts
- Service principals
- Agent runners
- API keys and tokens
- CI/CD identities
- Machines or containers
- Session, trace, and request IDs

Identity and time mismatches are the most common source of false conclusions.

### 5. Reconstruct agent and tool-call history

Extract:

- Agent invocation events
- Model API requests and responses
- Tool names and categories
- Tool inputs and outputs, with secrets redacted
- Approvals or missing approvals
- Errors, retries, and alternate tool paths
- Sessions, traces, run IDs, and parent-child relationships

Do not assume the first observed request is the beginning of the intrusion. Search earlier logs for pre-staging, permission discovery, credential use, and reconnaissance.

### 6. Correlate cloud permission probing

AOF-enabled attackers commonly probe capabilities before selecting a path. Search for:

- Role, policy, permission, and resource enumeration
- Permission simulation or authorization testing
- New token or credential issuance
- Cross-service or cross-account access
- Denied actions followed by alternate API paths
- Unusual region or endpoint use
- Large bursts of read-only discovery followed by a small number of write actions

Correlate each action with the identity, source runner, source IP, user agent, and change record if one exists.

### 7. Cluster burst behavior

CISA guidance emphasizes high-volume bursts of activity and disabled security tools as AOF indicators. Cluster events by:

- Identity
- Runner or host
- Session or trace ID
- Model provider and model
- Tool category
- Target service or resource
- Time window

Recommended windows are 1, 5, 15, and 60 minutes. Do not use a single global threshold. A 100-call burst may be normal for a pipeline and anomalous for a developer session. Build environment-specific baselines.

### 8. Rebuild the attack chain

Represent the event sequence as a timeline and graph:

```text
initial access
  -> identity or credential abuse
  -> permission probing
  -> model/tool selection
  -> failed and successful tool calls
  -> cloud or data access
  -> defense impairment
  -> persistence or collection
  -> exfiltration
  -> cleanup
```

Separate:

- Proven facts from direct evidence
- Reasonable inferences
- Unsupported hypotheses

This separation is critical for legal and executive reporting.

### 9. Map to MITRE ATT&CK v19

Use mappings after the activity is supported by evidence. Do not force-fit behavior. Recommended starting mappings include:

| Reconstructed behavior | ATT&CK v19 technique |
|---|---|
| Valid identity or service principal use | T1078 Valid Accounts |
| Cloud service or resource discovery | T1526 Cloud Service Discovery |
| Steal or abuse application access token | T1528 Steal Application Access Token |
| Script, shell, or agent command execution | T1059 Command and Scripting Interpreter |
| Disable or modify security tools or logs | T1562 Impair Defenses |
| Automated collection and processing | T1119 Automated Collection |

ATT&CK v19 splits the former Defense Evasion tactic into Stealth and Defense Impairment. Review mappings against the current MITRE STIX/JSON matrix before production reporting.

### 10. Report and preserve

Produce:

- Evidence inventory
- Master timeline
- Identity map
- Event clusters
- Tool-call graph
- Cloud permission-probing summary
- MITRE ATT&CK mapping
- Impact summary
- Gaps and limitations
- Recommended containment and hardening actions

Store all evidence, scripts, and reports under incident identifiers and maintain chain-of-custody records.

## Practical Steps

1. Confirm authorization and incident scope.
2. Identify available logging sources and retention windows.
3. Export and hash logs before enrichment.
4. Build an evidence inventory.
5. Normalize timestamps, identities, sessions, and traces.
6. Extract agent execution and tool-call events.
7. Extract model provider and API gateway events.
8. Extract cloud audit, identity, and permission events.
9. Extract endpoint, process, container, DNS, and proxy events.
10. Build 1, 5, 15, and 60-minute burst clusters.
11. Identify permission probing and authorization failures.
12. Identify tool retries, alternate paths, and branching.
13. Identify disabled security tools or logging.
14. Rebuild a master timeline and attack graph.
15. Map confirmed behavior to MITRE ATT&CK v19.
16. Record evidence gaps and uncertainty.
17. Produce the forensic report.

## Detection Methods

### Agent execution traces

Search for:

- New agent or autonomous runner identities
- Agent framework process or container names
- Missing approval records
- Unusually long execution sessions
- Recursive model and tool calls

### Tool-call telemetry

Search for:

- Shell, browser, HTTP, scanner, cloud, and secret tools from one session
- Repeated failures followed by alternate tools
- Unapproved tool use
- Sensitive file, secret, or repository access

### Cloud permission probing

Search for:

- Role and policy enumeration
- Permission simulation
- Resource listing

### Model provider and API gateway logs

Search for:

- Request and token volume spikes
- Model mix changes
- Unexpected model provider endpoints
- Error and retry patterns
- Cost or latency anomalies

### Burst behavior

Search for:

- Short-window volume outliers
- Parallel tool calls
- Sustained automated execution

### Defense impairment

Search for:

- Disabled security tools
- Log configuration changes
- Retention or audit-setting modifications
- Tampering or deletion indicators

## Defense Evasion Techniques

This section is defensive, not offensive. It describes evasion behaviors that may appear during forensic reconstruction.

- AOF operators may modify or remove logging.
- AOFs may use valid service principals and legitimate cloud APIs.
- AOFs may imitate normal CI/CD or automation patterns.
- AOFs may distribute actions across many tools or accounts.
- AOFs may use short time windows and burst execution.
- AOFs may generate many failed calls to obscure the successful path.
- AOFs may route model calls through unexpected providers or proxies.
- AOFs may rotate credentials, tokens, or runner identities.
- AOFs may use benign-looking report generation to hide data collection.

Forensic analysts should explicitly record which of these behaviors are present, absent, or unknown.

## Defense Triple

### Defense Perspective

This skill is defensive and forensic. It helps responders reconstruct authorized or unauthorized agentic attacks, preserve evidence, and produce reliable incident reports. It is designed for lawful incident response and authorized investigations.

## References

- CISA: Defending Against Malicious Use of Agentic Offensive Frameworks
- FBI: Threat Overview of ARTEX Autonomous Penetration Testing Framework
- CISA Detection Rules GitHub repository
- MITRE ATT&CK v19 release notes and STIX/JSON data
- Cloud provider audit log documentation

