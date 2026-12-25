# Framework Behavior Signatures

> Companion to `agentic-offensive-framework-detection/SKILL.md`. This guide describes observable behavior, not exploit techniques.

## 1. Why framework names are not enough

ARTEX, CAIRN, PentAGI, HexStrike, and Cyber Strike AI may be deployed with customized names, containers, model providers, and tool plug-ins. A detection keyed only to the framework name will miss modified deployments and can be trivially bypassed. Prefer behavioral correlation:

- Who or what identity is calling?
- What process or runner is the source?
- Which model API is called?
- Which tools are invoked?
- What cloud APIs or repositories are touched?
- What is the time pattern?
- Is there an approval record?

## 2. Common observable patterns

| Pattern | Example signal | Why it matters |
|---|---|---|
| High-frequency bursts | Dozens or hundreds of calls in 1–5 minutes | Agentic frameworks drive rapid loops |
| Parallel tool calls | Multiple browser, shell, HTTP, or cloud tools from one session | Autonomous orchestration |
| Retry escalation | Repeated failures followed by alternate tools | Framework adapts its plan |
| Permission discovery | IAM, role, policy, and resource enumeration | Agent discovers capabilities before acting |
| Branching workflow | Recon, validation, exploitation, then reporting | Offensive task chain |
| Report artifacts | Sudden markdown, JSON, or PDF report generation | Framework output pattern |
| Model cost spike | Unusual token or request volume | High-volume autonomous loops |

## 3. High-frequency bursts

Measure bursts in short windows, but do not assume a fixed global threshold. A 5-minute window with 60 calls may be normal for a batch pipeline and anomalous for a single developer session. Establish a baseline by identity, runner, repository, and environment.

Suggested dimensions:

- Principal or user
- Runner or pod
- Model provider
- Model name
- Tool category
- Session or trace ID
- Source IP or network zone
- Repository or project

## 4. Cloud permission probing

Agentic frameworks often ask what they are allowed to do before selecting a path. In cloud logs this can appear as:

- Role and policy listing
- Permission simulation
- Resource discovery
- Credential identity checks
- Regional endpoint access
- Denied actions followed by alternate APIs

This behavior can also occur during legitimate infrastructure automation. Distinguish it by correlating change tickets, deployment IDs, expected runner identities, and normal working hours.

## 5. API call spikes

Model API spikes may indicate:

- Long autonomous loops
- Prompt generation for many targets
- Automated report writing
- Recursive tool orchestration
- Failed retry loops

Monitor request count, token count, model mix, latency, error rate, and cost by identity and runner.

## 6. Tool-call logs

A useful tool-call event should contain:

- Timestamp and clock source
- Trace, session, and request IDs
- Identity and runner
- Tool name and category
- Input summary with secrets redacted
- Effective target
- Result status
- Approval decision
- Duration and error code

A log that records only a tool name is insufficient for response or attribution.

## 7. Distinguishing legitimate automation

| Legitimate automation | Possible unauthorized agentic activity |
|---|---|
| Stable, scheduled runner identity | New or rarely used service account |
| Repository and change ticket linkage | No corresponding change record |
| Narrow tool scope | Broad shell, browser, HTTP, cloud, and credential tool mix |
| Predictable cadence | Irregular bursts and retries |
| Egress to known model endpoints | Unexpected external model or proxy endpoints |
| Explicit approvals | Missing approval records |
| Environment-scoped credentials | Cloud-wide or cross-account credentials |

## 8. MITRE ATT&CK v19 mapping

Recommended starting mappings:

| Behavior | ATT&CK technique |
|---|---|
| Active scanning | T1595 |
| Cloud service discovery | T1526 |
| Valid accounts | T1078 |
| Command and scripting interpreter | T1059 |

Validate every mapping against the current ATT&CK Enterprise matrix and local detection data. If the activity does not fit, record the gap rather than forcing an inaccurate mapping.

## 9. Coverage checklist

- Model gateway logs retained
- Tool-call logs retained
- Cloud audit logs retained
- Process and container logs retained
- DNS or proxy logs retained
- Source-control and CI/CD logs retained
- Identity events retained
- Stable IDs available for correlation
- Baseline exists for each runner
- Detection tests produce known outcomes
