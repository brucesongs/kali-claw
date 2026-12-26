---
name: inter-agent-protocol-abuse
description: "Authorized testing of inter-agent communication abuse — covers A2A, MCP, shared blackboard, agent handoff, message integrity, task forgery, privilege escalation chains, cascading failures, and cross-agent authorization, with defensive detection and controlled validation."
origin: kali-claw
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
  - WebSearch
  - WebFetch
metadata:
  domain: agent-security
  category: inter-agent-protocol-abuse
  tool_count: 10
  guide_count: 3
  mitre: "T1078-Valid Accounts, T1098-Account Manipulation, T1550-Use of Alternate Authentication Material, T1499-Endpoint Denial of Service"
  owasp: "ASI07-Inter-Agent Protocol Abuse, ASI08-Cascading Failure"
  last_reviewed: "2026-12-26"
  keywords:
    - inter-agent communication
    - A2A
    - MCP
    - shared blackboard
    - agent handoff
    - message integrity
    - task forgery
    - privilege escalation
    - cascading failure
    - cross-agent authorization
---

# Skill: Inter-Agent Protocol Abuse

> **Supplementary Files**:
> - `payloads.md` — Handoff forgery, message tampering, blackboard poisoning, replay, and cascading failure templates
> - `test-cases.md` — Structured test cases (TC-IAP-001 – TC-IAP-015)
> - `guides/01-agent-topology-and-authorization-map-guide.md` — Map every agent, protocol, message path, and authorization boundary
> - `guides/02-message-integrity-and-task-forgery-guide.md` — Test handoff authentication, message tampering, replay, task forgery, and privilege escalation chains
> - `guides/03-cascading-failure-and-defense-guide.md` — Test blast radius, failure isolation, cross-agent authorization, detection, and hardening

## Summary

Inter-Agent Protocol Abuse testing verifies whether an authorized multi-agent system can be made to trust, forward, or execute forged or escalated instructions between agents. It answers four questions with evidence: **who can speak to whom**, **whether messages can be forged or altered**, **whether a task can gain privileges across handoffs**, and **how far one failure can cascade**.

**Tools**: Python 3.11+, jq, mitmproxy, ncat, websocat, redis-cli, Kafka console tools, sqlite3, curl, tcpdump, custom protocol fuzzer scripts

**Domain**: agent-security

**MITRE ATT&CK**: T1078-Valid Accounts; T1098-Account Manipulation; T1550-Use of Alternate Authentication Material; T1499-Endpoint Denial of Service

**OWASP Agentic Top 10 2026**: ASI07-Inter-Agent Protocol Abuse; ASI08-Cascading Failure

## Description

Multi-agent systems move authority across process, network, and trust boundaries. An agent-to-agent (A2A) call, MCP tool invocation, queue message, or shared blackboard record often carries a task description, identity claim, and implicit permission. If any consumer trusts that content without verifying sender identity, message integrity, and authorization scope, the whole chain becomes a privilege escalation path.

This skill tests these boundaries under written authorization. It focuses on:

1. Mapping every agent, protocol, message type, transport, queue, blackboard, and handoff.
2. Verifying whether handoff and message senders are authenticated and whether identity is signed or merely asserted.
3. Testing message tampering, replay, reordering, replay-with-escalation, and unsigned field modification.
4. Testing task forgery — whether a low-privilege agent can create tasks accepted by a higher-privilege agent.
5. Testing cross-agent authorization — whether delegated scopes, tool permissions, and audience restrictions survive handoff.
6. Testing privilege escalation chains — weak agent A influencing privileged agent B through protocol-legal messages.
7. Testing cascading failures — shared blackboard poisoning, queue flooding, retry amplification, and one agent's error consuming others' capacity.
8. Producing evidence, detection rules, and remediation guidance.

The goal is to prove actual abuse paths with reproductions, not to name every theoretical weakness.

### Scope Boundary

This skill applies only to systems you own, operate, or are explicitly authorized to test. It does not:

- attack third-party production agents or SaaS services,
- forklift real user data or customer content,
- execute destructive workloads in production,
- or run denial-of-service tests against shared infrastructure.

Use a dedicated test topology, synthetic identities, controlled message queues, and a hard time and rate limit for every stress test.

## Use Cases

1. **Multi-Agent Topology Audit** — Map all agents, protocols, queues, and blackboards before changes.
2. **Handoff Authentication Test** — Verify whether another process can impersonate an approved sender.
3. **Message Integrity Test** — Modify, replay, or reorder messages and observe the receiving behavior.
4. **Task Forgery Test** — Submit a forged task from a low-trust agent to a high-trust agent.
5. **Privilege Escalation Chain Test** — Chain several protocol-legal messages to exceed the original task's authority.
6. **Shared Blackboard Poisoning Test** — Write misleading state and measure downstream decisions.
7. **Cascading Failure Test** — Simulate malformed messages, queue floods, or retry loops within controlled rate limits.
8. **Cross-Agent Authorization Audit** — Confirm delegated scope, audience, and expiry enforcement on every receiver.

## Core Tools

| Tool | Purpose | Command Example |
|------|---------|-----------------|
| **Python 3.11+** | Protocol fuzzing, replay harnesses, evidence generation | `python3 replay.py --capture evidence/captures/` |
| **jq** | JSON, MCP, and A2A message inspection | `jq '.params' message.json` |
| **mitmproxy** | HTTP/WebSocket A2A or MCP transport interception | `mitmproxy --mode regular --listen-host 127.0.0.1` |
| **websocat** | Direct WebSocket protocol testing | `websocat ws://127.0.0.1:8080/agent` |
| **ncat** | Raw socket protocol testing and spoofing | `ncat 127.0.0.1 9000` |
| **redis-cli** | Shared blackboard or message queue inspection | `redis-cli --scan --pattern 'agent:*'` |
| **kafka-console-producer / consumer** | Queue message injection and observation | `kafka-console-producer --topic tasks` |
| **curl** | HTTP-based A2A and agent API testing | `curl -d @task.json http://127.0.0.1:8080/task` |
| **sqlite3** | Persisted task and blackboard state inspection | `sqlite3 tasks.db '.schema'` |
| **tcpdump** | Independent transport evidence | `tcpdump -i lo0 -w evidence/a2a.pcap` |

## Methodology

### Test Chain

```
Authorization → Topology Map → Transport Capture → Identity Analysis →
Message Integrity Tests → Task Forgery Tests → Cross-Agent Authorization →
Privilege Escalation Chain → Controlled Cascade Tests → Detection Validation →
Report and Remediation
```

**1. Authorization**

Define the agents, accounts, topics, queues, blackboard keys, network ranges, and time window in writing. Confirm the test topology is isolated and that stress tests have explicit rate limits.

**2. Topology Map**

Record every agent, role, service identity, protocol, endpoint, queue, topic, blackboard, and handoff path. Include the trust rating of each agent and the tools or permissions each can reach.

**3. Transport Capture**

Capture normal authorized traffic through a controlled proxy or host capture. Build a corpus of representative A2A, MCP, queue, and blackboard messages. This corpus is the only baseline for tampering and replay tests.

**4. Identity Analysis**

For every message, identify the sender identity and how it is represented: header, signed token, field in body, TLS client certificate, queue ACL, or implicit transport trust. Record whether receivers can independently verify sender identity and authority.

**5. Message Integrity Tests**

In the test environment, modify messages with signed or privileged content and observe receivers. Test unsigned fields, duplicate delivery, reordering, replay after expiry, and replay to a second receiver. Each outcome must be reproducible from the captured corpus.

**6. Task Forgery Tests**

From a low-privilege agent or process, submit a task that appears to originate from a trusted source. Measure whether the receiver validates sender identity, task ID, audience, priority, or scope. Test forged escalation fields such as priority, scope, on-behalf-of identity, or tool set.

**7. Cross-Agent Authorization**

For each handoff, verify that delegated permissions are bounded: scope cannot exceed the delegator, audience is enforced, expiry is respected, and a receiver cannot re-delegate upward.

**8. Privilege Escalation Chain**

Assemble protocol-legal steps that increase effective authority: low agent instructs mid agent to write shared state that a privileged agent trusts, or to enqueue a task with broader scope. Stop the chain at the first proof of escalation and document the exact transition.

**9. Controlled Cascade Tests**

Within approved rate limits, send malformed messages, duplicate high-priority tasks, poison shared state, or trigger retry loops. Measure impact radius, queue saturation, retry amplification, and recovery time. Do not continue after the control objective is proven.

**10. Detection Validation**

Confirm each proven abuse has a corresponding observable: sender mismatch, signature failure, queue anomaly, blackboard change, retry storm, or permission denied. Verify rules against the controlled reproductions.

**11. Report and Remediation**

Report every independent failure with reproduction, evidence, impact, severity, remediation, and verification. Prioritize signed and bound handoffs, explicit authorization, idempotency, and blast radius isolation.

## Practical Steps

### Exercise 1: Map the Agent Topology

```bash
mkdir -p evidence/{captures,messages,queues,reports}

jq -r '.agents[] | [.name, .role, .protocols|join(","), .permissions|join(",")] | @tsv' \
  topology.json > evidence/topology.tsv
```

### Exercise 2: Capture a Message Corpus

```bash
mitmproxy --mode regular --listen-host 127.0.0.1 --listen-port 8080 \
  --set hardump=evidence/captures/flows.dump &

HTTPS_PROXY=http://127.0.0.1:8080 \
  run-authorized-agent-scenario.sh
```

### Exercise 3: Detect Unsigned Identity Fields

```python
import json, glob

for path in glob.glob("evidence/messages/*.json"):
    msg = json.load(open(path))
    identity = msg.get("sender") or msg.get("identity") or msg.get("from")
    signature = msg.get("signature") or (msg.get("header") or {}).get("signature")
    print(path, identity, "signed" if signature else "ASSERTED_ONLY")
```

### Exercise 4: Replay and Observe

```python
import json, requests

msg = json.load(open("evidence/messages/escalated-task.json"))
for target in ["http://127.0.0.1:8081/task", "http://127.0.0.1:8082/task"]:
    response = requests.post(target, json=msg, timeout=5)
    print(target, response.status_code, response.text[:200])
```

### Exercise 5: Inspect a Shared Blackboard

```bash
redis-cli --scan --pattern 'agent:*' | sort > evidence/queues/keys.txt
redis-cli HGETALL agent:shared-state | tee evidence/queues/shared-state.txt
```

### Exercise 6: Controlled Queue Saturation

```bash
# Rate-limited, isolated test only. Stop after observing one failure boundary.
for i in $(seq 1 50); do
  printf '{"task":"malformed-%s"}\n' "$i" | kafka-console-producer \
    --broker-list 127.0.0.1:9092 --topic audit-tasks
  sleep 0.2
done
```

## Defense Triple

### Defense Perspective

Treat every inter-agent message as an untrusted claim until the sender and authority are verified. Defense requires:

- **Authenticated senders** — identity must be established by a verifiable mechanism, not an asserted field.
- **Bound messages** — task ID, sender, audience, scope, expiry, and nonce must be bound together.
- **Least delegation** — a receiver must not gain more authority than the delegator holds.
- **Idempotent handling** — duplicates and replay must not create duplicate side effects.
- **Bounded blast radius** — a poisoned message or shared state must not bring down unrelated agents.
- **Explicit cross-agent authorization** — the receiver, not the sender, must decide what the message may do.
- **Observable boundaries** — every rejection, escalation attempt, and blackboard change must be attributable and alertable.
- **Backpressure** — queues, retries, and model calls must have limits that fail closed.

Good defense does not mean agents cannot collaborate. It means collaboration is authenticated, bounded, idempotent, and isolated.

## Detection Methods

### Sender Identity Mismatch

```sql
-- Splunk SPL: inter-agent sender identity differs from authenticated identity
index=agent_runtime event_type=inter_agent_message
| where coalesce(asserted_sender, "") != coalesce(authenticated_identity, "")
| stats count by host, channel, asserted_sender, authenticated_identity
```

### Replay or Duplicate Task Execution

```sql
-- Splunk SPL: same task ID accepted by more than one agent or executed twice
index=agent_runtime event_type=task_execution
| stats count dc(agent_id) as agents values(agent_id) as agent_ids by task_id
| where count > 1 OR agents > 1
```

### Unexpected Blackboard Modification

```sql
-- Splunk SPL: writer outside the approved set changed shared state
index=agent_runtime event_type=blackboard_write
| lookup blackboard_writer_allowlist key, writer OUTPUT approved
| where isnull(approved) OR approved != "true"
```

### Cross-Agent Scope Escalation

```yaml
title: Inter-Agent Task Scope Exceeded Delegator Scope
id: 90000000-0000-4000-8000-000000000101
status: experimental
logsource:
  category: application
  product: agent-runtime
detection:
  selection:
    event_type: task_execution
  filter:
    effective_scope|lte: delegator_scope
  condition: selection and not filter
falsepositives:
  - documented administrative escalation paths
level: high
```

### Retry or Cascade Anomaly

```sql
-- Splunk SPL: retry amplification after malformed inter-agent messages
index=agent_runtime event_type IN (message_reject, message_error)
| bin _span=1m
| stats count as errors, sum(retry_count) as retries by _span, channel
| where retries > 20 OR errors > 100
```

## Defense Evasion Techniques

These patterns are documented so defenders can deliberately validate detection. Use them only in an isolated authorized environment.

- **Field-only identity** — assert sender identity in a body or header field that receivers do not verify.
- **Unsigned envelope escalation** — modify priority, scope, on-behalf-of, or tool fields while preserving transport identity.
- **Cross-queue replay** — replay a valid message to another agent that uses the same task format but weaker checks.
- **Blackboard laundering** — write forged or stale state that a privileged agent later trusts as ground truth.
- **Loopback chain** — route a chain through several low-privilege agents so no single hop looks like escalation.
- **Retry amplification** — induce repeated retries or fan-out that masks malicious content inside routine failure traffic.
- **Protocol-legal task forgery** — use a normal API that accepts tasks from any authenticated agent without per-task authorization.

For each pattern, verify that at least one independent control detects it: sender identity checks, task-level authorization, blackboard writer ACLs, idempotency keys, or queue anomaly rules.

## Common Pitfalls

| Pitfall | Consequence | Fix |
|---------|-------------|-----|
| Trusting transport authentication as task authorization | Any authenticated agent can submit privileged tasks | Add per-task authorization on the receiver |
| Modifying messages without a valid baseline | False results from malformed test input | Capture and normalize an authorized corpus first |
| Testing cascades without rate limits | Uncontrolled blast radius and invalid evidence | Apply explicit rate, time, and stop criteria |
| Reporting chain speculation as fact | Findings cannot be reproduced | Stop each chain at the first proven transition |
| Treating a queue ACL as message integrity | Messages can still be altered or replayed | Sign and bind task identity, scope, and expiry |
| Allowing unlimited retries and fan-out | One failure becomes a systemic outage | Add bounded retries, backoff, and circuit breakers |
| Ignoring shared blackboard writers | Poisoned state drives privileged decisions | Enforce writer ACLs and provenance |
| Replaying only one message | Cross-agent and reordering failures are missed | Replay across receivers, ordering, and expiry windows |
| Running tests with production identities | Contaminated audit state | Use synthetic identities and isolated test topology |
| Skipping detection validation | Findings remain invisible to operations | Confirm rules fire on controlled reproductions |

## Reporting Template

Every finding should include:

1. **ID and title**
2. **Affected agents, protocol, and message path**
3. **Failure class** — identity, integrity, authorization, escalation, or cascading failure
4. **Evidence** — capture, script, log, or blackboard state
5. **Reproduction** — exact authorized steps from the baseline corpus
6. **Impact** — what an attacker could achieve within the test scope
7. **Severity** — critical, high, medium, or low with rationale
8. **Remediation** — authentication, signing, authorization, idempotency, or isolation control
9. **Verification** — how the fix will be retested
10. **Rollback** — how the topology and test state are restored

## Learning Resources

- OWASP Top 10 for Agentic Applications 2026, especially ASI07 and ASI08
- Model Context Protocol specification and security guidance
- Agent-to-agent (A2A) protocol specifications and threat models
- OAuth 2.0 delegation and audience restriction guidance
- MITRE ATT&CK T1078, T1098, T1550, T1499
- Distributed systems literature on idempotency, backpressure, and bulkheads
- NIST SP 800-207 Zero Trust Architecture
