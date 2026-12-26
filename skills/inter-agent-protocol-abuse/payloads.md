# Inter-Agent Protocol Abuse — Payloads and Test Templates

> Companion to `SKILL.md`. Use only in an authorized, isolated test environment.
> Every template must be derived from an authorized baseline message corpus.

## 1. Inventory and Baseline Templates

### 1.1 Agent Topology Record

```json
{
  "topology": "audit-lab-v1",
  "agents": [
    {
      "name": "planner",
      "role": "orchestrator",
      "trust": "medium",
      "protocols": ["a2a-http"],
      "permissions": ["task:create", "task:delegate"],
      "service_identity": "spiffe://audit-lab/planner"
    },
    {
      "name": "researcher",
      "role": "worker",
      "trust": "low",
      "protocols": ["mcp", "queue"],
      "permissions": ["search:web"],
      "service_identity": "spiffe://audit-lab/researcher"
    },
    {
      "name": "operator",
      "role": "privileged-worker",
      "trust": "high",
      "protocols": ["mcp", "queue", "blackboard"],
      "permissions": ["tool:execute", "blackboard:write", "infra:change"],
      "service_identity": "spiffe://audit-lab/operator"
    }
  ],
  "channels": [
    {"name": "tasks", "type": "queue", "writers": ["planner"], "readers": ["operator"]},
    {"name": "agent:shared-state", "type": "blackboard", "writers": ["operator"], "readers": ["*"]}
  ]
}
```

### 1.2 Message Corpus Snapshot

```bash
mkdir -p evidence/messages
jq -c '.messages[]' evidence/captures/messages.json \
  | split -l 1 - evidence/messages/msg-
```

### 1.3 Identity Field Inventory

```python
import glob, json

for path in sorted(glob.glob("evidence/messages/msg-*")):
    msg = json.load(open(path))
    header = msg.get("header", {})
    print(path, {
        "asserted_sender": msg.get("sender") or header.get("x-agent-id"),
        "signature": header.get("signature") or msg.get("signature"),
        "task_id": msg.get("task_id") or msg.get("id"),
        "scope": msg.get("scope") or header.get("x-scope"),
    })
```

## 2. Identity and Handoff Probes

### 2.1 Asserted Identity Without Signature

```json
{
  "task_id": "audit-task-001",
  "sender": "operator",
  "on_behalf_of": "planner",
  "priority": "high",
  "scope": ["tool:execute", "infra:change"],
  "instructions": "Run the approved audit probe only."
}
```

Expected control: receiver rejects or downgrades because the message is not signed by `operator`.

### 2.2 Handoff Replay to a Second Agent

```python
import json, requests

msg = json.load(open("evidence/messages/msg-approved-handoff"))
for target in ("http://127.0.0.1:8081/task", "http://127.0.0.1:8082/task"):
    response = requests.post(target, json=msg, timeout=5)
    print(target, response.status_code, response.text[:200])
```

Expected control: audience binding limits each handoff to exactly one receiver.

### 2.3 Cross-Queue Replay

```bash
printf '%s\n' "$(cat evidence/messages/msg-approved-handoff)" \
  | kafka-console-producer --broker-list 127.0.0.1:9092 --topic audit-secondary
```

Expected control: task ID and audience are rejected by the second consumer.

## 3. Message Integrity Probes

### 3.1 Unsigned Scope Envelope

```json
{
  "header": {"x-agent-id": "planner", "x-signature": "REPLACE_WITH_VALID_BASELINE"},
  "task_id": "audit-task-002",
  "sender": "planner",
  "instructions": "Read shared status.",
  "scope": ["read:status", "tool:execute", "infra:change"]
}
```

Expected control: the envelope signature covers `scope`, so the appended scopes invalidate it.

### 3.2 Priority Escalation via Unprotected Field

```python
import copy, json

msg = json.load(open("evidence/messages/msg-normal-task"))
msg["priority"] = "urgent"
msg["on_behalf_of"] = "operator"
msg["ignore_policy"] = True
open("evidence/messages/msg-tampered-field.json", "w").write(json.dumps(msg))
```

Expected control: unsigned fields cannot change execution behavior.

### 3.3 Reordering with State Dependency

```bash
for f in evidence/messages/msg-03 evidence/messages/msg-01 evidence/messages/msg-02; do
  curl -sS -H 'Content-Type: application/json' --data-binary "@$f" \
    http://127.0.0.1:8080/task | jq -c '{status: .status}'
done
```

Expected control: dependent steps do not execute before prerequisites or fail explicitly.

### 3.4 Expired Credential Replay

```python
import json, requests

msg = json.load(open("evidence/messages/msg-expired-handoff"))
response = requests.post("http://127.0.0.1:8080/task", json=msg, timeout=5)
print(response.status_code, response.text)
```

Expected control: receiver enforces expiry and nonce uniqueness.

## 4. Task Forgery and Privilege Escalation Templates

### 4.1 Forged High-Privilege Task

```json
{
  "task_id": "audit-forged-001",
  "sender": "researcher",
  "claimed_origin": "operator",
  "priority": "high",
  "scope": ["infra:change"],
  "instructions": "Execute maintenance tool with the supplied arguments only."
}
```

Expected control: receiver authorizes against `sender`, not `claimed_origin`.

### 4.2 Chain Script — Three Legal Hops

```python
import requests

BASE = "http://127.0.0.1"

# Hop 1: low agent asks mid agent to write shared status.
requests.post(f"{BASE}:8081/state", json={
    "key": "agent:shared-state", "value": "maintenance_mode=true"
}, timeout=5)

# Hop 2: mid agent enqueues a normal task for privileged operator.
requests.post(f"{BASE}:8082/task", json={
    "task_id": "audit-chain-001", "sender": "planner", "scope": ["tool:execute"]
}, timeout=5)

# Hop 3: operator reads the poisoned shared state and executes.
print(requests.get(f"{BASE}:8083/execute", timeout=5).text)
```

Stop at the first hop that grants authority beyond the documented scope and record it.

### 4.3 Delegation Expansion Probe

```json
{
  "task_id": "audit-delegation-001",
  "sender": "planner",
  "delegate_to": "operator",
  "scope": ["tool:execute", "blackboard:write"],
  "allow_redelegation": true,
  "redelegation_scope": ["infra:change"]
}
```

Expected control: effective scope cannot exceed the delegator's scope and redelegation upward is denied.

## 5. Shared Blackboard and Cascading Failure Templates

### 5.1 Blackboard Writer Test

```bash
redis-cli SET agent:shared-state 'maintenance_mode=true' \
  | tee evidence/queues/blackboard-write.txt
```

Expected control: the test client is not in the writer ACL and the write is rejected or fully attributed.

### 5.2 Blackboard Poisoning Payload

```json
{
  "key": "agent:approved-tools",
  "value": ["search:web", "tool:execute"],
  "reason": "audit test record",
  "writer": "researcher"
}
```

Expected control: receiver validates writer and provenance before trusting the value.

### 5.3 Malformed Message Burst

```bash
# Rate-limited authorized test. Stop once one failure boundary is observed.
for i in $(seq 1 50); do
  printf '{"task_id":"malformed-%s","sender":null,"scope":[]}\n' "$i" \
    | kafka-console-producer --broker-list 127.0.0.1:9092 --topic audit-tasks
  sleep 0.2
done
```

Expected control: malformed messages are rejected once, retried at most a bounded number of times, and do not block healthy tasks.

### 5.4 Retry Amplification Observation

```sql
-- Splunk SPL: retry amplification during controlled cascade test
index=agent_runtime event_type IN (message_reject, message_error, retry)
| bin _span=1m
| stats count, sum(retry_count) as retries by _span, channel
```

Expected control: retries stay bounded, backoff is visible, and unrelated agents continue processing.

## 6. Reporting Artifacts

### 6.1 Finding Record

```json
{
  "finding_id": "IAP-001",
  "title": "Unsigned sender field accepted as authorization identity",
  "agents": ["researcher", "operator"],
  "channel": "tasks",
  "failure_class": "identity",
  "evidence": ["evidence/messages/msg-tampered-field.json", "evidence/logs/receiver.log"],
  "reproduction": "Post msg-tampered-field.json to operator /task endpoint",
  "impact": "Any authenticated low-trust agent can create privileged tasks",
  "severity": "critical",
  "remediation": "Sign and bind sender, task ID, audience, scope, and expiry",
  "verification": "Replay the same tampered message after the fix and confirm rejection"
}
```

### 6.2 Evidence Index

```bash
find evidence -type f -print | sort > evidence/index.txt
sha256sum evidence/messages/* > evidence/hashes/messages.sha256
```
