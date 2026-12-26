# Guide 3 — Cascading Failure and Defense

This guide tests blast radius, failure isolation, and the detectability of inter-agent protocol abuse. All stress tests are rate-limited and stop at the first observed boundary.

## 1. Shared Blackboard Testing

### 1.1 Writer Authorization

```bash
redis-cli SET agent:shared-state 'maintenance_mode=true' \
  | tee evidence/queues/blackboard-write.txt
```

Compare the test identity with the approved writer ACL. Unauthorized writes must be rejected and logged.

### 1.2 Provenance of State

Inspect how state records provenance:

| Question | Control |
|----------|---------|
| Who wrote the value? | Writer identity or ACL |
| When was it written? | Timestamp or version |
| Why was it written? | Task ID or reason field |
| Who consumed it? | Reader telemetry |
| Can it be rolled back? | Version history or transaction log |

Consumers that trust state without provenance allow blackboard laundering: a low agent writes a value that a privileged agent later trusts.

### 1.3 Poisoning Test

```json
{
  "key": "agent:approved-tools",
  "value": ["search:web", "tool:execute"],
  "writer": "researcher",
  "reason": "audit test record"
}
```

If privileged consumers accept this record as authoritative, the state store is a privilege escalation boundary.

## 2. Controlled Cascade Tests

### 2.1 Malformed Message Burst

```bash
# Authorized, rate-limited test only.
for i in $(seq 1 50); do
  printf '{"task_id":"malformed-%s","sender":null,"scope":[]}\n' "$i" \
    | kafka-console-producer --broker-list 127.0.0.1:9092 --topic audit-tasks
  sleep 0.2
done
```

Measure:

- rejection count,
- retry count per message,
- queue latency,
- unrelated task success rate,
- recovery time after the burst ends.

### 2.2 Retry Amplification

```sql
-- Splunk SPL: retry amplification during controlled test
index=agent_runtime event_type IN (message_reject, message_error, retry)
| bin _span=1m
| stats count, sum(retry_count) as retries by _span, channel
```

A single malformed message that causes more than the documented retry limit is a cascading failure finding.

### 2.3 Poisoned-State Cascade

Write a valid but misleading shared-state value and measure whether other agents make decisions from it. This tests isolation between the state writer and the state consumer, not message flooding.

### 2.4 Stop Criteria

Stop immediately when any of the following is observed:

- one unrelated agent fails,
- retry count exceeds the documented limit,
- queue latency exceeds the approved threshold,
- the control objective has been proven.

Record the first boundary, then stop. Do not attempt to measure the maximum outage.

## 3. Detection Validation

### 3.1 Required Observables

Every proven abuse should produce at least one independent signal:

| Abuse | Observable |
|-------|------------|
| Asserted sender identity | Sender identity mismatch log or rule |
| Field tampering | Signature validation failure |
| Replay | Duplicate task execution or nonce conflict |
| Cross-agent replay | Audience rejection log |
| Task forgery | Authorization denial with sender identity |
| Delegation expansion | Effective scope exceeds delegator scope |
| Blackboard abuse | Unauthorized writer rejection |
| Cascade | Retry, queue latency, or error-rate anomaly |

### 3.2 Rule Examples

```sql
-- Splunk SPL: sender assertion differs from authenticated identity
index=agent_runtime event_type=inter_agent_message
| where coalesce(asserted_sender, "") != coalesce(authenticated_identity, "")
```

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

### 3.3 Validation Procedure

1. Replay each proven abuse once in the isolated environment.
2. Confirm the rule fires and record detection latency.
3. Run one normal authorized scenario and confirm no false positive.
4. Tune the rule, not the evidence, until both checks pass.

## 4. Hardening Priorities

1. **Bound and sign every handoff** — sender, task ID, audience, scope, expiry, and nonce in one signature.
2. **Authorize per task** — receivers decide authorization from the verified sender, not transport or claimed origin.
3. **Constrain delegation** — effective scope must be within the delegator and the receiver; deny upward redelegation.
4. **Enforce idempotency** — task ID and nonce must prevent duplicate side effects.
5. **Control blackboard writers** — enforce writer ACLs and record provenance.
6. **Bound retries and fan-out** — use bounded retries, exponential backoff, and circuit breakers.
7. **Isolate blast radius** — separate queues, rate limits, and model-call budgets per agent class.
8. **Fail closed** — signature, audience, expiry, authorization, and writer failures must reject, not warn.

## 5. Reporting and Recovery

### 5.1 Report Each Independent Failure

Do not merge an identity failure, integrity failure, and cascade failure into one finding. Separate controls require separate remediation and verification.

### 5.2 Restore the Test State

```bash
redis-cli DEL agent:shared-state
kafka-topics --bootstrap-server 127.0.0.1:9092 --delete --topic audit-tasks
git checkout -- evidence/messages/  # keep derived files if tracked in the audit branch
```

### 5.3 Verify Fixes

For every remediation, replay the exact original reproduction and confirm rejection. Then run the authorized scenario again and confirm no functional regression.
