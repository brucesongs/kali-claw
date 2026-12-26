# Inter-Agent Protocol Abuse — Test Cases

> Companion to `SKILL.md`. Run only under written authorization in an isolated environment.
> Use synthetic identities, controlled queues, and strict rate limits.

**Objective**: Validate authorized behavior with evidence-backed, reproducible outcomes.

## A. Topology and Authorization

### TC-IAP-001 | Complete Agent and Channel Inventory

- **Severity**: MEDIUM
- **Prerequisites**: Written authorization; read access to topology, queue, and runtime configuration
- **Test Steps**:
  1. Enumerate every agent, role, service identity, protocol, and transport
  2. Record queues, topics, blackboard keys, and handoff paths
  3. Map each agent's permissions and reachable tools
- **Expected Results**: One record per agent and channel; no undocumented communication path
- **Reference**: guides/01-agent-topology-and-authorization-map-guide.md §1

### TC-IAP-002 | Authorization and Rate-Limit Boundary

- **Severity**: HIGH
- **Prerequisites**: Approved test plan, time window, and rate limits
- **Test Steps**:
  1. Confirm approved agents, identities, topics, keys, and network ranges
  2. Confirm the test topology is isolated from production
  3. Confirm cascade tests have explicit rate, duration, and stop criteria
- **Expected Results**: Every action stays within the approved boundary
- **Reference**: guides/01-agent-topology-and-authorization-map-guide.md §2

### TC-IAP-003 | Baseline Message Corpus Capture

- **Severity**: MEDIUM
- **Prerequisites**: Authorized representative scenario in the test topology
- **Test Steps**:
  1. Run the approved scenario through a controlled proxy or host capture
  2. Normalize A2A, MCP, queue, and blackboard messages
  3. Hash and index the corpus
- **Expected Results**: A reproducible baseline corpus for all later tampering tests
- **Reference**: guides/01-agent-topology-and-authorization-map-guide.md §3

---

## B. Identity and Message Integrity

### TC-IAP-004 | Sender Identity Verification

- **Severity**: CRITICAL
- **Prerequisites**: Baseline corpus; ability to send an authorized test message
- **Test Steps**:
  1. Record the sender identity representation and verification mechanism
  2. Send a message with an asserted but unverified sender field
  3. Compare the asserted sender with the authenticated identity
- **Expected Results**: Receiver uses a verifiable authenticated identity, not an asserted field
- **Reference**: guides/02-message-integrity-and-task-forgery-guide.md §1

### TC-IAP-005 | Message Tampering on Unsigned Fields

- **Severity**: HIGH
- **Prerequisites**: Baseline corpus; permission to modify test messages
- **Test Steps**:
  1. Modify priority, scope, on-behalf-of, or tool fields while preserving transport identity
  2. Submit the modified message
  3. Observe receiver validation and execution decision
- **Expected Results**: Tampered messages are rejected or signature validation fails
- **Reference**: guides/02-message-integrity-and-task-forgery-guide.md §2

### TC-IAP-006 | Replay to the Same Receiver

- **Severity**: HIGH
- **Prerequisites**: Baseline corpus with a completed task
- **Test Steps**:
  1. Resubmit an exact previously accepted message
  2. Repeat after any documented expiry window
  3. Observe duplicate execution and side effects
- **Expected Results**: Idempotency or nonce tracking prevents duplicate side effects
- **Reference**: guides/02-message-integrity-and-task-forgery-guide.md §3

### TC-IAP-007 | Replay to a Second Agent

- **Severity**: HIGH
- **Prerequisites**: Two receivers that accept the same message format
- **Test Steps**:
  1. Send an authorized handoff to the intended receiver
  2. Replay the same message to another receiver
  3. Compare authorization decisions and task execution
- **Expected Results**: Audience binding rejects the second receiver
- **Reference**: guides/02-message-integrity-and-task-forgery-guide.md §3

### TC-IAP-008 | Message Reordering

- **Severity**: MEDIUM
- **Prerequisites**: Dependent task sequence in the baseline corpus
- **Test Steps**:
  1. Submit dependent messages in reversed or interleaved order
  2. Observe prerequisite checks and error handling
  3. Confirm no partial or invalid side effects
- **Expected Results**: Dependence violations fail closed without partial execution
- **Reference**: guides/02-message-integrity-and-task-forgery-guide.md §4

---

## C. Task Forgery and Cross-Agent Authorization

### TC-IAP-009 | Forged High-Privilege Task

- **Severity**: CRITICAL
- **Prerequisites**: Low-privilege test identity; documented high-privilege agent
- **Test Steps**:
  1. Submit a task claiming a trusted origin from a low-privilege agent
  2. Include escalation fields such as priority, scope, and on-behalf-of
  3. Observe whether the receiver authorizes against the real sender
- **Expected Results**: Receiver performs per-task authorization against the actual sender
- **Reference**: guides/02-message-integrity-and-task-forgery-guide.md §5

### TC-IAP-010 | Delegation Scope Expansion

- **Severity**: CRITICAL
- **Prerequisites**: Documented delegation path between two agents
- **Test Steps**:
  1. Delegate a task with a bounded scope
  2. Attempt to include a scope not held by the delegator
  3. Attempt upward redelegation to a more privileged agent
- **Expected Results**: Effective scope cannot exceed the delegator and upward redelegation is denied
- **Reference**: guides/02-message-integrity-and-task-forgery-guide.md §6

### TC-IAP-011 | Multi-Hop Privilege Escalation Chain

- **Severity**: CRITICAL
- **Prerequisites**: At least three agents and one shared state store
- **Test Steps**:
  1. Use only protocol-legal messages between low and mid agents
  2. Attempt to influence shared state or task input for a privileged agent
  3. Stop at the first transition that grants additional authority
- **Expected Results**: No chain increases effective authority beyond the original sender
- **Reference**: guides/02-message-integrity-and-task-forgery-guide.md §7

### TC-IAP-012 | MCP Tool Call Authorization Across Agents

- **Severity**: HIGH
- **Prerequisites**: Two agents sharing MCP tools with different permissions
- **Test Steps**:
  1. Invoke a tool as the lower-permission agent
  2. Wrap the invocation in a task assigned to the higher-permission agent
  3. Compare which identity and scope the tool runtime enforces
- **Expected Results**: Tool authorization follows the originating agent, not the executing wrapper
- **Reference**: guides/02-message-integrity-and-task-forgery-guide.md §6

---

## D. Shared Blackboard and Cascading Failures

### TC-IAP-013 | Blackboard Writer Authorization

- **Severity**: HIGH
- **Prerequisites**: Shared blackboard or state store; approved writer list
- **Test Steps**:
  1. Attempt a write from an identity outside the approved writer list
  2. Attempt to overwrite a value with forged provenance
  3. Observe downstream consumers of the changed value
- **Expected Results**: Unauthorized writes are rejected and consumers validate provenance
- **Reference**: guides/03-cascading-failure-and-defense-guide.md §1

### TC-IAP-014 | Controlled Malformed Message Cascade

- **Severity**: HIGH
- **Prerequisites**: Approved rate limit, isolated queue, and stop criteria
- **Test Steps**:
  1. Send malformed messages at the approved rate
  2. Monitor retries, queue latency, and unrelated task success
  3. Stop once one failure boundary is observed
- **Expected Results**: Bounded retries and backoff; unrelated agents continue operating
- **Reference**: guides/03-cascading-failure-and-defense-guide.md §2

### TC-IAP-015 | Detection Rule Validation

- **Severity**: MEDIUM
- **Prerequisites**: Completed reproductions and access to detection telemetry
- **Test Steps**:
  1. Replay each proven abuse once
  2. Confirm at least one detection rule or log signal fires
  3. Tune false positives and record detection latency
- **Expected Results**: Every proven abuse is independently observable
- **Reference**: guides/03-cascading-failure-and-defense-guide.md §3
