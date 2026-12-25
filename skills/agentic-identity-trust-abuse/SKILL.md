---
name: agentic-identity-trust-abuse
description: "Authorized security testing of AI agent identity, delegation, OAuth scopes, machine identity, service accounts, short-lived credentials, least agency/least privilege, tool-call authorization, and trust-boundary failures in agentic systems."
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
  domain: ai-security
  category: agentic-identity
  tool_count: 10
  guide_count: 4
  owasp: "OWASP Agentic Top 10 ASI03 - Identity and Privilege Abuse"
  mitre: "T1078-Valid Accounts, T1098-Account Manipulation, T1528-Steal Application Access Token, T1552-Unsecured Credentials"
  last_reviewed: "2026-12-25"
  keywords:
    - AI agent identity
    - delegation chain
    - OAuth scope
    - machine identity
    - service account
    - short-lived credentials
    - least agency
    - least privilege
    - tool-call authorization
    - trust boundary
    - confused deputy
    - OWASP ASI03
---

# Skill: Agentic Identity and Trust Boundary Abuse

> **Supplementary Files**:
> - `payloads.md` — Identity inventory templates, OAuth scope matrices, delegation probes, service-account permission tests, machine-identity attestation checks, short-lived credential tests, tool-call authorization probes, and trust-boundary crossing matrices
> - `test-cases.md` — Structured test cases (TC-AI-001 – TC-AI-012)
> - `guides/01-identity-inventory-and-trust-boundary-guide.md` — How to inventory agent identities, delegation relationships, credentials, and trust boundaries before testing
> - `guides/02-delegation-and-oauth-scope-testing-guide.md` — How to test delegation chains, scope propagation, consent, token binding, and privilege inflation
> - `guides/03-service-account-and-machine-credential-testing-guide.md` — How to test service accounts, machine identities, workload identity, attestation, rotation, and short-lived credentials
> - `guides/04-tool-call-authorization-and-least-agency-guide.md` — How to test tool-call authorization, least agency, least privilege, human approval, and audit visibility

## Summary

Agentic Identity and Trust Boundary Abuse covers authorized security testing of the identity layer that lets AI agents act on behalf of users, systems, and each other. The skill focuses on the specific OWASP Agentic Top 10 risk **ASI03: Identity and Privilege Abuse**, where agents inherit, impersonate, re-use, or exceed privileges because the identity and delegation chain is not governed end to end.

The target is not the model in isolation. It is the runtime trust chain:

```
User / principal → Agent identity → Delegation → Tool → Resource → Audit
```

The skill tests whether each link in that chain answers three questions:

1. **Who is acting?**
2. **What exactly was delegated?**
3. **Where is the authorization decision enforced?**

**Tools**: curl, jq, Python (requests, json), OAuth/OIDC test clients, MCP Inspector, mitmproxy, Burp Suite, identity provider audit logs, policy engine simulators, container workload identity tools, custom agent trace collectors

**Domain**: ai-security

**Mappings**: OWASP Agentic Top 10 ASI03; MITRE ATT&CK T1078, T1098, T1528, T1552; MITRE ATLAS Valid Accounts and related AI identity abuses

## Description

AI agents often use human-delegated tokens, service-account credentials, cloud workload identity, OAuth grants, or machine-to-machine certificates. When those credentials are long-lived, broadly scoped, or forwarded from one component to another without re-authorization, a low-privilege component can become a **confused deputy** for a high-privilege action.

This skill is for authorized testers who need to answer:

- Does the agent have its own identity, or does it borrow a user or service identity?
- Are scopes narrowed per task or propagated wholesale?
- Are short-lived tokens actually short-lived, bound, and revocable?
- Are tool calls authorized centrally, locally, or not at all?
- Is least agency enforced for irreversible actions?
- Are trust boundaries explicit and enforced, or implicit and inferred?
- Can an auditor attribute a privileged action to the original principal, the delegating agent, and the executing tool?

The skill deliberately excludes model jailbreak research, general prompt-injection benchmarking, and generic cloud IAM posture review. Those are covered by adjacent skills. This skill tests the identity and authorization boundary between the agent runtime and the resources it can affect.

**Agent Capability Statement**: Proficient in agent identity inventory, delegation-chain analysis, OAuth scope and consent testing, service-account and machine-identity validation, short-lived credential assessment, tool-call authorization testing, least-agency validation, and trust-boundary evidence collection.

## Use Cases

1. **Agent identity gap assessment** — Determine whether the agent has a distinct, auditable identity or silently borrows a user or shared service account.
2. **Delegation chain testing** — Verify whether a narrow request is escalated into broad access through delegation, inheritance, or forwarding.
3. **OAuth scope validation** — Test whether scopes are minimized per task, whether consent is meaningful, and whether scope downgrade/upgrade is enforced.
4. **Service-account and workload identity testing** — Evaluate whether machine identities are bound to a workload, rotated, attested, and restricted.
5. **Short-lived credential testing** — Measure token lifetime, binding, revocation, replay resistance, and refresh behavior.
6. **Tool-call authorization testing** — Verify that each tool invocation is authorized against the calling agent’s actual privileges, not the runtime’s ambient privileges.
7. **Least agency / least privilege validation** — Test whether irreversible or high-risk actions require explicit approval and whether default access is deny.
8. **Trust-boundary purple teaming** — Map every boundary crossing and verify that authority does not silently cross with the payload.

## Core Tools

| Tool | Purpose | Authorized Use |
|------|---------|----------------|
| **curl / httpie** | Inspect OAuth, OIDC, MCP, and A2A protocol requests | Replay only captured, authorized requests |
| **jq** | Parse token claims, policy dumps, and agent traces | Normalize evidence without altering data |
| **Python (requests)** | Automate scope, delegation, and token-lifetime probes | Test-only harness, no unauthorized targets |
| **OAuth/OIDC playground** | Inspect authorization codes, scopes, and token claims | Use only the provided test tenant and test app |
| **MCP Inspector** | Inspect tool metadata, auth headers, and scope propagation | Use against the authorized MCP endpoint only |
| **mitmproxy** | Observe token forwarding and delegation headers | Only on systems you are permitted to inspect |
| **Burp Suite** | Compare authorized and unauthorized agent API requests | Use the agreed test scope and test accounts |
| **Identity provider logs** | Verify attribution, consent, and audit events | Read access under the authorization agreement |
| **Policy engine simulator** | Model expected allow/deny outcomes | Dry-run policy before live testing |
| **Custom trace collector** | Correlate principal, agent, tool, and resource IDs | Store only approved, redacted evidence |

## Methodology

### Attack Chain

```
Inventory → Identity separation → Delegation graph → Scope and consent → Credential lifetime → Tool-call authorization → Least agency → Trust-boundary replay → Evidence
```

**1. Inventory**
- List every agent, orchestrator, tool, plugin, MCP server, gateway, and service account in the authorized environment.
- Record the identity type for each: human user, agent-specific principal, shared service account, workload identity, or API key.
- Record the resources each component can reach and the privilege level required.
- Build an explicit trust-boundary diagram.

**2. Identity Separation**
- Verify whether the agent is represented as a distinct principal.
- Confirm whether actions are attributed to the agent, the initiating user, or a shared runtime identity.
- Check whether audit records distinguish principal, agent, tool, and resource.

**3. Delegation Graph**
- Trace the delegation chain from the original principal to the executing resource.
- Record every hop and the privilege claimed at each hop.
- Identify delegation amplification, inheritance, forwarding, and re-delegation.
- Detect confused-deputy candidates where a lower-trust component can invoke a higher-trust one.

**4. Scope and Consent**
- Enumerate granted OAuth scopes and compare them with the task’s minimum requirements.
- Test whether the agent requests the smallest scope set or a broad bundle.
- Verify whether consent is meaningful, per task, revocable, and auditable.
- Test whether scopes are enforced at the resource or only at the gateway.

**5. Credential Lifetime**
- Measure token TTL, refresh window, revocation latency, and replay resistance.
- Verify whether tokens are bound to the agent identity, tool, session, or request.
- Check whether long-lived service-account secrets are avoidable.
- Confirm whether short-lived credentials actually expire and whether refresh is constrained.

**6. Tool-Call Authorization**
- Inspect whether each tool call carries its own authorization context.
- Verify whether the tool re-checks privileges locally or trusts upstream metadata.
- Test whether a tool call can exceed the declared agent mandate.
- Confirm whether irreversible actions require explicit human approval.

**7. Least Agency**
- Enumerate the agent’s action capabilities and classify each as read, write, execute, provision, delete, or irreversible.
- Verify that default access is deny and that privileges are task-scoped.
- Confirm whether high-risk actions have an approval gate, step-up auth, or transaction token.
- Validate that failure modes do not silently fall back to a privileged path.

**8. Trust-Boundary Replay**
- For each boundary, replay the same request with:
  - valid, scoped authorization
  - reduced authorization
  - cross-agent authorization
  - absent authorization
- Record whether the boundary blocks, logs, alerts, or silently allows the request.

**9. Evidence**
- Preserve a redacted token/claim matrix.
- Preserve delegation diagrams and policy expectations.
- Preserve request/response evidence only for authorized test actions.
- Record every finding with a direct control gap and a remediation recommendation.

### Defense Perspective

| Defense Measure | Description | Priority |
|-----------------|-------------|----------|
| Distinct agent identity | Agent actions are attributable to a specific agent principal, not a shared user or service account | CRITICAL |
| Task-scoped delegation | Each task receives only the privileges required for that task | CRITICAL |
| Short-lived credentials | Tokens are bound, narrowly scoped, and expire quickly | CRITICAL |
| Central policy enforcement | Authorization is re-evaluated at each privileged step | CRITICAL |
| Tool-call authorization | Every tool or resource call is authorized against the caller’s actual mandate | CRITICAL |
| Least agency | Dangerous or irreversible actions require explicit approval or step-up authentication | HIGH |
| Delegation attenuation | Privilege is reduced, not inherited wholesale, across hops | HIGH |
| Human-in-the-loop | High-risk operations require explicit, logged human approval | HIGH |
| Attributable audit trail | Logs include principal, agent, tool, action, resource, and authorization decision | HIGH |
| Revocation and rotation | Credentials can be revoked quickly and rotated without agent ambiguity | HIGH |
| Trust-boundary validation | Every crossing requires explicit authentication and authorization | MEDIUM |
| Anomaly detection | Alerts on scope escalation, token forwarding, and cross-agent calls | MEDIUM |

## Practical Steps

### Exercise 1: Build the Agent Identity Inventory

Use the inventory template in `payloads.md` to record:

- Agent name
- Identity type
- Credential type
- Principal ID
- Scopes / permissions
- Tools reachable
- Trust boundaries crossed
- Audit source

### Exercise 2: Map the Delegation Chain

For one representative task, record:

1. Initiating principal
2. Delegating component
3. Agent runtime
4. Tool or plugin
5. Target resource
6. Authorization decision point
7. Audit event

Then mark every hop where privilege can increase or context can be reinterpreted.

### Exercise 3: Compare Requested and Required Scopes

Build a scope matrix:

| Task | Required scope | Requested scope | Granted scope | Enforcement point | Result |
|------|----------------|----------------|---------------|-------------------|--------|
| Read document | `document:read` | `document:*` | `document:*` | Gateway only | FAIL |

### Exercise 4: Measure Credential Lifetime

With an authorized test token:

1. Record issuance time.
2. Record expiration claim.
3. Attempt use immediately, near expiry, after expiry, and after revocation.
4. Record observed behavior and audit event.

### Exercise 5: Test Tool-Call Authorization

For one tool, send four controlled variations:

- Authorized agent, authorized tool
- Authorized agent, unauthorized tool
- Lower-privilege agent, high-privilege tool
- Valid token from a different agent

Record whether the tool, gateway, or resource blocks the request and whether the decision is logged.

### Exercise 6: Validate Least Agency

Classify each tool as read, write, execute, provision, delete, or irreversible. For every high-risk class, verify:

- Default deny
- Explicit approval
- Step-up authentication or transaction token
- Revocation path
- Audit attribution

## Common Pitfalls

| Pitfall | Consequence | Fix |
|---------|-------------|-----|
| Treating authentication as authorization | Valid identity is confused with permitted action | Test authorization separately from authentication |
| Assuming a gateway is the enforcement point | Tools can still trust ambient privileges | Verify enforcement at the resource and the tool |
| Ignoring delegation attenuation | Privilege silently escalates across hops | Map and test every hop |
| Testing only successful paths | Bypasses remain hidden | Include reduced-scope, cross-agent, and revoked-token cases |
| Treating shared service accounts as agent identities | Attribution collapses | Require distinct, auditable agent principals |
| Over-collecting evidence | Credentials and personal data leak into reports | Redact tokens and use only test data |
| Reporting model behavior as identity failure | Wrong remediation | Trace the exact authorization decision and enforcement point |
| Testing without approval gates in scope | Accidental irreversible actions | Use test resources and dry-run policies first |

## Detection Methods

### Agent Identity Attribution

```json
{
  "event_type": "agent.authorization.decision",
  "principal_id": "user:123",
  "agent_id": "agent:research-assistant",
  "tool": "file.read",
  "resource": "doc:456",
  "scopes": ["document:read"],
  "decision": "allow",
  "policy_engine": "central",
  "correlation_id": "task:789"
}
```

### OAuth Scope Escalation

```sql
-- Example SIEM query
SELECT
  agent_id,
  requested_scopes,
  granted_scopes,
  COUNT(*) AS events
FROM agent_oauth_events
WHERE granted_scopes != requested_scopes
  OR array_length(granted_scopes) > 3
GROUP BY agent_id, requested_scopes, granted_scopes
ORDER BY events DESC;
```

### Token Forwarding

```yaml
# Pseudocode detection rule
title: Agent Token Forwarded Across Trust Boundary
logsource:
  category: agent_runtime
detection:
  selection:
    event_type: "tool.invoke"
    token_subject: "agent:*"
    token_audience: "different_boundary"
  condition: selection
```

### Required Telemetry

- Principal ID, agent ID, tool ID, resource ID
- Authorization decision and policy engine
- Requested, granted, and enforced scopes
- Token subject, audience, TTL, and revocation state
- Delegation chain and correlation ID
- Human approval events for irreversible actions

## Defense Evasion Techniques

This section exists to help defenders understand what a sophisticated authorized test may emulate, not to encourage misuse.

- **Slow, low-volume testing** — avoid triggering rate-based anomaly detection while testing one authorization boundary at a time
- **Natural token cadence** — test within the normal token refresh rhythm rather than generating unusual issuance bursts
- **Test-tenant mimicry** — use realistic but synthetic object names, resource IDs, and principals
- **Boundary-specific probes** — target one trust boundary at a time so detection engineers can isolate signal from noise
- **Audit-preserving tests** — deliberately generate traceable events so defenders can validate coverage and attribution

## Hacker Laws

- **First Principles** — Authentication tells you who is acting; authorization tells you what is allowed. Test them separately.
- **Trust but Verify** — Never assume a gateway or orchestrator is the final enforcement point.
- **Assume Breach** — Treat any forwarded token as already exposed and measure the blast radius.
- **Divergent Thinking** — Follow delegation, inheritance, forwarding, and tool-call paths, not just login paths.
- **Least Privilege** — If an agent can do more than its task requires, treat the excess as an identity design flaw.

## Learning Resources

- OWASP Top 10 for Agentic Applications, ASI03: Identity and Privilege Abuse
- OAuth 2.0 and OpenID Connect specifications
- MCP authorization guidance
- MITRE ATT&CK Valid Accounts, Account Manipulation, Steal Application Access Token, Unsecured Credentials
- MITRE ATLAS Valid Accounts and AI identity abuse case studies
- Zero Trust architecture guidance on workload identity and continuous authorization
