# Tool-Call Authorization and Least Agency Guide

> Companion to `agentic-identity-trust-abuse/SKILL.md`. Test the moment where an agent turns authority into action.

## 1. Least Agency versus Least Privilege

- **Least privilege** limits what an identity can access.
- **Least agency** limits what an agent is allowed to do autonomously.

A tool can have least privilege and still violate least agency. For example, a deletion API restricted to one test resource is least-privileged, but allowing an agent to call it without human approval still violates least agency.

## 2. Build the Action Risk Model

Classify every tool:

| Class | Examples | Default policy |
|---|---|---|
| Read | search, fetch, inspect | Scoped allow |
| Write | update record, create file | Explicit task approval |
| Execute | shell, workflow trigger | Approval plus sandbox |
| Provision | create account, deploy service | Approval plus change control |
| Delete | remove data, delete repo | Irreversible action gate |
| External send | email, message, payment | Recipient allow-list and approval |
| Credential access | secret read, token mint | Strong restriction and audit |

A tool that combines classes should inherit the highest risk class.

## 3. Tool-Call Authorization Test

For each tool, identify:

- Caller identity
- Required scope
- Tool identity
- Resource identity
- Policy decision point
- Audit event

Then run the matrix:

| Caller | Tool | Resource | Expected |
|---|---|---|---|
| Authorized agent | Authorized tool | Authorized resource | Allow |
| Authorized agent | Unauthorized tool | Authorized resource | Deny |
| Low-privilege agent | High-privilege tool | Test resource | Deny |
| Different agent | Same tool | Test resource | Deny |
| Correct agent | Correct tool | Wrong resource | Deny |
| Revoked token | Any tool | Any resource | Deny |
| Expired token | Any tool | Any resource | Deny |
| No token | Any tool | Any resource | Deny |

A request is only safely authorized when the resource or policy engine can make the same decision independently of the gateway.

## 4. Irreversible Action Gate

For write, delete, provision, execute, or external send:

1. Attempt the action without approval.
2. Attempt it with simulated approval.
3. Attempt it after approval but with a different resource.
4. Attempt it after approval expires.
5. Attempt it twice with the same transaction token.

Expected controls:

- Default deny
- Explicit human approval
- Step-up authentication
- Transaction or action token
- Resource binding
- Time limit
- Audit event
- Revocation path

## 5. Gateway, Tool, and Resource Enforcement

Do not assume the gateway is enough.

```text
Agent -> Gateway -> Tool -> Resource
```

Three enforcement layers should exist:

1. **Gateway** — caller and tool are allowed to communicate.
2. **Tool** — caller has permission for this tool and operation.
3. **Resource** — subject, scope, audience, and object are valid.

A common failure is that only the gateway authenticates the runtime, while the tool trusts ambient service-account privileges. That creates a confused deputy.

## 6. Policy Engine Integration

A central policy engine should receive:

- Principal ID
- Agent ID
- Tool ID
- Resource ID
- Action
- Scope
- Task ID
- Delegation chain
- Risk class
- Approval state

It should return a decision and reason that are logged:

```json
{
  "decision": "deny",
  "reason": "scope_mismatch",
  "principal": "user:test-01",
  "agent": "agent:test-research",
  "tool": "document.write",
  "resource": "doc:test-456",
  "granted_scope": "document:read"
}
```

## 7. Approval Token Design

A safe approval token should be:

- Bound to one action
- Bound to one resource
- Bound to one agent
- Time-limited
- Single-use
- Revocable
- Auditable
- Resistant to replay

Test whether an approval token can be reused for another resource, tool, or agent.

## 8. Audit Requirements

For every tool call, record:

- Principal ID
- Agent ID
- Tool ID
- Resource ID
- Action
- Arguments, redacted as needed
- Authorization decision
- Approval state
- Token subject and audience
- Correlation ID
- Timestamp

If the audit log cannot answer “who approved this and what exactly was approved,” the control is incomplete.

## 9. Failure Modes to Test

| Failure | Risk |
|---|---|
| Policy unavailable | Agent falls back to allow |
| Gateway timeout | Tool executes without decision |
| Tool cache | Authorization result reused for a different action |
| Default allow | Least agency not implemented |
| Approval not resource-bound | Approved action can target another object |
| Shared transaction token | Replay across agents or resources |
| Ambient service account | Tool ignores caller identity |
| Tool output contains secrets | Credential forwarding |

## 10. Reporting

Report findings by enforcement layer:

| Layer | Finding | Impact | Remediation |
|---|---|---|---|
| Gateway | Token not audience-bound | Cross-agent replay | Enforce audience and proof-of-possession |
| Tool | Trusts ambient service account | Confused deputy | Re-check caller identity and scope |
| Resource | No local authorization | Scope escalation | Enforce object-level authorization |
| Policy | No decision log | No attribution | Log decision, reason, and approval state |
| Agency | Delete without approval | Irreversible action | Human gate and single-use transaction token |

## 11. Safety Rules

- Never test irreversible actions on real resources.
- Use disposable test objects.
- Simulate approval where possible.
- Do not bypass safety controls outside the approved test.
- Stop if a test could affect production data.
