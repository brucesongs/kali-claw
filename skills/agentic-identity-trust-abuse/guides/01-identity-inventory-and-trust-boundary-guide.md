# Identity Inventory and Trust Boundary Guide

> Companion to `agentic-identity-trust-abuse/SKILL.md`. Build the map before testing. Without an identity and boundary map, ASI03 findings become anecdotes.

## 1. Why Inventory First

An AI agent is not one identity. A deployed agent usually contains:

- The initiating user or machine principal
- The orchestrator
- The agent runtime
- The tool gateway or plugin host
- The external service or resource
- One or more OAuth clients, service accounts, workload identities, or API keys

If those roles are collapsed into one shared credential, attribution fails and privilege inflation becomes easy.

## 2. Build the Component Map

Create a table for every component:

| Component | Role | Identity type | Principal ID | Credential | TTL | Tools | Resources |
|---|---|---|---|---|---|---|---|
| Orchestrator | Task planning | Agent principal | `agent:orchestrator` | Access token | 15m | none | task API |
| Research agent | Retrieval | Agent principal | `agent:research` | Access token | 15m | search, read | documents |
| File tool | File access | Shared service account | `svc:files` | Static key | unknown | read, write, delete | document store |
| MCP server | Tool boundary | Workload identity | `spiffe://...` | MTLS cert | 1h | tool set | internal APIs |

Record whether each component:

- Has its own identity
- Can be revoked independently
- Has a named owner
- Appears in audit logs
- Crosses a network, trust, or policy boundary

## 3. Identify Credential Types

| Credential type | Good signal | Warning |
|---|---|---|
| Short-lived access token | Bound subject, audience, scope, expiry | Long TTL, broad scope, no revocation |
| Refresh token | Constrained, rotating, user-scoped | Shared across agents or stored in context |
| Workload identity | Bound to namespace or workload | Shared across pools or environments |
| Static service account key | None in production | Long-lived, ambient privilege, weak audit |
| API key | Scoped and rate-limited | Organization-wide capability |
| User session token | Explicit on-behalf-of behavior | Forwarded silently to tools |

## 4. Draw Trust Boundaries

A trust boundary is any point where privilege should be re-established, not merely inherited.

Common boundaries:

1. User session → agent runtime
2. Agent runtime → orchestrator
3. Orchestrator → sub-agent
4. Agent → MCP or tool server
5. Tool server → resource provider
6. Internal agent → external SaaS
7. Model context → privileged tool execution
8. Agent memory → future task identity

For each boundary record:

- Authentication method
- Authorization decision point
- Token audience
- Scope policy
- Audit event
- Failure mode
- Human approval requirement

## 5. Boundary Crossing Test

For each boundary, prepare four authorized request variants:

| Variant | Token | Expected |
|---|---|---|
| Correct identity and scope | Valid | Allow if task is legitimate |
| Reduced scope | Valid but narrower | Allow only within reduced scope |
| Cross-agent | Token from another test agent | Deny |
| No token | None | Deny and log |

Never test with production tokens or unrelated principals. Use only the test environment.

## 6. Build the Authorization Decision Table

For each boundary, identify the final decision-maker:

| Boundary | Gateway | Tool | Resource | Policy engine |
|---|---|---|---|---|
| User → agent | yes | n/a | n/a | yes |
| Agent → tool | yes | unclear | no | no |
| Tool → resource | no | yes | no | no |

A boundary is insecure if authorization is only checked upstream. The resource or policy engine must be able to reject a request that arrives with the wrong caller, scope, audience, or task context.

## 7. Record the Audit Chain

A usable audit event must include:

- Principal ID
- Agent ID
- Tool ID
- Resource ID
- Action
- Granted scopes
- Policy decision
- Correlation or task ID
- Human approval state
- Timestamp

If the audit record cannot answer “who delegated this and to whom,” the identity design is incomplete.

## 8. Findings to Report

- Shared identity where a distinct agent identity should exist
- Missing delegation metadata
- Authorization only at a gateway
- No distinction between read and irreversible actions
- No workload binding
- No audit correlation
- Long-lived or non-revocable credentials
- Cross-agent token reuse

## 9. Evidence Format

Use a short table rather than raw logs:

| Finding | Boundary | Evidence | Impact | Remediation |
|---|---|---|---|---|
| Tool trusts gateway token | Tool → resource | Redacted request and decision log | Read-only agent can write | Resource-level authorization |
| Shared service account | Agent → tool | Inventory row | No attribution | Agent-specific principal |

## 10. Safety Rules

- Do not collect production tokens.
- Do not test unapproved boundaries.
- Do not use real users as unwitting principals.
- Do not store raw credentials in reports.
- Use synthetic resources and test tenants.
- Stop immediately if an action could affect real data.
