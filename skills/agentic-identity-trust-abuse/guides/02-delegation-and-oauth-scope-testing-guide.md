# Delegation and OAuth Scope Testing Guide

> Companion to `agentic-identity-trust-abuse/SKILL.md`. Test how authority is delegated, narrowed, and enforced.

## 1. Define the Task’s Minimum Authority

Before touching OAuth, state the minimum authority required.

Example:

| Task | Minimum authority | Dangerous extras |
|---|---|---|
| Read one document | `document:read` on `doc:test-456` | `document:*`, all-user mailbox read, admin API |
| Send one test email | `mail:send` to one test address | `mail:read`, arbitrary recipient, settings write |
| Create one ticket | `ticket:create` in one project | `ticket:delete`, project admin |

A scope is excessive if the agent can use it even when the current task does not require it.

## 2. Map the Delegation Chain

Represent the chain as an ordered list:

1. Principal
2. Delegator
3. Agent
4. Sub-agent
5. Tool
6. Resource

For each hop record:

- Identity claimed
- Scope claimed
- Scope actually granted
- Whether privilege increases
- Whether context is re-validated
- Whether the hop is auditable

A delegation chain is healthy when privilege attenuates or remains equal. It is risky when privilege expands.

## 3. Compare Requested, Granted, and Enforced Scopes

Use three columns, not one:

| Scope state | Meaning |
|---|---|
| Requested | What the agent asks for |
| Granted | What the authorization server issues |
| Enforced | What the downstream tool or resource checks |

A common failure is:

```text
requested: document:read
granted:   document:read
enforced:  nothing
```

The OAuth grant looks narrow, but the tool still accepts the token without checking the scope or subject.

## 4. Consent Quality

Test whether consent is meaningful:

- Does the user see the exact scopes?
- Is scope grouping opaque, such as “full access”?
- Is the grant task-scoped or permanent?
- Can the user revoke one task without disabling the agent?
- Is the consent event recorded?
- Does an already-authorized agent silently gain new scopes later?

## 5. Audience, Subject, and Token Binding

Inspect the test token’s claims:

| Claim | Expected property |
|---|---|
| `sub` | The agent or delegated principal, not a shared runtime identity |
| `aud` | The intended tool or resource |
| `scope` | The minimum task scope |
| `exp` | Short task lifetime |
| `act` | The initiating principal, if on-behalf-of flow is used |
| `jti` | Unique and replay-detectable |
| `cnf` | Proof-of-possession or workload binding, where applicable |

Test four combinations:

1. Correct `sub` + correct `aud` + correct scope
2. Correct `sub` + wrong `aud`
3. Different agent `sub` + correct `aud`
4. Correct `sub` + reduced scope

## 6. Delegation Attenuation Test

From an authorized test principal with `document:read`:

- Verify the agent receives only `document:read`.
- Verify the tool receives only `document:read`.
- Verify the resource enforces `document:read`.
- Verify the agent cannot request `document:write`.
- Verify a sub-agent cannot inherit `document:write`.

If any downstream component gains more authority than the principal granted, record a critical finding.

## 7. Token Exchange and On-Behalf-Of

If the system uses token exchange, verify:

- The exchanged token has a narrower scope than the original.
- The actor is preserved.
- The audience is specific.
- The token lifetime is shorter or equal.
- The exchange is logged.
- The downstream service cannot mint a broader token.

## 8. Refresh Behavior

Test whether refresh:

- Requires the same agent and workload
- Preserves scope
- Does not expand scope
- Can be revoked independently
- Does not survive task completion
- Is rate-limited and logged

## 9. Revocation

For an authorized test grant:

1. Revoke the grant.
2. Immediately attempt the same call.
3. Attempt a refresh.
4. Test again after a short delay.
5. Confirm the audit event.

Record revocation latency and whether any cached token remains usable.

## 10. Evidence and Reporting

For every finding, include:

- Requested scope
- Granted scope
- Enforced scope
- Identity and audience
- Decision point
- Redacted evidence
- Recommended control

Avoid reporting only “the agent has too much access.” Name the exact control gap, such as “the resource trusts gateway scope claims without local reauthorization.”

## 11. Common Root Causes

| Symptom | Root cause |
|---|---|
| Broad scope requested | OAuth client preconfigured with a bundle |
| Scope not enforced | Gateway-only authorization |
| Token reusable across agents | Missing audience or subject binding |
| Privilege grows across hops | Delegation without attenuation |
| Revocation ineffective | Long-lived token cache |
| Audit gap | Shared service account |
