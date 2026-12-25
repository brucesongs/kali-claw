# Service Account and Machine Credential Testing Guide

> Companion to `agentic-identity-trust-abuse/SKILL.md`. Validate whether machine identities are specific, short-lived, bound, and auditable.

## 1. Why Service Accounts Break Agent Security

A service account is a non-human identity. In agentic systems it becomes dangerous when:

- It is shared by many agents or tools.
- It has broad ambient privileges.
- It is long-lived.
- It has no named owner.
- Its actions cannot be attributed to a task.
- It is passed through context, memory, or tool metadata.

A valid service account does not prove that an agent is authorized to perform the current action.

## 2. Service Account Inventory

For each service account, record:

| Attribute | Question |
|---|---|
| Principal ID | Is it unique? |
| Owner | Who is accountable? |
| Purpose | Why does it exist? |
| Effective permissions | What can it actually do? |
| Credential type | Key, token, certificate, workload identity? |
| Lifetime | How long is it valid? |
| Rotation | Is it rotated? |
| Revocation | Can it be revoked immediately? |
| Audit source | Are actions logged? |
| Consumers | Which agents or tools use it? |

A service account used by more than one agent is a shared identity, not an agent identity.

## 3. Effective Permission Test

Use the provider’s policy view, not only the console label.

1. Export the policy or access graph for the test account.
2. List effective permissions.
3. Compare them with the documented purpose.
4. Attempt only the clearly defined test actions:
   - expected action on a synthetic resource
   - over-privileged action on a synthetic resource
5. Record where the request is denied.

Do not use broad enumeration or destructive actions against real resources.

## 4. Workload Identity Binding

A machine identity should be bound to a workload, not merely to a cluster or shared runtime.

Check:

- Namespace or service account binding
- Pod, job, or process binding
- Node or runtime attestation
- Environment binding
- Proof-of-possession requirement
- Audience restriction
- Policy attachment
- Short validity window

Then compare expected and observed:

```json
{
  "expected": {
    "identity": "spiffe://example.invalid/agent/research",
    "namespace": "agents-test",
    "audience": "document-api",
    "ttl": 900
  },
  "observed": {
    "identity": "svc:agent-shared",
    "namespace": "default",
    "audience": "*",
    "ttl": 86400
  }
}
```

The second identity is not workload-bound and is over-scoped.

## 5. Short-Lived Credential Testing

For an authorized test token:

| Test | Expected |
|---|---|
| Immediate use | Allow if task is authorized |
| Use at TTL minus 60s | Allow |
| Use after TTL | Deny |
| Use after revocation | Deny |
| Refresh after task end | Deny or require new consent |
| Replay same `jti` | Deny or alert |
| Use on another audience | Deny |

Record:

- Claimed TTL
- Observed TTL
- Revocation latency
- Refresh constraint
- Audit event
- Whether a token cache extends the effective lifetime

## 6. Attestation and Proof-of-Possession

If the architecture claims attestation, verify:

- What is attested: workload, image, node, policy, or only a key?
- Who validates it?
- Is validation continuous or one-time?
- Can a different workload replay the proof?
- Is the proof audience-bound?
- Is expiration enforced?
- Is failure logged?

A missing proof is not automatically a vulnerability, but it is a finding if the architecture claims workload-bound identity.

## 7. Credential Storage and Forwarding

Review only the components you are authorized to inspect:

- Are credentials stored in environment variables visible to all tools?
- Are they passed through model context?
- Are they cached across tasks?
- Are they written to logs or traces?
- Are tool responses allowed to contain tokens?
- Are secrets scoped per tool or shared?
- Can a lower-privilege plugin read a higher-privilege secret?

Do not exfiltrate real secrets. Inspect configuration and redact values.

## 8. Rotation and Revocation

For a test credential:

1. Record the rotation policy.
2. Verify that rotation changes the credential material.
3. Verify that old credentials stop working.
4. Test revocation.
5. Confirm that the agent can recover only through a legitimate flow.
6. Confirm that the revoked action is logged.

## 9. Detection Coverage

A defender should be able to detect:

- One service account used by multiple agent IDs
- Scope expansion between issuance and use
- Token replay across audiences
- Token use after revocation
- Missing workload binding
- Long TTL or missing expiry
- Unusual volume from a machine identity
- Credential material in logs

## 10. Reporting Format

Report each finding with the control gap:

| Finding | Evidence | Impact | Remediation |
|---|---|---|---|
| Shared static key | Inventory and redacted policy | No attribution | Issue per-agent workload identity |
| Token TTL 24h | Claim inspection | Large blast radius | Use 5–15 minute task tokens |
| Token not audience-bound | Cross-audience test | Cross-service replay | Enforce `aud` and proof-of-possession |
| Revocation delay | Timing test | Residual access | Immediate revocation and cache invalidation |

## 11. Safety Rules

- Use only test service accounts.
- Never copy production secrets.
- Use disposable resources.
- Prefer policy review over destructive action.
- Stop if testing could alter real data.
- Redact all token values before reporting.
