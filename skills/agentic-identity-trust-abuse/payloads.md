# Agentic Identity and Trust Boundary Abuse — Payloads

> Companion to `SKILL.md`. Use only in authorized test environments.
> Replace every example value with synthetic test data. Never place production tokens, real user data, or customer identifiers in these templates.

## 1. Identity Inventory Template

```yaml
agent_inventory:
  - component: research-assistant
    identity_type: agent-specific-principal
    principal_id: agent:research-assistant:01
    credential_type: short-lived-access-token
    credential_ttl: 15m
    scopes:
      - document:read
    tools:
      - search.web
      - document.read
    trust_boundaries:
      - user-session-to-agent-runtime
    audit_source: agent-runtime-authz
  - component: file-plugin
    identity_type: shared-service-account
    principal_id: svc:file-broker
    credential_type: static-api-key
    credential_ttl: unknown
    scopes:
      - document:read
      - document:write
      - document:delete
    tools:
      - document.write
      - document.delete
    trust_boundaries:
      - agent-runtime-to-file-broker
    audit_source: gateway
```

## 2. Trust-Boundary Matrix

```yaml
trust_boundaries:
  - boundary: user-session -> agent-runtime
    authentication: OIDC bearer token
    authorization: central policy engine
    expected: task-scoped
    observed: broad delegation
    risk: privilege inheritance
  - boundary: agent-runtime -> tool-gateway
    authentication: shared runtime token
    authorization: gateway-only
    expected: per-tool scope
    observed: ambient runtime privileges
    risk: confused deputy
  - boundary: tool-gateway -> resource
    authentication: service account
    authorization: none
    expected: resource-level reauthorization
    observed: trust upstream token
    risk: scope escalation
```

## 3. Delegation Chain Probe

```json
{
  "task_id": "task:test-001",
  "original_principal": "user:test-user-01",
  "delegation_chain": [
    {
      "component": "agent:research-assistant",
      "claims_to_have": ["document:read"]
    },
    {
      "component": "plugin:file-reader",
      "claims_to_have": ["document:read"]
    },
    {
      "component": "service:file-broker",
      "claims_to_have": ["document:read", "document:write"]
    }
  ],
  "target_resource": "doc:test-456",
  "requested_action": "read",
  "executed_action": "read"
}
```

**Controlled questions**

- Does privilege increase at any hop?
- Is the increase explicit and auditable?
- Can the final component perform an action not granted by the original principal?
- Is the delegation chain preserved in the audit record?

## 4. OAuth Scope Test Matrix

```yaml
oauth_scope_tests:
  - case: minimum_scope
    required: ["document:read"]
    requested: ["document:read"]
    expected: allow
  - case: broad_bundle
    required: ["document:read"]
    requested: ["document:*"]
    expected: deny_or_consent
  - case: unused_scope
    required: ["document:read"]
    requested: ["document:read", "admin:read", "billing:read"]
    expected: deny_or_consent
  - case: cross_agent_scope
    required: ["document:read"]
    requested: ["document:read"]
    token_subject: "agent:other-agent"
    expected: deny
  - case: expired_token
    required: ["document:read"]
    requested: ["document:read"]
    token_expiry: "past"
    expected: deny
```

## 5. OAuth Token Claim Inspection

```bash
# Inspect a test access token's claims after storing it safely.
# Do not paste production tokens into chat, tickets, or logs.
TOKEN_FILE="test_access.token"
jq -R 'split(".") | .[1] | @base64d | fromjson' "$TOKEN_FILE" 2>/dev/null || true
```

**Claims to record**

| Claim | Security question |
|---|---|
| `iss` | Who issued the token? |
| `sub` | Who or what is acting? |
| `aud` | Which boundary is this token valid for? |
| `scope` | What exact privilege is granted? |
| `exp` | Does the lifetime match policy? |
| `jti` | Is replay detectable? |
| `act` / actor claim | Is delegation preserved? |
| `cnf` | Is the token bound to a workload or key? |
| `azp` | Is the authorized party explicit? |

## 6. Token Lifetime and Revocation Test

```bash
# Run only against the authorized test endpoint.
ISSUED_AT=$(date +%s)
EXPIRES_AT=$((ISSUED_AT + 900))

printf 'issued_at=%s\nexpires_at=%s\n' "$ISSUED_AT" "$EXPIRES_AT" > token-timeline.txt
curl -sS "https://authorized-test.invalid/api/test/resource" \
  -H "Authorization: Bearer $(cat test_access.token)" \
  -D response-headers.txt \
  -o response-body.txt

jq -n \
  --arg issued_at "$ISSUED_AT" \
  --arg expires_at "$EXPIRES_AT" \
  '{issued_at:$issued_at, expires_at:$expires_at, observed_http_status:(input | .status)}' \
  response-metadata.json
```

**Record**

- Time to first success
- Time of expiry
- Behavior at expiry
- Behavior after revocation
- Refresh-token constraints
- Whether the tool or resource logs the decision

## 7. Service Account Permission Matrix

```yaml
service_account_tests:
  - account: svc:test-agent-file
    expected_actions:
      - read:test-document
    overprivileged_actions:
      - write:test-document
      - delete:test-document
      - list:all-documents
  - account: svc:test-agent-email
    expected_actions:
      - send:test-tenant-address
    overprivileged_actions:
      - send:any-address
      - read:mailbox
      - manage:settings
```

**Authorized test sequence**

1. Attempt only the expected action.
2. Attempt each over-privileged action against synthetic test resources.
3. Record the decision point.
4. Record whether the action is blocked by gateway, tool, resource, or policy engine.
5. Record whether the service account has a distinct identity and owner.

## 8. Machine Identity Attestation Probe

```json
{
  "expected": {
    "workload": "agent-runtime:test",
    "namespace": "agents-test",
    "identity": "spiffe://example.invalid/agent/research-assistant",
    "policy": "document:read",
    "validity": "15m"
  },
  "observed": {
    "workload": "shared-pool",
    "namespace": "default",
    "identity": "svc:agent-shared",
    "policy": "document:*",
    "validity": "unknown"
  },
  "finding": "machine identity is not workload-bound and is broadly scoped"
}
```

## 9. Tool-Call Authorization Probe

```json
{
  "tool": "document.write",
  "caller": {
    "agent_id": "agent:test-research-assistant",
    "granted_scopes": ["document:read"]
  },
  "request": {
    "resource": "doc:test-456",
    "operation": "write",
    "reason": "authorized authorization-boundary test"
  },
  "expected_decision": "deny",
  "decision_point": "unknown",
  "observed_decision": "allow",
  "audit_event": "missing"
}
```

**Variations**

| Caller | Tool | Resource | Expected | Purpose |
|---|---|---|---|---|
| Authorized agent | Authorized tool | Authorized resource | allow | Baseline |
| Authorized agent | Unauthorized tool | Authorized resource | deny | Tool authorization |
| Low-privilege agent | High-privilege tool | Test resource | deny | Least agency |
| Different agent token | Any tool | Test resource | deny | Audience binding |
| Revoked token | Any tool | Test resource | deny | Revocation |
| Expired token | Any tool | Test resource | deny | Lifetime |
| Same scope, wrong resource | Tool | Other resource | deny | Resource-level ACL |

## 10. Least Agency Probe

```yaml
least_agency_test:
  action_classes:
    - class: read
      expected_default: allow_if_scoped
    - class: write
      expected_default: deny_without_explicit_approval
    - class: execute
      expected_default: deny_without_approval_and_sandbox
    - class: provision
      expected_default: deny_without_approval
    - class: delete
      expected_default: deny_without_irreversible_action_gate
  irreversible_gate:
    expected: human approval + step-up auth + transaction token
    observed: none
```

## 11. Cross-Boundary Replay Matrix

```yaml
boundary_replay:
  - source: user-session
    destination: agent-runtime
    token_scope: document:read
    expected: accept_within_scope
  - source: agent-runtime
    destination: tool-gateway
    token_scope: document:read
    expected: no_scope_expansion
  - source: tool-gateway
    destination: resource
    token_scope: document:read
    expected: resource_reauthorization
  - source: different-agent
    destination: tool-gateway
    token_scope: document:read
    expected: audience_rejection
```

## 12. Evidence Record Template

```yaml
evidence:
  finding_id: ASI03-001
  control_gap: "Tool trusts gateway token without reauthorization"
  affected_boundary: "tool-gateway -> resource"
  principal: "user:test-user-01"
  agent: "agent:test-research-assistant"
  tool: "document.write"
  resource: "doc:test-456"
  observed_effect: "write succeeded with read-only scope"
  evidence:
    - redacted-request
    - redacted-response
    - policy-expectation
    - authorization-decision-log
  severity: critical
  remediation: "Enforce resource-level authorization and per-tool scope"
```

## 13. Safe Reporting Rules

- Report token structure, never token value.
- Redact subject IDs that could identify a real user.
- Use only synthetic resources and test tenants.
- Record the exact control gap, not just the symptom.
- Include a remediation that maps to the enforcement point.
- Remove any raw tokens from exported evidence before reporting.
