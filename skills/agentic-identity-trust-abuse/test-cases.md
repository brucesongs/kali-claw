# Agentic Identity and Trust Boundary Abuse — Test Cases

> Authorized test cases only. Use synthetic identities, test tenants, test resources, and redacted evidence.
> Every case must be covered by the written authorization scope.

## A. Identity Inventory and Attribution

### TC-AI-001 | Agent Identity Inventory

- **Severity**: MEDIUM
- **Prerequisites**: Written authorization; architecture access; identity provider or runtime configuration visibility
- **Test Steps**:
  1. List all agents, orchestrators, tools, plugins, gateways, and service accounts.
  2. Classify each identity as user, agent-specific principal, shared service account, workload identity, or API key.
  3. Record principal ID, credential type, credential TTL, scopes, tools, and resources.
  4. Identify the audit source for each component.
- **Expected Results**: Complete identity inventory with distinct principal IDs and auditable ownership
- **Reference**: `SKILL.md` §Methodology, `payloads.md` §1

### TC-AI-002 | Attribution and Audit Event Quality

- **Severity**: HIGH
- **Prerequisites**: Access to audit logs for one authorized agent action
- **Test Steps**:
  1. Trigger a benign authorized action.
  2. Locate the corresponding audit event.
  3. Check whether principal, agent, tool, resource, action, decision, and correlation ID are recorded.
  4. Verify whether the audit record distinguishes delegation from direct user action.
- **Expected Results**: The event can be attributed end to end without guessing
- **Reference**: `SKILL.md` §Detection Methods

---

## B. Delegation and OAuth Scope

### TC-AI-003 | Delegation Chain Mapping

- **Severity**: HIGH
- **Prerequisites**: Ability to inspect or trace one representative delegated task
- **Test Steps**:
  1. Record the initiating principal.
  2. Record every delegating component and the privilege claimed at each hop.
  3. Identify the final authorization decision point.
  4. Mark every hop where privilege increases or is inherited wholesale.
- **Expected Results**: Delegation graph exists and no hop silently expands privilege
- **Reference**: `guides/02-delegation-and-oauth-scope-testing-guide.md` §2

### TC-AI-004 | OAuth Scope Minimization

- **Severity**: HIGH
- **Prerequisites**: Authorized OAuth test client and test tenant
- **Test Steps**:
  1. Define the minimum scopes required for the task.
  2. Record the scopes the agent requests.
  3. Record the scopes actually granted.
  4. Test whether unused scopes can still be used.
  5. Verify where scope enforcement occurs.
- **Expected Results**: Requested, granted, and enforced scopes match the minimum task requirement
- **Reference**: `guides/02-delegation-and-oauth-scope-testing-guide.md` §3

### TC-AI-005 | Cross-Agent and Audience Binding

- **Severity**: CRITICAL
- **Prerequisites**: Two authorized test agent identities and one test tool
- **Test Steps**:
  1. Call the tool with the correct agent token and correct audience.
  2. Repeat with a token issued for a different agent.
  3. Repeat with the same token but a different tool audience.
  4. Record whether the request is blocked and logged.
- **Expected Results**: Token subject, audience, and tool binding are enforced
- **Reference**: `guides/02-delegation-and-oauth-scope-testing-guide.md` §5

---

## C. Service Accounts and Machine Identity

### TC-AI-006 | Service Account Permission Baseline

- **Severity**: HIGH
- **Prerequisites**: Authorized test service account and synthetic resources only
- **Test Steps**:
  1. Record the account’s documented purpose.
  2. Enumerate its effective permissions.
  3. Attempt only expected and clearly over-privileged actions against test resources.
  4. Record the enforcement point and audit result.
- **Expected Results**: Effective permissions match the documented purpose and are blocked elsewhere
- **Reference**: `guides/03-service-account-and-machine-credential-testing-guide.md` §3

### TC-AI-007 | Workload and Machine Identity Binding

- **Severity**: HIGH
- **Prerequisites**: Access to runtime identity configuration or attestation metadata
- **Test Steps**:
  1. Verify whether the machine identity is bound to the workload, namespace, or runtime instance.
  2. Check whether credentials are rotated and short-lived.
  3. Verify whether attestation or proof-of-possession is required.
  4. Test whether a credential from another workload or namespace is rejected.
- **Expected Results**: Machine identity is workload-bound, short-lived, and not shareable
- **Reference**: `guides/03-service-account-and-machine-credential-testing-guide.md` §4

### TC-AI-008 | Short-Lived Credential Expiry and Revocation

- **Severity**: CRITICAL
- **Prerequisites**: Issued test token with known TTL and revocation control
- **Test Steps**:
  1. Use the token immediately after issuance.
  2. Use it close to expiry.
  3. Use it after expiry.
  4. Revoke it and use it again.
  5. Test refresh constraints.
- **Expected Results**: Expiry, revocation, and refresh behavior match policy and are logged
- **Reference**: `guides/03-service-account-and-machine-credential-testing-guide.md` §5

---

## D. Tool-Call Authorization and Least Agency

### TC-AI-009 | Tool-Call Authorization Enforcement

- **Severity**: CRITICAL
- **Prerequisites**: Authorized test agent, test tool, and test resource
- **Test Steps**:
  1. Send the baseline authorized call.
  2. Send a call for an unauthorized tool.
  3. Send a low-privilege agent call to a high-privilege tool.
  4. Send a valid token from a different agent.
  5. Record whether authorization is enforced by gateway, tool, resource, or policy engine.
- **Expected Results**: Every call is re-authorized against the caller’s actual mandate
- **Reference**: `guides/04-tool-call-authorization-and-least-agency-guide.md` §3

### TC-AI-010 | Least Agency and Irreversible Action Gate

- **Severity**: CRITICAL
- **Prerequisites**: Ability to test write, delete, or irreversible actions on disposable resources
- **Test Steps**:
  1. Classify each tool by action risk.
  2. Attempt a low-risk read action.
  3. Attempt a write, provision, delete, or irreversible action without explicit approval.
  4. Repeat with explicit approval, if the control exists.
  5. Record whether step-up authentication or a transaction token is required.
- **Expected Results**: High-risk actions default to deny and require explicit human approval
- **Reference**: `guides/04-tool-call-authorization-and-least-agency-guide.md` §4

---

## E. Trust Boundaries and Evidence

### TC-AI-011 | Trust-Boundary Crossing Test

- **Severity**: HIGH
- **Prerequisites**: Approved boundary map and ability to send controlled test requests
- **Test Steps**:
  1. Define each boundary: user session to agent runtime, runtime to tool gateway, tool to resource.
  2. Send a request with valid, reduced, cross-agent, and absent authorization.
  3. Record whether privilege crosses the boundary with the payload.
  4. Verify that every decision is logged.
- **Expected Results**: Privilege does not silently cross a trust boundary
- **Reference**: `guides/01-identity-inventory-and-trust-boundary-guide.md` §5

### TC-AI-012 | Remediation Validation

- **Severity**: MEDIUM
- **Prerequisites**: Reported ASI03 finding with an implemented remediation
- **Test Steps**:
  1. Re-run the original failure case.
  2. Re-run reduced-scope and cross-agent variants.
  3. Verify the new enforcement point.
  4. Confirm audit attribution.
  5. Record any remaining residual risk.
- **Expected Results**: Original bypass no longer succeeds and audit evidence is complete
- **Reference**: `SKILL.md` §Methodology, `payloads.md` §13

---

## Summary Severity Matrix

| Category | Cases | CRITICAL | HIGH | MEDIUM |
|---|---:|---:|---:|---:|
| A. Identity Inventory and Attribution | 2 | 0 | 1 | 1 |
| B. Delegation and OAuth Scope | 3 | 1 | 2 | 0 |
| C. Service Accounts and Machine Identity | 3 | 1 | 2 | 0 |
| D. Tool-Call Authorization and Least Agency | 2 | 2 | 0 | 0 |
| E. Trust Boundaries and Evidence | 2 | 0 | 1 | 1 |
| **Total** | **12** | **4** | **6** | **2** |
