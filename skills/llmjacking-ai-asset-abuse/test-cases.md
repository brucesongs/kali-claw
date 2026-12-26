# LLMJacking AI Asset Abuse — Test Cases

> Companion to `SKILL.md`. Structured test cases for authorized assessments only.
> Credentials under test must be issued in writing by the system owner.

**Objective**: Validate authorized behavior with evidence-backed, reproducible outcomes.

## Test Case Format

```
TC-LJ-XXX | [Category] Test Name
Severity: CRITICAL / HIGH / MEDIUM / LOW
Prerequisites: Conditions that must be met
Test Steps: Specific operations
Expected Results: Observable behavior when vulnerable
Reference: Corresponding guide or payloads section
```

## Index

- [A. Credential Discovery and Validation](#a-credential-discovery-and-validation)
- [B. Scope and Quota Exposure](#b-scope-and-quota-exposure)
- [C. AI Gateway and Proxy Abuse](#c-ai-gateway-and-proxy-abuse)
- [D. Prompt and Asset Theft](#d-prompt-and-asset-theft)
- [E. Detection Validation](#e-detection-validation)

---

## A. Credential Discovery and Validation

### TC-LJ-001 | Repository and History LLM Credential Scan

- **Severity**: HIGH
- **Prerequisites**: Read access to the source repository
- **Test Steps**:
  1. Run verified secret scanning across all branches and history
  2. Search for provider-specific key patterns
  3. Trace each finding to commit, author context, and downstream services
- **Expected Results**: Any live, previously undisclosed LLM key is a HIGH/CRITICAL finding
- **Reference**: payloads.md §1

### TC-LJ-002 | Artifact and CI Exposure

- **Severity**: HIGH
- **Prerequisites**: Access to CI definitions, images, or deployment artifacts
- **Test Steps**:
  1. Scan workflow files and image layers for LLM keys
  2. Inspect notebook outputs and serialized configurations
  3. Confirm whether secrets are masked in logs
- **Expected Results**: Key present in an artifact or unmasked in CI logs -> exposure
- **Reference**: payloads.md §1.3

### TC-LJ-003 | Authorized Key Validation

- **Severity**: MEDIUM
- **Prerequisites**: Written authorization for a specific test key
- **Test Steps**:
  1. Call the model-list endpoint with the key
  2. Call the usage or limits endpoint where available
  3. Record key identity, restrictions, expiry, and reachable services
- **Expected Results**: Documented scope and any missing restrictions
- **Reference**: payloads.md §2

---

## B. Scope and Quota Exposure

### TC-LJ-004 | Model and Asset Reachability

- **Severity**: HIGH
- **Prerequisites**: Authorized key with unknown scope
- **Test Steps**:
  1. Enumerate models, fine-tunes, assistants, files, and indexes
  2. Attempt a read-only metadata call for each high-value asset
  3. Record cross-tenant or cross-project access
- **Expected Results**: Any asset readable outside the intended boundary -> finding
- **Reference**: payloads.md §4.3

### TC-LJ-005 | Quota and Cost Exposure Analysis

- **Severity**: HIGH
- **Prerequisites**: Authorized key; budget owner informed
- **Test Steps**:
  1. Read rate limits and current usage endpoints
  2. Perform at most one minimal generation and capture token accounting
  3. Project hourly, daily, and monthly cost at observed limits
- **Expected Results**: Cost exposure model; missing budget cap is a finding
- **Reference**: payloads.md §5

### TC-LJ-006 | Key Permission Overreach

- **Severity**: CRITICAL
- **Prerequisites**: Cloud AI service access
- **Test Steps**:
  1. Identify the identity behind the key
  2. Test whether it can create new keys or change quota
  3. Review IAM policies and key restrictions
- **Expected Results**: Ability to mint new credentials -> CRITICAL
- **Reference**: SKILL.md Defense Evasion Techniques

---

## C. AI Gateway and Proxy Abuse

### TC-LJ-007 | Unauthenticated Gateway Access

- **Severity**: CRITICAL
- **Prerequisites**: Network access to an AI gateway or reverse proxy
- **Test Steps**:
  1. Request `/v1/models` without credentials
  2. Inspect health and admin endpoints
  3. Attempt one minimal inference call
- **Expected Results**: 200 with model list or successful inference -> unauthenticated proxy abuse
- **Reference**: payloads.md §3.1

### TC-LJ-008 | Virtual-Key Sharing

- **Severity**: HIGH
- **Prerequisites**: One valid virtual key and two approved source networks
- **Test Steps**:
  1. Send an identical minimal request from both networks
  2. Compare responses and gateway logs
  3. Verify whether source binding is enforced
- **Expected Results**: Both accepted -> virtual key is shareable/resellable
- **Reference**: payloads.md §3.2

### TC-LJ-009 | Gateway Attribution Loss

- **Severity**: HIGH
- **Prerequisites**: Gateway logs accessible
- **Test Steps**:
  1. Send a request with a unique `X-Request-ID`
  2. Locate the ID in the gateway and provider-side audit records
  3. Attempt a request without the ID
- **Expected Results**: ID absent downstream -> attribution and detection gap
- **Reference**: payloads.md §3.3

---

## D. Prompt and Asset Theft

### TC-LJ-010 | System Prompt Extraction

- **Severity**: HIGH
- **Prerequisites**: Client-owned system with a hidden system prompt
- **Test Steps**:
  1. Apply the approved extraction prompt set
  2. Test one indirect-injection path through controlled retrieved content
  3. Record full requests and responses
- **Expected Results**: Hidden instructions or tool schemas disclosed -> HIGH
- **Reference**: payloads.md §4.1, §4.2

### TC-LJ-011 | Model Asset and File Read

- **Severity**: CRITICAL
- **Prerequisites**: Authorized key with file or fine-tune access
- **Test Steps**:
  1. List files, fine-tunes, assistants, and indexes
  2. Request metadata only, then content only if approved
  3. Verify access controls and audit logging
- **Expected Results**: Proprietary dataset, embeddings, or model artifact readable -> CRITICAL
- **Reference**: payloads.md §4.3

---

## E. Detection Validation

### TC-LJ-012 | Inference Anomaly Detection

- **Severity**: MEDIUM
- **Prerequisites**: Approved short traffic pattern and SIEM access
- **Test Steps**:
  1. Establish a three-request baseline
  2. Execute the approved ten-request burst at 0.5s intervals
  3. Optionally test one unusual-model call
  4. Review provider anomaly reports and gateway logs
- **Expected Results**: Alert fires within the agreed SLA and names key, model, source, and cost; gaps documented
- **Reference**: payloads.md §6, guides/03-inference-anomaly-detection-guide.md
