# API Auth Signing Bypass — Test Cases

> Companion to `SKILL.md`. Structured test cases for signature scheme identification, bypass, replay, and automation.
> All tests are for authorized assessments only.

## Test Case Format

```
TC-SB-XXX | [Category] Test Name
Severity: CRITICAL / HIGH / MEDIUM / LOW
Prerequisites: Conditions that must be met
Test Steps: Specific operations
Expected Results: Observable behavior when vulnerable
Reference: Corresponding guide or payloads section
```

## Index

- [A. Scheme Identification](#a-scheme-identification)
- [B. Signature Bypass](#b-signature-bypass)
- [C. Replay & Anti-Replay](#c-replay--anti-replay)
- [D. Automation](#d-automation)

---

## A. Scheme Identification

### TC-SB-001 | Capture and Map Auth Fields

- **Severity**: MEDIUM
- **Prerequisites**: Access to a legitimate client (browser/app) or captured traffic
- **Test Steps**:
  1. Capture one successful request
  2. Record every auth-related header and body field
  3. Build the field table (appKey, timestamp, nonce, sign, token, kid, alg)
- **Expected Results**: Complete field map; token lifetime noted
- **Reference**: guides/01-signature-scheme-identification-guide.md §1

### TC-SB-002 | Reverse the Scheme from the Frontend Bundle

- **Severity**: MEDIUM
- **Prerequisites**: Frontend JS accessible
- **Test Steps**:
  1. Extract JS chunks
  2. Search for md5/sha/HmacSHA/RSA/JSEncrypt/sign
  3. Locate the axios/fetch interceptor that adds headers
  4. Reconstruct the canonical string
- **Expected Results**: Algorithm and canonicalization identified
- **Reference**: guides/01-signature-scheme-identification-guide.md §2

### TC-SB-003 | Differential Signed-Field Map

- **Severity**: MEDIUM
- **Prerequisites**: Known-good request; ability to resend with one field changed
- **Test Steps**:
  1. Change `timestamp` by +1s; record status
  2. Change `nonce`; record status
  3. Change one body field; record status
  4. Reorder body keys; record status
- **Expected Results**: Signed-field map; identifies which fields affect the signature
- **Reference**: guides/01-signature-scheme-identification-guide.md §3

---

## B. Signature Bypass

### TC-SB-004 | Missing / Empty Signature

- **Severity**: CRITICAL
- **Prerequisites**: Signed endpoint identified
- **Test Steps**:
  1. Send request without `sign`
  2. Send with empty `sign`
  3. Send with `sign: null`
- **Expected Results**: 200/business success on any variant -> signature not enforced
- **Reference**: guides/02-signature-bypass-matrix-guide.md §2

### TC-SB-005 | Algorithm Downgrade

- **Severity**: HIGH
- **Prerequisites**: Endpoint advertises an algorithm
- **Test Steps**:
  1. Send `alg: none`
  2. Send `alg: HS256` on an RSA endpoint
  3. Send a truncated signature
- **Expected Results**: 200 -> algorithm downgrade accepted
- **Reference**: guides/02-signature-bypass-matrix-guide.md §3

### TC-SB-006 | Signature Reuse Across Endpoints

- **Severity**: HIGH
- **Prerequisites**: Valid signature for one endpoint
- **Test Steps**:
  1. Replay the same signature on a different path
  2. Replay on a different method
- **Expected Results**: 200 -> signature not bound to the request
- **Reference**: guides/02-signature-bypass-matrix-guide.md §4

### TC-SB-007 | Duplicate Parameter / Canonicalization Bypass

- **Severity**: HIGH
- **Prerequisites**: Signature covers a parameter set
- **Test Steps**:
  1. Send duplicate parameters in query and body
  2. Try case, URL encoding, whitespace, unicode, array variations
- **Expected Results**: Server reads a different value than the one signed -> bypass
- **Reference**: guides/02-signature-bypass-matrix-guide.md §6

---

## C. Replay & Anti-Replay

### TC-SB-008 | Exact Replay

- **Severity**: HIGH
- **Prerequisites**: Captured valid request
- **Test Steps**:
  1. Replay the exact request twice
  2. Record status for each attempt
- **Expected Results**: Both 200 -> nonce not enforced
- **Reference**: guides/02-signature-bypass-matrix-guide.md §4

### TC-SB-009 | Timestamp Window Measurement

- **Severity**: HIGH
- **Prerequisites**: Ability to sign with a custom timestamp
- **Test Steps**:
  1. Test skew -86400, -3600, -300, -60, 0, +60, +300, +3600, +86400
  2. Record accepted range
- **Expected Results**: Window > 5 min -> finding; > 1h -> high severity
- **Reference**: guides/02-signature-bypass-matrix-guide.md §5

### TC-SB-010 | Token Binding

- **Severity**: MEDIUM
- **Prerequisites**: Two valid sessions
- **Test Steps**:
  1. Sign a request with session A's token
  2. Send it with session B's token
- **Expected Results**: 200 -> signature not bound to the session
- **Reference**: guides/02-signature-bypass-matrix-guide.md §4

---

## D. Automation

### TC-SB-011 | Token Lifetime Measurement

- **Severity**: MEDIUM
- **Prerequisites**: Valid credentials
- **Test Steps**:
  1. Login and capture token
  2. Poll `/api/me` every second until 401
  3. Record observed lifetime vs advertised lifetime
- **Expected Results**: Observed lifetime documented; refresh threshold set accordingly
- **Reference**: guides/03-short-lived-token-automation-guide.md §4

### TC-SB-012 | Signed Harness Coverage

- **Severity**: MEDIUM
- **Prerequisites**: Signing client validated; path list available
- **Test Steps**:
  1. Run the harness across the path list
  2. Verify every request is signed and accepted
  3. Compare with scanner results (which returned 401)
- **Expected Results**: Coverage achieved where scanners failed; evidence persisted
- **Reference**: guides/03-short-lived-token-automation-guide.md §3

---

## Summary Severity Matrix

| Category | Cases | CRITICAL | HIGH | MEDIUM | LOW |
|---|---|---|---|---|---|
| A. Scheme Identification | 3 | 0 | 0 | 3 | 0 |
| B. Signature Bypass | 4 | 1 | 3 | 0 | 0 |
| C. Replay & Anti-Replay | 3 | 0 | 2 | 1 | 0 |
| D. Automation | 2 | 0 | 0 | 2 | 0 |
| **Total** | **12** | **1** | **5** | **6** | **0** |
