# Authorization-Order False Positive Guide

> Companion to `verification-loop/SKILL.md`. Addresses the single most expensive false-positive pattern in Web authorization testing: **authorization checks that run after parameter validation**.
> Grounded in the 2026-12-20 engagement: 67 "unauthenticated endpoint" candidates eliminated, root cause: authorization check after parameter validation.

## 1. The Pattern

Most Web frameworks run a filter chain similar to:

```
Request → routing → parameter binding/validation → handler → authorization → business logic
```

When a request arrives with **empty or invalid parameters**, validation fails *before* authorization runs. The framework returns a business error (400, 500, or a custom `StatusCode`), not 403. A scanner or a careless tester sees "not 403" and records "unauthenticated endpoint".

The endpoint may be perfectly protected. The response is about **input validity**, not **authorization**.

## 2. Why It Produces False Positives

| Signal | Looks like | Actually means |
|---|---|---|
| 400 Bad Request on empty body | "No auth check" | Parameter validation failed first |
| 500 System Error on malformed type | "Unhandled endpoint" | Type conversion failed before auth |
| Custom `StatusCode: 102 Invalid Token` | "Invalid token accepted" | Auth ran and rejected the token (protected) |
| 200 with SPA HTML on `/actuator` | "Config leaked" | SPA fallback route, not the actuator |
| 200 with generic error JSON | "Unprotected" | Global exception handler, auth may still run |

## 3. The Correct Verification Procedure

### 3.1 Establish a Baseline

Send a **fully valid** request with a low-privilege account:

- All required parameters present and type-correct
- Valid session/token
- Target object within the account's authorized scope

Record: status, body, field set, record count, side effects.

### 3.2 Send the Probe

Send the same endpoint with **empty or missing parameters**, same account. Record the response. This is only a **suspicion marker**.

### 3.3 Send the Invalid-Parameter Variant

Send type-confused parameters (object instead of string, array instead of scalar, negative ID). This distinguishes "validation error" from "authorization error".

### 3.4 Compare

| Probe | Status | Interpretation |
|---|---|---|
| Valid parameters | 403 | Protected — false positive |
| Valid parameters | 200 + in-scope data | Normal — not a finding |
| Valid parameters | 200 + out-of-scope data | Candidate authorization bypass |
| Valid parameters | 200 + side effect | Candidate write bypass |
| Empty parameters | 400 / business error | Validation order — **not a finding** |
| Invalid type | 400 / 500 | Validation order — **not a finding** |

### 3.5 Confirm Side Effects

For write/delete endpoints, a 200 is not enough. Verify the object state before and after the request, using a self-owned test object. Clean up afterward.

## 4. Decision Matrix

```
                 ┌─────────────────────────────────────────────┐
                 │ Empty-parameter request → non-403 response  │
                 └─────────────────────────────────────────────┘
                                   │
                 ┌─────────────────┴─────────────────┐
                 │                                   │
        Valid-parameter request              No valid request possible
                 │                                   │
        ┌────────┴────────┐                  └──────────────┐
        │                 │                          │
      403/401         200/other                 Cannot conclude;
        │                 │                   mark "inconclusive",
   FALSE POSITIVE         │                   never report
                          │
              ┌───────────┴───────────┐
              │                       │
       Data within scope        Data/state outside scope
              │                       │
          NOT A FINDING        CANDIDATE FINDING
                                      │
                            Confirm side effect + evidence
                                      │
                                 REPORT
```

## 5. Detecting the Pattern in the Target

Before trusting any "unauthenticated" result, check whether the target exhibits the validation-before-auth order:

1. **Response differentiation**: send empty vs valid vs invalid; if all three return the same business error, the endpoint is probably validating before authorizing.
2. **Error message content**: "参数错误" / "Invalid Parameter" / "System Error" indicates validation; "无权操作" / "Invalid Token" / "Permission Denied" indicates authorization.
3. **Filter chain**: if the framework is known (Spring Boot, RuoYi, etc.), inspect the filter order; authorization filters often run after argument resolvers.
4. **HTTP status semantics**: 400 = client input problem; 401/403 = authorization problem. A 400 is never proof of missing authorization.

## 6. Statistical Disclosure

Report the false-positive count in the final report. In the 2026-12-20 engagement:

- 67 "unauthenticated endpoint" candidates
- 0 confirmed after valid-parameter retest
- Root cause: authorization after parameter validation

Disclosing this number is a credibility signal, not a weakness. It shows the verification loop worked.

## 7. Automation Sketch

```python
#!/usr/bin/env python3
"""Auth-order triage: classify a candidate endpoint as protected / candidate / inconclusive."""
import requests

def triage(url, session_low, valid_payload, empty_payload, invalid_payload):
    def call(payload):
        r = session_low.post(url, json=payload, timeout=10)
        return r.status_code, r.text[:500]

    valid = call(valid_payload)
    empty = call(empty_payload)
    invalid = call(invalid_payload)

    if valid[0] in (401, 403):
        return "FALSE_POSITIVE", valid
    if empty[0] == invalid[0] == valid[0] == 400:
        return "INCONCLUSIVE_VALIDATION_ORDER", (valid, empty, invalid)
    if valid[0] == 200:
        return "CANDIDATE", valid
    return "REVIEW", (valid, empty, invalid)
```

## 8. Common Pitfalls

| Pitfall | Fix |
|---|---|
| Reporting the empty-parameter response | Require a valid-parameter request |
| Treating 400 as "no auth" | 400 = input problem, not authorization |
| Treating 200 SPA HTML as a leaked endpoint | Inspect the response body |
| Skipping side-effect checks | Verify object state for write endpoints |
| Trusting scanner "unauthenticated" tags | Re-run with valid parameters |

## 9. Test Cases

See `test-cases.md`:

- TC-VL-009 — Authorization-order triage (empty vs valid vs invalid)
- TC-VL-010 — False-positive disclosure and statistics
