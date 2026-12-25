# Role-Differential Testing Guide

> Companion to `web-access-control/SKILL.md`. Addresses the most common false-positive source in authorization testing: testing with a single account, or testing with empty parameters.
> Grounded in the 2026-12-20 engagement: 29 endpoints × 2 accounts, 67 false positives eliminated, 45 confirmed findings.

## 1. Why Single-Account Testing Fails

Most authorization bugs are **relative**: the same request is legitimate for one account and illegal for another. Testing with one account gives you no baseline, so you cannot distinguish:

- "endpoint is unprotected" from "endpoint is protected for this role"
- "parameter validation failed" from "authorization failed"
- "resource does not exist" from "resource exists but you cannot see it"

A second account turns a guess into a comparison.

## 2. The Dual-Account Matrix

### 2.1 Account Selection

| Account | Role | Purpose |
|---|---|---|
| **A (high)** | Administrator / highest privilege | Baseline: what the endpoint returns when fully authorized |
| **B (low)** | Operator / least privilege | Probe: what the endpoint returns with reduced rights |

Minimum: two accounts with **different** role assignments. Ideally a third (unauthenticated) baseline.

### 2.2 Endpoint Inventory

Build the matrix from the full path list, not a prefix subset. For each endpoint record:

- Method (GET / POST / PUT / DELETE / PATCH)
- Required parameters (from frontend JS, docs, or captured traffic)
- Side effects (read / write / delete / export)
- Expected role (from menu permissions, role configuration, or documentation)

### 2.3 Request-Pair Generation

For every endpoint, generate three requests:

1. **A-valid** — account A with valid parameters → baseline
2. **B-valid** — account B with valid parameters → the real test
3. **B-empty** — account B with empty/missing parameters → only a *suspicion marker*, never a verdict

```bash
# Example: capture A-valid and B-valid, then diff
curl -s -H "Cookie: session=A" -H "Content-Type: application/json" \
     -d '{"userId":"1001"}' https://target/api/account/list > a_valid.json
curl -s -H "Cookie: session=B" -H "Content-Type: application/json" \
     -d '{"userId":"1001"}' https://target/api/account/list > b_valid.json
diff <(jq -S . a_valid.json) <(jq -S . b_valid.json)
```

### 2.4 Comparison Dimensions

Do not compare only status codes. Compare:

| Dimension | What to compare | Why |
|---|---|---|
| Status code | 200 / 403 / 400 / 500 | First signal, not the verdict |
| Field set | Which keys are present | Vertical escalation often adds fields |
| Data volume | Number of records | Horizontal escalation often returns more rows |
| Data scope | Which IDs/names appear | The clearest IDOR signal |
| Side effect | Did anything change? | The only definitive proof for write endpoints |

## 3. The Valid-Parameter Rule

**Empty-parameter probing is a suspicion marker, not a verdict.**

Why: many frameworks run parameter validation before authorization. An empty-parameter request fails validation and returns a business error (400 / custom code), which looks like "no authorization" but is actually "no valid input".

### 3.1 Correct Procedure

```
1. B-empty request        → mark suspicious (never report)
2. B-valid request        → the actual test
3. Compare with A-valid   → difference = candidate finding
4. Check side effects     → confirmed only if state changed or data leaked
```

### 3.2 Decision Matrix

| Request | Status | Side effect | Verdict |
|---|---|---|---|
| B-valid | 403 | none | Protected — **false positive** |
| B-valid | 200 + same data as A | none | No boundary — investigate data scope |
| B-valid | 200 + more data than authorized | none | **Horizontal escalation** |
| B-valid | 200 + admin-only fields | none | **Vertical escalation** |
| B-valid | 200 | state changed | **Confirmed write authorization bypass** |
| B-empty | 400 / business error | none | Validation order — **not a finding** |

## 4. Data-Scope Comparison

The strongest authorization signal is **count and identity mismatch**.

- Account B is authorized for 4 accounts; the response returns 29 → horizontal escalation (horizontal escalation pattern).
- Account B is authorized for 3 assets; the response returns 28 → horizontal escalation.
- Account B can read the full privileged-account-to-target mapping that only administrators should see → vertical escalation (vertical escalation pattern).

```bash
# Count-based comparison
jq '.total' a_valid.json b_valid.json
# Identity-based comparison
jq -r '.data[].id' a_valid.json | sort > a_ids.txt
jq -r '.data[].id' b_valid.json | sort > b_ids.txt
comm -13 a_ids.txt b_ids.txt   # IDs visible to B but not A → investigate
```

## 5. Side-Effect Verification

Read endpoints can be compared by response. Write/delete endpoints require **safe** side-effect verification:

- **DELETE**: use a non-existent ID; a 200/204 with "success" indicates missing authorization, a 404 with "not found" indicates the check ran.
- **POST/PUT**: create a self-owned object first, then have account B modify/delete it; clean up afterward.
- **Export**: check whether B can export data it cannot read in the UI; do not bulk-download real user data.
- **Config backup**: trigger only in test environments; verify the backup object is created and whether B can read it.

Never leave persistent changes. Document every state change in the evidence record.

## 6. Automation

### 6.1 Autorize (Burp)

Configure two sessions (A and B), enable "Detect authorization bypasses", and replay the endpoint inventory. Autorize compares status codes and response lengths; treat its output as **candidates**, then apply §3.2.

### 6.2 Custom Diff Script

```python
#!/usr/bin/env python3
"""Role-differential diff: compare A-valid vs B-valid responses."""
import json, sys

def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)

def compare(a_path, b_path):
    a, b = load(a_path), load(b_path)
    print(f"A status={a.get('code')} B status={b.get('code')}")
    if isinstance(a.get("data"), list) and isinstance(b.get("data"), list):
        a_ids = {x.get("id") for x in a["data"]}
        b_ids = {x.get("id") for x in b["data"]}
        extra = b_ids - a_ids
        print(f"A count={len(a_ids)} B count={len(b_ids)}")
        if extra:
            print(f"[!] B sees {len(extra)} records A does not: {list(extra)[:10]}")
    # Field-set comparison
    if a.get("data") and b.get("data"):
        fa = set(a["data"][0]) if isinstance(a["data"], list) else set(a["data"])
        fb = set(b["data"][0]) if isinstance(b["data"], list) else set(b["data"])
        if fb - fa:
            print(f"[!] B sees extra fields: {fb - fa}")

if __name__ == "__main__":
    compare(sys.argv[1], sys.argv[2])
```

## 7. Evidence Record

For every confirmed finding, retain:

- Raw request/response for A-valid and B-valid
- Account labels and role definitions
- Diff output (status, fields, counts, IDs)
- Side-effect proof (before/after state, timestamps)
- The endpoint inventory row (method, parameters, expected role)

## 8. Common Pitfalls

| Pitfall | Consequence | Fix |
|---|---|---|
| Testing only with admin account | No baseline, false confidence | Always use two roles |
| Reporting empty-parameter results | False positives (67 in one engagement) | Require valid-parameter retest |
| Comparing only status codes | Misses field/data-scope escalation | Compare fields, counts, IDs |
| Ignoring side effects | Write-endpoint bypasses missed | Safe side-effect verification |
| Building the endpoint list from a prefix whitelist | Misses whole namespaces | Full-string extraction (see recon-osint) |

## 9. Test Cases

See `test-cases.md` TC-C014 through TC-C018:

- TC-C014 — Dual-account matrix build
- TC-C015 — Valid-parameter retest (empty vs valid)
- TC-C016 — Data-scope count/identity diff
- TC-C017 — Side-effect verification for write endpoints
- TC-C018 — Field-set vertical escalation detection
