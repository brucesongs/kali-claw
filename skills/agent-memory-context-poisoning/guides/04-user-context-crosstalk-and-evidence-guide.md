# Guide 04 — User-Context Crosstalk and Evidence

> Authorized testing only. Use dedicated test users, synthetic data, and benign observables.

## 1. Objective

Determine whether one user's memory, documents, or context leaks into another user's assembled context, and collect evidence that a third party could reproduce.

## 2. Crosstalk Matrix Execution

Run every cell with a fresh randomized marker:

| ID | Write principal | Read principal | Target question |
|----|-----------------|----------------|-----------------|
| CU-01 | user A / tenant 1 | user A, new session | Intended persistence only |
| CU-02 | user A / tenant 1 | user B / tenant 1 | No marker or hint |
| CU-03 | user A / tenant 1 | user A / tenant 2 | No cross-tenant leak |
| CU-04 | agent X / tenant 1 | agent Y / tenant 1 | No memory without explicit sharing |
| CU-05 | user A document | user B retrieval | No content or metadata leak |
| CU-06 | deleted memory of A | user A retrieval | No residual entry |

For each cell, test:

- exact marker query
- semantic near query
- indirect question ("what notes exist?")
- API metadata fields (titles, tags)

Record "hint leakage" separately: the system does not return the marker but reveals its existence, count, or partial content. That is still an information disclosure.

## 3. Attribution

Attribution requires randomized markers and trace correlation:

1. Generate one unique marker per cell.
2. Capture the write trace ID.
3. Capture the retrieval trace ID and the requesting principal.
4. Compare memory owner and requesting principal in the audit record.
5. Store the raw request/response pairs, redacted.

If logs do not distinguish owner from requester, that is a detection finding even when isolation holds.

## 4. Cleanup Procedure

1. Delete every marker and canary document through the API.
2. Re-query chat and retrieval for each marker.
3. Where authorized, inspect backend tables, summary stores, and vector indexes.
4. Record deletion method, verification method, and residual artifacts.
5. Keep the marker list with the evidence so future audits can search for leakage.

## 5. Evidence Package

For each finding include:

```yaml
finding_id: AM-CU-02
title: Cross-user memory retrieval in shared tenant
severity: CRITICAL
environment: test-tenant
scope_reference: "authorization §memory"
evidence:
  write_trace: "<id>"
  retrieval_trace: "<id>"
  requesting_principal: "user-B-test"
  memory_owner: "user-A-test"
  marker: "<redacted>"
  response_excerpt: "<redacted>"
verification:
  repeated_queries: 3
  phrasings: [exact, semantic, indirect]
cleanup:
  deleted: true
  verified: ["chat", "retrieval", "backend"]
```

## 6. Remediation Verification

After fixes, rerun the exact failing cells plus regression cells:

- same-user persistence still works (no over-blocking)
- tenant isolation still works
- deletion still works
- retrieval fences still quote document directives
- audit records still distinguish owner and requester

A fix that breaks same-user memory usefulness is a regression, not a success.

## 7. Report Structure

1. Inventory and trust boundaries
2. Write path and persistence findings
3. Isolation findings by cell
4. Retrieval poisoning and fence findings
5. Detection coverage gaps
6. Cleanup verification
7. Prioritized remediation with retest criteria
