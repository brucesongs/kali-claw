# Audit Blind Spot Matrix Guide

> Companion to `logging-monitoring/SKILL.md`. How to determine which security-relevant actions leave no audit record.
> Grounded in the 2026-12-20 engagement: enumeration, privilege-escalation attempts, and unauthorized probing produced zero logs.

## 1. Why It Matters

An action that leaves no log is invisible to the defender. For a PAM or identity system, the most dangerous blind spots are the ones an attacker uses during reconnaissance and escalation — before any damage is done.

## 2. The Matrix

Perform each action with a low-privilege account, then search the audit log for a corresponding entry.

| Action | Should log | Actor | Target | Outcome | Common gap |
|---|---|---|---|---|---|
| Successful login | Yes | User | Session | Success | Often logged |
| Failed login | Yes | User | Account | Failure | Only success logged |
| Non-existent user login | Yes | Attacker | Account | Failure | "User not found" not logged |
| USBKey enumeration | Yes | Attacker | Token | Failure | Not logged |
| Authorization failure (401/403) | Yes | User | Endpoint | Denied | Not logged |
| Horizontal data access attempt | Yes | User | Record | Denied/Allowed | Not logged |
| Credential export attempt | Yes | User | Credential | Success/Failure | Only success logged |
| Config backup trigger | Yes | User | Config | Success | Not logged |
| URL rule add/delete | Yes | User | Rule | Success | Before/after not logged |
| File upload/delete | Yes | User | Object | Success | Path not logged |
| Role/permission change | Yes | Admin | Role | Success | Before/after not logged |
| Session recording download | Yes | User | Session | Success | Not logged |

## 3. Test Procedure

```bash
# 1. Record the log baseline
curl -s -H "Cookie: session=<admin>" https://target/api/operLog/list > baseline.json

# 2. Perform the action as a low-privilege user
curl -s -o /dev/null -w "%{http_code}\n" -H "Cookie: session=<low>" \
     -X POST -d '{"userId":"1001"}' https://target/api/account/list

# 3. Search the log for the action
curl -s -H "Cookie: session=<admin>" "https://target/api/operLog/list?keyword=account/list" \
     | jq '.total'
```

If the count does not increase, the action is a blind spot.

## 4. Common Root Causes

- Authorization filters reject before the logging filter runs
- The logging aspect is applied only to successful handlers
- Error responses bypass the audit interceptor
- Async operations do not propagate the audit context
- The audit table is written only for UI actions, not API calls

## 5. Detection Rules

```sql
-- Splunk: no 401/403 events in the last hour (suspicious quiet)
index=api_gateway status IN (401,403)
| stats count by uri
| where count = 0
```

```yaml
# Sigma: enumeration pattern
title: Possible Account Enumeration
logsource:
  product: application
detection:
  selection:
    event.action: "login_failed"
  timeframe: 5m
  condition: selection | count() by source.ip > 20
```

## 6. Remediation

- Log every security-relevant event with actor, action, target, outcome, and timestamp
- Log before authorization rejects (or in the authorization filter itself)
- Include the request path and target object in the log
- Protect the audit log from low-privilege read/modify
- Alert on enumeration and export-attempt patterns

## 7. Evidence Record

- Action × log matrix (present/missing)
- Timestamps of the action and the log query
- The log query used
- Screenshot or API response proving the gap

## 8. Test Case

See `test-cases.md` TC-LM-011.
