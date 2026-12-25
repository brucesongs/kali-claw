# Response and Evidence Collection

> Companion to `agentic-offensive-framework-detection/SKILL.md`. Follow incident-response policy and legal guidance. Do not access third-party systems.

## 1. Initial triage questions

1. Is the activity in the monitored environment?
2. Is there an authorization record, ticket, or approved test window?
3. Which identity, runner, pod, process, and cloud principal are involved?
4. What tools and cloud APIs were called?
5. What is the time span?
6. Were credentials, source code, or customer data exposed?
7. Is the activity still running?

## 2. Safe preservation before containment

If the activity is active and the environment is not being damaged, preserve volatile evidence first:

- Process list and parent relationships
- Container image and configuration
- Environment variable names with values redacted as needed
- Model gateway and tool-call logs
- Cloud audit events
- DNS or proxy logs
- Repository and CI/CD activity
- Memory, if policy allows

If the activity is destructive, prioritize containment, then preserve what remains.

## 3. Evidence bundle

Collect:

| Source | Evidence |
|---|---|
| Model gateway | Request IDs, trace IDs, model, token counts, outcomes |
| Agent runtime | Tool calls, input summaries, approval decisions |
| EDR/process | Process tree, command line, hashes, parent |
| Container runtime | Image, entrypoint, mounts, capabilities, pod UID |
| Cloud audit | Principal, API, source IP, error, resource |
| DNS/proxy | Model endpoints and external destinations |
| Source control | Commits, branches, tokens, webhooks |
| CI/CD | Run IDs, runner IDs, repository, permissions |
| Identity provider | Sign-ins, token issuance, MFA result |

## 4. Hashing and custody

```bash
mkdir -p evidence/logs
cp *.jsonl evidence/logs/
find evidence -type f -print0 |
  xargs -0 shasum -a 256 > evidence/SHA256SUMS
```

For each artifact record:

- Source system and collector
- Collection time and timezone
- File path and hash
- Copy operator
- Access restrictions
- Verification time

## 5. Timeline construction

Build one row per event:

| Field | Example |
|---|---|
| Time | `2026-12-25T10:14:02Z` |
| Actor | service principal, user, runner |
| Action | model call, tool call, cloud API, process execution |
| Target | model, tool, cloud resource, repository |
| Outcome | success, denied, unknown |
| Evidence ref | file, line, event ID |
| Confidence | observed, inferred, unknown |

Separate observed facts from analyst inference. Do not treat a framework name in a user-agent string as proof of compromise.

## 6. Containment options

Use the least disruptive action that stops the behavior:

- Stop the agent or tool runner
- Terminate suspicious pod or CI job
- Revoke the affected token or session
- Suspend the service principal
- Remove unusual egress permission
- Disable the repository integration or webhook
- Block the external model endpoint
- Restrict cloud permissions

Record every action and its timestamp.

## 7. Scoping

After containment:

1. Find all activity by the same identity or runner
2. Search for the same trace, session, image, or repository
3. Identify token or credential reuse
4. Check source-control changes
5. Check cloud role or policy changes
6. Review model and tool logs for data exposure
7. Validate whether reporting or exfiltration occurred
8. Confirm whether telemetry gaps prevented detection

## 8. Eradication and recovery

- Rotate exposed credentials
- Remove unauthorized integrations
- Restore least-privilege permissions
- Rebuild the runner from a known-good image
- Remove unauthorized code or configuration
- Validate the control change
- Re-run detection tests

## 9. Report structure

1. Executive summary
2. Scope and authorization
3. Detection timeline
4. Evidence inventory
5. Impact assessment
6. Containment and eradication
7. Root-cause analysis
8. Detection coverage and gaps
9. Recommendations
10. Appendices

## 10. Post-incident detection improvement

For every incident, record:

- Which alert fired first
- Which rule was late or missing
- Which fields were absent
- Which false-positive control delayed triage
- Which correlation key was most valuable
- What new rule or telemetry is required
