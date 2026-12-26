# Attack Chain Reconstruction

## 1. Start from evidence, not assumptions

An attack chain is a reconstruction, not a story. Every step should link to evidence. If there is no direct evidence, label the step as inference or gap.

## 2. Common chain phases

1. Initial access
2. Identity or credential abuse
3. Permission probing
4. Agent or model invocation
5. Tool selection
6. Failed attempts
7. Successful tool calls
8. Data or cloud access
9. Defense impairment
10. Collection
11. Exfiltration
12. Cleanup

Not every incident contains every phase.

## 3. Build the master timeline

Use one table:

```text
Time | Source | Identity | Action | Result | Evidence ID | Confidence
```

Sort by time, but preserve source and confidence.

## 4. Rebuild permission probing

Look for:

- Role and policy enumeration
- Permission simulation
- Resource discovery
- Authorization failures
- Alternate API paths after denials

These events often occur before impactful actions.

## 5. Rebuild tool-call behavior

Track:

- Tool name
- Tool input summary
- Target
- Effective permission
- Result
- Error
- Approval
- Duration

Use this to distinguish discovery from exploitation or collection.

## 6. Rebuild model behavior

Correlate:

- Request time
- Model provider
- Model name
- Request count
- Token usage
- Cost
- Errors
- Session and trace IDs

Model provider logs can establish volume and timing but may not contain full prompts or outputs.

## 7. Identify impact

Look for:

- Data reads
- Data writes
- Permission changes
- Security tool changes
- Resource creation
- Network egress
- Artifact generation
- Report or package creation

## 8. Identify cleanup and evasion

Search for:

- Log deletion
- Audit setting changes
- Security tool disabling
- File removal
- Token revocation or rotation
- Runner deletion
- Container teardown

## 9. Map to ATT&CK v19

Only map confirmed techniques. Useful mappings include:

| Behavior | ATT&CK v19 |
|---|---|
| Valid account use | T1078 |
| Cloud service discovery | T1526 |
| Token theft or abuse | T1528 |
| Command execution | T1059 |
| Defense impairment | T1562 |
| Automated collection | T1119 |

## 10. Final report

Separate:

- Facts
- Inferences
Gaps

The report should state what is known, what is likely, what is unknown, and what actions are recommended.
