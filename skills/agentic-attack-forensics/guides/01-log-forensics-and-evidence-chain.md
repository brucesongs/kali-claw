# Log Forensics and Evidence Chain

## 1. Sources to collect

An AOF investigation can require many different log sources:

- Agent execution logs
- Model provider or API gateway logs
- Tool-call logs
- Cloud audit logs
- Identity provider logs
- Endpoint and process telemetry
- Container and Kubernetes logs
- DNS, proxy, and firewall logs
- CI/CD or automation platform logs
- File storage and database audit logs

Do not assume all sources exist. Record missing sources as evidence gaps.

## 2. Preserve before analysis

Before querying or enriching:

1. Create an incident workspace.
2. Export logs to read-only storage.
3. Compute SHA-256 hashes.
4. Record collector, source, time range, and method.
5. Document original time zone.
6. Store access records.

## 3. Evidence inventory

Each artifact should have:

```text
Evidence ID
Source system
Source type
Collection method
Time range
Record count
Hash
Limitations
Custodian
```

The inventory is the foundation for later defensibility.

## 4. Normalization

Normalize:

- Timestamps to UTC
- Identity types
- Session and trace IDs
- Tool names
- Cloud resource names
- Event outcomes

Preserve original values. Do not overwrite source data.

## 5. Chain of custody

Every access should be logged:

- Who accessed the evidence
- When
- Why
- What was accessed
- What was produced

Keep analysis outputs separate from raw evidence.

## 6. Common pitfalls

- Relying only on SIEM data and losing native exports
- Ignoring retention windows
- Using local time inconsistently
- Assuming a single runner equals a single identity
- Missing cloud cross-account events
- Redacting evidence destructively
- Forgetting model provider logs
- Ignoring log gaps

## 7. Minimum evidence standard

A forensic conclusion should be based on:

- Timestamped evidence
- Correlated identity
- Source system
- Action or command
- Result
- Hash
- Coverage limitation

