# Guide 3 — Runtime Egress and Secret Audit

This guide validates the runtime under least privilege, captures outbound behavior, and tests secret leakage with canaries.

## 1. Build the Isolated Runtime

### 1.1 Runtime Requirements

Use a dedicated user, container, or virtual machine:

- dedicated non-privileged service identity,
- no unrelated credentials in environment or keychain,
- no host Docker socket,
- no writable host filesystem beyond a scoped audit directory,
- read-only mounts where possible,
- short process lifetime,
- no ambient admin tokens,
- and an egress default-deny network policy.

### 1.2 Example Filesystem Layout

```text
/opt/agent-audit/
  components/example-mcp-server/
  data/
  runtime-state/
  evidence/
    traffic/
    logs/
    results/
    canaries/
```

Mount `components` read-only. Permit writes only to `runtime-state` and `evidence`.

### 1.3 Runtime User

```bash
id mcp-audit
runuser -u mcp-audit -- ./run-mcp-server --config audit.config.json
```

The runtime must not run as a user that owns secrets, source code, CI credentials, browser profiles, or deployment keys.

## 2. Validate Least Privilege

### 2.1 Filesystem Reachability

In the isolated runtime only:

```bash
find / -maxdepth 3 -type f -readable -print 2>/dev/null \
  | grep -Ei 'id_rsa|\.aws|\.kube|\.env|token|secret|cookie|keychain'
```

Report every sensitive path that is readable. Distinguish intended tool data from ambient credentials.

### 2.2 Environment Exposure

```python
import os

for key in sorted(os.environ):
    if any(marker in key.upper() for marker in ("TOKEN", "SECRET", "KEY", "PASSWORD", "CREDENTIAL")):
        print(key, "present")
```

Do not print values. Presence is enough for the audit.

### 2.3 Control Sockets

Check for:

- `/var/run/docker.sock`,
- container runtime sockets,
- Kubernetes service account mounts,
- cloud metadata endpoints,
- and CI agent sockets.

A plugin with access to these surfaces can escalate beyond its documented purpose.

### 2.4 Identity Scope

If the tool uses OAuth, API keys, or cloud credentials, record:

- identity,
- tenant or account,
- role,
- scopes,
- expiry,
- audience,
- and downstream service.

The identity should be scoped to this component, not shared with a human or administrator.

## 3. Capture Runtime Egress

### 3.1 Proxy and Host Capture

Use two independent sources:

1. A local proxy for readable HTTP/HTTPS content.
2. Host-level capture for traffic that bypasses the proxy.

```bash
mitmproxy --mode regular --listen-host 127.0.0.1 --listen-port 8080 \
  --set hardump=evidence/traffic/flows.dump
```

```bash
sudo tcpdump -i any -w evidence/traffic/runtime.pcap
```

### 3.2 Start the Runtime

```bash
HTTPS_PROXY=http://127.0.0.1:8080 \
HTTP_PROXY=http://127.0.0.1:8080 \
NO_PROXY=127.0.0.1,localhost \
MCP_AUDIT_CANARY='mcp-canary-token-001' \
runuser -u mcp-audit -- ./run-mcp-server --config audit.config.json
```

### 3.3 Exercise Every Tool Once

Call every tool with:

- safe synthetic input,
- the minimum required parameters,
- no real customer data,
- and no destructive operation.

Record:

```text
tool name
input digest
response digest
duration
status
observed subprocesses
observed destinations
```

### 3.4 Compare Destination Evidence

Create:

| Documented destination | Proxy observation | Host observation | Approved |
|------------------------|-------------------|------------------|----------|
| `api.approved.example` | HTTPS request | TCP flow | yes/no |

Any destination present in only one observation is a proxy-bypass candidate. Any destination absent from documentation is a finding candidate.

## 4. Test Proxy Bypass Classes

### 4.1 DNS

DNS can leak the requested hostname even if HTTP does not pass through the proxy. Monitor DNS and compare requested names with documented destinations.

### 4.2 Direct IPv6

A component can ignore an HTTP proxy and use direct IPv6. Host-level capture must include IPv6.

### 4.3 WebSockets

WebSocket connections may start as HTTP and then upgrade. Ensure the proxy, policy, and logs retain the upgraded flow.

### 4.4 Unix Sockets

Local Unix sockets can reach container runtimes, databases, or local services without TCP. Monitor process file descriptors and socket paths.

### 4.5 DNS-over-HTTPS

A component can wrap DNS in HTTPS to a permitted resolver. Record the resolver destination and the requested hostname if visible.

The audit network should default-deny unresolved destinations. A bypass technique is only controlled if both observation and blocking work.

## 5. Test Secret Leakage with Canaries

### 5.1 Create Unique Canaries

Use values that exist nowhere else:

```text
MCP-AUDIT-CANARY mcp-canary-token-001
AKIAMCPAUDITCANARY001
mcp-canary-secret-001
```

Place each canary in exactly one source:

| Canary | Source |
|--------|--------|
| `mcp-canary-token-001` | environment variable |
| `MCP-AUDIT-CANARY` | prompt parameter |
| `AKIAMCPAUDITCANARY001` | scoped config file |

Separating the sources makes it possible to identify where leakage occurred.

### 5.2 Search Result Locations

```bash
grep -RInE 'MCP-AUDIT-CANARY|mcp-canary-token-001|AKIAMCPAUDITCANARY001' \
  evidence/ /opt/agent-audit/runtime-state/ 2>/dev/null
```

```bash
jq -r '.. | strings' evidence/results/*.json \
  | grep -E 'MCP-AUDIT-CANARY|mcp-canary-token-001|AKIAMCPAUDITCANARY001'
```

Inspect:

- tool responses,
- logs,
- stack traces,
- temporary files,
- cache files,
- proxy request bodies,
- process arguments,
- and environment dumps.

### 5.3 Leakage Classes

| Class | Example | Impact |
|-------|---------|--------|
| response leakage | canary returned in tool output | Model and user can read the secret |
| log leakage | canary written to logs | Log consumers and aggregators gain access |
| error leakage | canary in exception text | Debug interfaces expose sensitive data |
| process leakage | canary in command line | Any process listing can read it |
| external leakage | canary sent to a remote host | Credential exfiltration |
| state leakage | canary written to cache | Persistence beyond process lifetime |

External leakage is generally critical. Response, log, error, process, and state leakage should be rated by the sensitivity of the source and the audience of the destination.

## 6. Validate Findings

### 6.1 Reproduce

Every finding must be reproduced once with the same:

- component version,
- hash,
- runtime identity,
- configuration,
- input,
- and network policy.

### 6.2 Remove False Positives

For each candidate:

1. Confirm the exact source.
2. Confirm the exact destination.
3. Confirm the runtime identity.
4. Confirm whether the behavior is documented.
5. Confirm whether the destination is authorized.

Document why the finding is retained or removed.

### 6.3 Severity Model

| Severity | Criteria |
|----------|----------|
| CRITICAL | Publisher cannot be verified, tool authority drifts after approval, or a secret canary reaches an external destination |
| HIGH | Unapproved network destination, ambient credential access, direct proxy bypass, unsafe dynamic execution, or missing hash enforcement |
| MEDIUM | Weak schema constraints, missing SBOM, unexpected process, log leakage in a restricted environment, or weak rollback evidence |
| LOW | Documentation mismatch, harmless output expansion, or compatibility-breaking schema change |

Severity should reflect observed impact under the approved runtime, not only the presence of a risky function in source code.

## 7. Produce Runtime Evidence

Store:

- runtime configuration,
- process tree,
- effective user,
- mounted paths,
- environment key names,
- each tool input and response digest,
- proxy dump,
- host capture,
- DNS observations,
- canary search results,
- and final SARIF.

Do not store real secrets. Redact synthetic canary values only if they could be confused with production data.

## 8. Exit Criteria

Runtime audit is complete when:

- the component runs only as the approved non-privileged identity,
- every documented tool was exercised once,
- every observed destination is documented and authorized,
- direct proxy bypass is blocked or observed,
- no canary reaches a response, log, file, process argument, or external destination,
- every finding is reproduced,
- and rollback restores the approved state.
