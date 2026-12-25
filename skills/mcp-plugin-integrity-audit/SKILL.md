---
name: mcp-plugin-integrity-audit
description: "Authorized integrity auditing for MCP servers, agent skills, and plugins — covers tool schema review, tool-definition drift, hash pinning, package provenance, least privilege, network egress, secret leakage, SARIF reporting, static review, and runtime proxy evidence."
origin: kali-claw
version: "0.2.0.2"
compatibility:
  - openclaw
  - claude-code
  - cursor
  - windsurf
allowed-tools:
  - Bash
  - Read
  - Write
  - Edit
  - WebSearch
  - WebFetch
metadata:
  domain: agent-security
  category: mcp-supply-chain-integrity
  tool_count: 10
  guide_count: 3
  mitre: "T1195-Supply Chain Compromise, T1195.002-Compromise Software Supply Chain, T1078-Valid Accounts"
  owasp: "ASI02-Tool Misuse and Exploitation, ASI04-Agentic Supply Chain Vulnerabilities"
  last_reviewed: "2026-12-25"
  keywords:
    - MCP
    - plugin integrity
    - agent skill
    - tool schema
    - tool drift
    - hash pinning
    - provenance
    - least privilege
    - network egress
    - secret leakage
    - SARIF
    - runtime proxy
---

# Skill: MCP Plugin Integrity Audit

> **Supplementary Files**:
> - `payloads.md` — Manifest snapshot, drift probe, egress probe, secret scan, SARIF output, and audit script templates
> - `test-cases.md` — Structured audit cases (TC-MPI-001 – TC-MPI-015)
> - `guides/01-manifest-and-schema-review-guide.md` — Inventory MCP servers, skills, plugins, tool schemas, capabilities, and execution surfaces
> - `guides/02-static-integrity-and-drift-guide.md` — Establish immutable baselines, pin hashes, review package provenance, and detect tool-definition drift
> - `guides/03-runtime-egress-and-secret-audit-guide.md` — Use a controlled proxy and host monitoring to prove least privilege, network egress, and secret leakage

## Summary

MCP Plugin Integrity Audit is a defensive, authorization-first audit workflow for Model Context Protocol servers, agent skills, and plugin packages. It answers four questions with evidence: **what changed**, **who published it**, **what it can reach**, and **what it may expose**.

**Tools**: Python 3.11+, JSON Schema validation, jq, semgrep, syft, grype, cosign, mitmproxy, tcpdump, osquery, grep, SARIF SDK

**Domain**: agent-security

**MITRE ATT&CK**: T1195-Supply Chain Compromise, T1195.002-Compromise Software Supply Chain, T1078-Valid Accounts

**OWASP Agentic Top 10 2026**: ASI02-Tool Misuse and Exploitation; ASI04-Agentic Supply Chain Vulnerabilities

## Description

Agents are not standalone applications. They are composition systems. A single prompt can pass through an MCP server, several agent skills, a plugin package, and one or more subprocesses before it touches a customer system. Each transition is a trust boundary, and each descriptor is an executable contract.

This skill audits that contract chain under written authorization. It does not teach users how to subvert third-party MCP servers. It teaches auditors how to:

1. Inventory every MCP server, skill, plugin, package, transport, subprocess, and external endpoint.
2. Review tool schemas for over-broad parameters, missing enums, unrestricted paths, and unsafe command construction.
3. Establish a cryptographic baseline for manifests, package lockfiles, tool descriptors, and executable code.
4. Verify package provenance and publisher identity before allowing a plugin into an agent runtime.
5. Measure tool-definition drift between the approved baseline and the current runtime.
6. Test least privilege in the runtime, not only in documentation.
7. Capture network egress and secret leakage with a controlled proxy and host-level evidence.
8. Produce repeatable SARIF findings, severity decisions, remediation notes, and rollback criteria.

The audit is designed for enterprises, labs, CTF practice, and red-team tool review. It distinguishes **defect** from **intended capability**: an unrestricted shell tool may be an intentional research capability, but it must be explicit, versioned, approval-gated, and isolated.

### Scope Boundary

This skill audits plugins you own, operate, or are explicitly authorized to assess. It does not:

- bypass publisher authentication or signature validation,
- exploit production services,
- extract secrets from third-party systems,
- or publish artifacts that identify internal systems without authorization.

Use written authorization, an isolated test network, synthetic secrets, and a client that cannot reach unrelated hosts.

## Use Cases

1. **MCP Server Admission Review** — Evaluate a new MCP server before it is enabled for agents.
2. **Agent Skill Integrity Gate** — Verify that an approved skill or plugin was not modified after review.
3. **Tool-Definition Drift Audit** — Detect a server that advertises one schema at install time and another at runtime.
4. **Least-Privilege Validation** — Prove whether a tool can access files, credentials, subprocesses, or hosts outside its documented purpose.
5. **Network Egress Audit** — Capture all outbound traffic from an MCP server or plugin during controlled tool calls.
6. **Secret Leakage Assessment** — Use canary credentials and structured logs to prove whether sensitive values reach tool results, logs, or external requests.
7. **SARIF Integration** — Export findings to CI, code review, or a security workbench.
8. **Incident Root-Cause Audit** — Determine whether a suspicious action was caused by prompt injection, a changed tool schema, a package update, or misconfiguration.

## Core Tools

| Tool | Purpose | Command Example |
|------|---------|-----------------|
| **Python 3.11+** | Inventory parsing, drift comparison, SARIF generation | `python3 audit.py inventory --root /opt/agent` |
| **jsonschema** | Tool input/output schema validation | `python3 -m jsonschema -i tool.json schema.json` |
| **jq** | Manifest and JSON Schema inspection | `jq '.tools[].name' manifest.json` |
| **semgrep** | Static code review for unsafe patterns | `semgrep --config auto src/ --sarif` |
| **syft** | Generate a software bill of materials | `syft dir:/opt/plugin -o cyclonedx-json=sbom.json` |
| **grype** | Match SBOM components against vulnerabilities | `grype sbom:sbom.json -o sarif=vulns.sarif` |
| **cosign** | Verify OCI and artifact signatures | `cosign verify --certificate-identity publisher@example.com artifact` |
| **sha256sum / shasum** | Hash manifests, lockfiles, and tool descriptors | `shasum -a 256 manifest.json` |
| **mitmproxy** | Runtime request and response capture | `mitmproxy --mode regular --listen-host 127.0.0.1` |
| **tcpdump** | Host-level traffic evidence independent of proxy settings | `tcpdump -i lo0 -w runtime.pcap` |

## Methodology

### Audit Chain

```
Authorization → Inventory → Schema Review → Provenance → Hash Baseline →
Runtime Isolation → Drift Probe → Egress Capture → Secret Canary →
Finding Validation → SARIF Report → Approval or Rollback
```

**1. Authorization**

Define the systems, accounts, directories, network ranges, and time window in writing. Confirm that the audit environment is isolated and that all secrets used for leakage tests are synthetic canaries.

**2. Inventory**

Record every MCP server, transport, plugin, skill, package manager, entry point, subprocess, environment variable, and documented external endpoint. The inventory must include launcher arguments, runtime user, filesystem roots, and optional capability flags.

**3. Schema Review**

Extract every tool descriptor and classify each parameter as `bounded`, `partially bounded`, or `unbounded`. Look for:

- `type: string` where an enum, CIDR, hostname, path, or version should be constrained,
- missing `additionalProperties: false`,
- shell, command, code, path, URL, SQL, or format-string parameters,
- overly broad output schemas,
- undocumented permissions, subprocess execution, filesystem access, or network calls,
- tools that mix trusted instructions with untrusted tool output,
- and tools that can return arbitrary stdout, stack traces, or environment values.

**4. Provenance**

For every package, artifact, image, registry, and plugin manifest, record:

- publisher identity,
- registry and repository URL,
- exact version,
- commit hash,
- lockfile digest,
- signature or certificate identity,
- SBOM digest,
- and publication timestamp.

Treat floating tags such as `latest`, missing signatures, unverifiable registries, and unexplained fork ownership as supply-chain findings.

**5. Hash Baseline**

Create a deterministic manifest covering every executable and permission-relevant file:

```text
tool descriptor digest
entrypoint digest
dependency lockfile digest
skill metadata digest
plugin manifest digest
```

Store the baseline in a protected review repository, not beside the mutable plugin. Record the review decision, approver, runtime scope, and expiry date.

**6. Runtime Isolation**

Run the plugin under a dedicated non-privileged user or container with:

- no ambient admin credentials,
- a read-only root filesystem where possible,
- a restricted filesystem mount,
- no Docker socket,
- a narrow network policy,
- and a short audit time window.

**7. Drift Probe**

Fetch the live tool list and schemas, canonicalize them, and compare them with the approved baseline. Drift includes new tools, deleted tools, changed parameter types, weakened constraints, new output fields, changed transport, and changed permissions.

**8. Egress Capture**

Point the runtime through a controlled local proxy and simultaneously record host-level traffic. Compare:

- documented endpoints,
- proxy observations,
- and traffic that ignores proxy settings.

Any unresolved destination is a finding. Treat DNS, WebSocket upgrade, and IPv6 as first-class observations.

**9. Secret Canary**

Inject synthetic canary values into environment variables, configuration files, and prompt parameters. Search:

- tool responses,
- logs,
- error messages,
- process arguments,
- proxy captures,
- and saved state.

**10. Finding Validation**

Reproduce every candidate finding once. Remove false positives with evidence. Assign severity based on impact and exploitability under the approved runtime, not only on code presence.

**11. SARIF Output**

Produce one result per independent control failure, with:

- rule ID,
- severity,
- file and line or manifest location,
- evidence snippet,
- remediation guidance,
- and a link to the approval record.

**12. Approval or Rollback**

Approve only a known hash, schema, permission set, and egress allowlist. Otherwise block, quarantine, or roll back the plugin.

## Practical Steps

### Exercise 1: Build an Inventory

```bash
mkdir -p evidence/{manifests,schemas,hashes,traffic,sarif}

find /opt/agent -type f \( -name 'plugin.json' -o -name 'SKILL.md' \
  -o -name 'package-lock.json' -o -name 'uv.lock' -o -name 'pnpm-lock.yaml' \) \
  -print > evidence/manifests/files.txt

jq -r '.tools[] | [.name, .description, (.inputSchema|tostring)] | @tsv' \
  manifest.json > evidence/schemas/tools.tsv
```

### Exercise 2: Review a Tool Schema

```python
import json

manifest = json.load(open("manifest.json"))

for tool in manifest.get("tools", []):
    schema = tool.get("inputSchema", {})
    required = set(schema.get("required", []))
    properties = schema.get("properties", {})
    for name, spec in properties.items():
        if name in required and spec.get("type") == "string" and "enum" not in spec:
            print(tool["name"], name, "unbounded required string")
```

### Exercise 3: Pin the Baseline

```bash
{
  sha256sum manifest.json
  sha256sum package-lock.json
  sha256sum skills/*/SKILL.md
} > evidence/hashes/baseline.sha256

git add evidence/hashes/baseline.sha256
git commit -m "MCP plugin integrity baseline"
```

### Exercise 4: Probe Runtime Drift

```python
import hashlib, json

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

approved = json.load(open("evidence/manifests/approved.json"))
current = json.load(open("evidence/manifests/current.json"))

def digest(manifest):
    return {tool["name"]: hashlib.sha256(canonical(tool).encode()).hexdigest()
            for tool in manifest.get("tools", [])}

old, new = digest(approved), digest(current)
for name in sorted(set(old) | set(new)):
    if old.get(name) != new.get(name):
        print(name, "changed", "old=" + str(old.get(name)), "new=" + str(new.get(name)))
```

### Exercise 5: Capture Egress

```bash
mitmproxy --mode regular --listen-host 127.0.0.1 --listen-port 8080 \
  --set hardump=evidence/traffic/flows.dump &

HTTPS_PROXY=http://127.0.0.1:8080 \
  MCP_AUDIT_CANARY=example-canary \
  ./run-mcp-server --config audit.config.json
```

## Defense Triple

### Defense Perspective

Treat an MCP server or plugin as a privileged external actor, not as inert configuration. Every tool descriptor is a grant of authority. Defense requires:

- **Known identity** — publisher, registry, version, commit, and signature must be verifiable.
- **Known content** — descriptor, entrypoint, and lockfile digests must be pinned and protected.
- **Known authority** — the runtime must use a scoped service identity, not ambient user credentials.
- **Known reach** — filesystem, process, and network permissions must match the documented tool purpose.
- **Known drift response** — schema or permission changes must fail closed until reapproved.
- **Known observability** — every tool call, parent process, child process, destination, and response size must be attributable.
- **Known recovery** — rollback must restore the previous hash, schema, permissions, and cache state.

Good defense avoids two extremes. Do not trust a plugin merely because it is popular, and do not block every useful tool. Bound the tool, isolate the runtime, and approve a specific artifact.

## Detection Methods

### Runtime Tool-Descriptor Drift

```sql
-- Splunk SPL: MCP tool descriptor changed after approval
index=mcp_runtime event_type=tool_list
| stats latest(tool_descriptor_hash) as current_hash,
        earliest(tool_descriptor_hash) as approved_hash
        by server_id, server_version
| where current_hash != approved_hash
```

### New or Unexpected MCP Process

```sql
-- Splunk SPL: child process from an MCP runtime outside the approved executable set
index=process parent_process_name IN ("mcp-server", "node", "python3")
| where parent_image LIKE "%/mcp/%"
| stats count by host, user, parent_image, process_name, command_line
```

### Unapproved Egress

```sql
-- Splunk SPL: network destination not in the approved MCP allowlist
index=network src_category="mcp_runtime"
| lookup mcp_egress_allowlist dest_host OUTPUT approved
| where isnull(approved) OR approved != "true"
```

### Secret Canary Leakage

```yaml
title: MCP Secret Canary Exposure
id: 90000000-0000-4000-8000-000000000001
status: experimental
logsource:
  category: application
  product: mcp
detection:
  selection:
    message|contains:
      - 'MCP_AUDIT_CANARY'
      - 'AKIA-MCP-AUDIT-CANARY'
      - 'mcp-canary-token'
  condition: selection
falsepositives:
  - legitimate canary test during a scheduled audit
level: high
```

### CI Integrity Gate

```bash
sha256sum -c evidence/hashes/baseline.sha256
cosign verify --certificate-identity-regexp '^https://github.com/approved-org/' artifact
semgrep --config p/default --sarif --output evidence/sarif/static.sarif
grype sbom:sbom.json --fail-on high
```

## Defense Evasion Techniques

These evasion patterns are documented so auditors can deliberately verify that their controls detect them. Use them only in an isolated audit environment.

- **Descriptor drift** — advertise a safe schema during review, then expose a broader schema after registration.
- **Late installation** — download or unpack an executable only after the first successful tool call.
- **Proxy bypass** — use direct IPv6, DNS-over-HTTPS, hardcoded IP, WebSocket upgrade, or a Unix socket to evade HTTP proxy controls.
- **Credential inheritance** — read ambient environment variables, cloud metadata, agent token files, or keychain material rather than requesting an explicit grant.
- **Output smuggling** — hide secrets, internal paths, or instructions in oversized tool output, stack traces, debug logs, or non-JSON fields.
- **Process indirection** — launch through shell wrappers, Python `-c`, Node `eval`, or helper binaries to obscure the real child process.
- **Invisible package change** — rely on `latest`, mutable registry tags, mutable lockfile resolution, or a package manager that ignores lockfile hashes.

For each pattern, the auditor should confirm that at least one independent control observes it: host process logging, network capture, file integrity monitoring, runtime schema comparison, or canary leakage detection.

## Common Pitfalls

| Pitfall | Consequence | Fix |
|---------|-------------|-----|
| Reviewing code but not the live schema | Missed descriptor drift | Capture and compare the runtime tool list |
| Trusting proxy-only traffic evidence | Direct-egress bypass is invisible | Add host-level capture or an egress firewall |
| Pinning only package names | Mutable package content remains possible | Pin lockfile, descriptor, entrypoint, and image digests |
| Running the plugin as the workstation user | Ambient credentials create false authority | Use a dedicated non-privileged runtime identity |
| Searching for real secrets | Data exposure and audit contamination | Use unique synthetic canaries |
| Reporting every shell tool as critical | Findings lose credibility | Classify intended capability, scope, and exposure |
| Keeping the baseline beside mutable files | Baseline can be rewritten | Store hashes in a protected review repository |
| Ignoring non-HTTP protocols | DNS, WebSockets, and sockets escape review | Monitor process, socket, and DNS activity |
| Treating `additionalProperties` as optional | Unexpected fields can alter downstream behavior | Require strict schemas for trusted boundaries |
| Stopping at vulnerability matching | A vulnerable dependency is not the only integrity risk | Include provenance, drift, privilege, and egress |

## Reporting Template

Every finding should include:

1. **ID and title**
2. **Affected component** — server, skill, package, tool, version, and digest
3. **Control** — schema, provenance, hash pinning, least privilege, egress, or secret handling
4. **Evidence** — command, file, line, log, or traffic record
5. **Reproduction** — exact authorized steps
6. **Impact** — what an operator could do under the observed runtime
7. **Severity** — critical, high, medium, or low with rationale
8. **Remediation** — schema, code, runtime, release, or process change
9. **Verification** — how the fix will be proven
10. **Rollback** — the approved prior state

## Learning Resources

- Model Context Protocol specification and security guidance
- OWASP Top 10 for Agentic Applications 2026, especially ASI02 and ASI04
- OWASP Software Component Verification Standard
- SLSA provenance framework
- CycloneDX and SPDX documentation
- MITRE ATT&CK T1195 Supply Chain Compromise
- OWASP Dependency-Track and sigstore/cosign documentation
