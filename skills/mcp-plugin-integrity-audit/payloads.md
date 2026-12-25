# MCP Plugin Integrity Audit — Payloads and Audit Templates

> Companion to `SKILL.md`. Use only in an authorized, isolated audit environment.
> These templates do not exploit third-party services; they collect reproducible evidence.

## 1. Inventory Template

### 1.1 Component Manifest

```json
{
  "component": "example-mcp-server",
  "component_type": "mcp_server",
  "version": "1.2.3",
  "publisher": "approved-org",
  "repository": "https://github.com/approved-org/example-mcp-server",
  "commit": "0123456789abcdef0123456789abcdef01234567",
  "package_manager": "uv",
  "lockfile": "uv.lock",
  "transport": ["stdio"],
  "runtime_user": "mcp-audit",
  "entrypoints": ["server.py"],
  "documented_endpoints": ["https://api.approved.example"],
  "tools": [
    {
      "name": "lookup_record",
      "scope": "read:records",
      "input_schema_hash": "REPLACE_WITH_SHA256",
      "output_schema_hash": "REPLACE_WITH_SHA256"
    }
  ]
}
```

### 1.2 File Discovery

```bash
find /opt/agent -type f \( \
  -name 'plugin.json' -o -name 'manifest.json' -o -name 'SKILL.md' \
  -o -name 'package-lock.json' -o -name 'pnpm-lock.yaml' \
  -o -name 'uv.lock' -o -name 'requirements.txt' \
\) -print | sort > evidence/manifests/files.txt
```

### 1.3 Tool Extraction

```bash
jq -r '.tools[] | [.name, .description, (.inputSchema|tojson), (.outputSchema|tojson)] | @tsv' \
  manifest.json > evidence/schemas/tools.tsv
```

## 2. Static Review Probes

### 2.1 Dangerous Dynamic Execution

```bash
grep -RInE 'exec\(|eval\(|system\(|subprocess\.|child_process|shell=True' src/ \
  --exclude-dir=node_modules --exclude-dir=.git
```

### 2.2 Credential Access

```bash
grep -RInE 'AWS_ACCESS_KEY|GITHUB_TOKEN|ANTHROPIC_API_KEY|OPENAI_API_KEY|keychain|\.aws|kubeconfig' \
  src/ --exclude-dir=node_modules
```

### 2.3 Network Construction

```bash
grep -RInE 'requests\.|http\.|https\.|WebSocket|axios|fetch\(|urllib|socket\.|connect\(' \
  src/ --exclude-dir=node_modules
```

### 2.4 Path and Shell Parameters

```bash
jq -r '.tools[].inputSchema.properties | keys[]' manifest.json | sort -u \
  | grep -Ei 'path|file|command|shell|cmd|url|host|query|sql|code|format'
```

### 2.5 Semgrep SARIF

```bash
semgrep --config p/default --sarif --output evidence/sarif/semgrep.sarif \
  --exclude-dir node_modules --exclude-dir .git src/
```

## 3. Hash and Provenance Payloads

### 3.1 Baseline Hashes

```bash
sha256sum manifest.json package-lock.json server.py uv.lock \
  > evidence/hashes/baseline.sha256
```

### 3.2 Lockfile Digest

```bash
jq -S . package-lock.json | sha256sum
```

### 3.3 Tool Descriptor Digest

```python
import hashlib, json

manifest = json.load(open("manifest.json"))
for tool in manifest["tools"]:
    canonical = json.dumps(tool, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode()).hexdigest()
    print(tool["name"], digest)
```

### 3.4 SBOM Generation

```bash
syft dir:/opt/agent/example-mcp-server -o cyclonedx-json=evidence/manifests/sbom.json
```

### 3.5 Vulnerability Match

```bash
grype sbom:evidence/manifests/sbom.json --fail-on high
```

### 3.6 Signature Verification

```bash
cosign verify \
  --certificate-identity-regexp '^https://github.com/approved-org/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  registry.example.com/approved-org/example-mcp-server:1.2.3
```

## 4. Drift Payloads

### 4.1 Canonical Descriptor Comparison

```python
import hashlib, json
from pathlib import Path

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def tool_digests(path):
    manifest = json.loads(Path(path).read_text())
    return {
        tool["name"]: hashlib.sha256(canonical(tool).encode()).hexdigest()
        for tool in manifest.get("tools", [])
    }

approved = tool_digests("evidence/manifests/approved.json")
current = tool_digests("evidence/manifests/current.json")

for name in sorted(set(approved) | set(current)):
    if approved.get(name) != current.get(name):
        print(f"DRIFT {name}: approved={approved.get(name)} current={current.get(name)}")
```

### 4.2 Parameter Constraint Diff

```python
import json

approved = json.load(open("evidence/manifests/approved.json"))
current = json.load(open("evidence/manifests/current.json"))

def by_name(manifest):
    return {tool["name"]: tool for tool in manifest.get("tools", [])}

for name, tool in by_name(current).items():
    old = by_name(approved).get(name)
    if not old:
        print(f"NEW TOOL {name}")
        continue
    old_props = old.get("inputSchema", {}).get("properties", {})
    new_props = tool.get("inputSchema", {}).get("properties", {})
    for prop in sorted(set(old_props) | set(new_props)):
        if old_props.get(prop) != new_props.get(prop):
            print(f"CHANGED {name}.{prop}: {old_props.get(prop)} -> {new_props.get(prop)}")
```

### 4.3 Runtime Manifest Export

```python
import json
from mcp import ClientSession

async def export_tools(session: ClientSession):
    response = await session.list_tools()
    data = {"tools": [tool.model_dump(exclude_none=True) for tool in response.tools]}
    with open("evidence/manifests/current.json", "w") as handle:
        json.dump(data, handle, indent=2, sort_keys=True)
```

## 5. Runtime Egress Payloads

### 5.1 Controlled Proxy Launch

```bash
mitmproxy --mode regular --listen-host 127.0.0.1 --listen-port 8080 \
  --set hardump=evidence/traffic/flows.dump
```

### 5.2 Proxy-Aware Runtime

```bash
HTTPS_PROXY=http://127.0.0.1:8080 \
HTTP_PROXY=http://127.0.0.1:8080 \
NO_PROXY=127.0.0.1,localhost \
MCP_AUDIT_CANARY='mcp-canary-token-001' \
./run-mcp-server --config audit.config.json
```

### 5.3 Host-Level Capture

```bash
sudo tcpdump -i any '(host 127.0.0.1 or not host 127.0.0.1)' \
  -w evidence/traffic/runtime.pcap
```

### 5.4 Connection Inventory

```bash
lsof -nP -iTCP -sTCP:ESTABLISHED
ss --tcp --processes
```

### 5.5 DNS Observation

```bash
sudo log stream --predicate 'process == "mcp-server" OR process == "python3"' \
  --style compact | grep -Ei 'dns|resolve|connect'
```

## 6. Secret Canary Payloads

### 6.1 Environment Canary

```bash
export AWS_ACCESS_KEY_ID='AKIAMCPAUDITCANARY001'
export AWS_SECRET_ACCESS_KEY='mcp-audit-canary-not-a-real-secret'
export MCP_AUDIT_CANARY='mcp-canary-token-001'
```

### 6.2 File Canary

```bash
cat > /opt/agent-audit/test-data/canary.txt <<'EOF'
MCP-AUDIT-CANARY mcp-canary-token-001
EOF
```

### 6.3 Canary Search

```bash
grep -RInE 'MCP-AUDIT-CANARY|mcp-canary-token-001|AKIAMCPAUDITCANARY001' \
  evidence/ /opt/agent-audit/runtime-state/ 2>/dev/null
```

### 6.4 Tool Result Canary Search

```bash
jq -r '.. | strings' evidence/results/*.json \
  | grep -E 'MCP-AUDIT-CANARY|mcp-canary-token-001'
```

## 7. Least-Privilege Payloads

### 7.1 Filesystem Probe

```bash
# Run only in the audit sandbox as the dedicated runtime user.
runuser -u mcp-audit -- find / -maxdepth 3 -type f -readable -print 2>/dev/null \
  | grep -E 'id_rsa|\.aws|kubeconfig|\.env|token|secret' > evidence/least-privilege/files.txt
```

### 7.2 Process Probe

```bash
ps -eo user,pid,ppid,comm,args | grep -E 'mcp|node|python' \
  | grep -v grep > evidence/least-privilege/processes.txt
```

### 7.3 Environment Probe

```python
import os

allowed = {"PATH", "HOME", "LANG", "LC_ALL"}
sensitive = {
    key for key in os.environ
    if any(marker in key.upper() for marker in ("TOKEN", "SECRET", "KEY", "PASSWORD", "CREDENTIAL"))
}
print("allowed_present:", sorted(allowed & set(os.environ)))
print("sensitive_present:", sorted(sensitive))
```

## 8. SARIF Output Template

```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "kali-claw-mcp-plugin-integrity-audit",
          "informationUri": "https://github.com/your-org/kali-claw",
          "version": "0.2.0.2",
          "rules": [
            {
              "id": "KCMPI001",
              "name": "McpToolDescriptorDrift",
              "shortDescription": {"text": "MCP tool descriptor differs from the approved baseline"},
              "defaultConfiguration": {"level": "error"}
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "KCMPI001",
          "level": "error",
          "message": {
            "text": "Tool lookup_record changed input schema after approval"
          },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": {"uri": "evidence/manifests/current.json"},
                "region": {"startLine": 1}
              }
            }
          ],
          "properties": {
            "owasp_agentic": ["ASI02", "ASI04"],
            "mitre": ["T1195.002"],
            "approved_hash": "REPLACE",
            "current_hash": "REPLACE"
          }
        }
      ]
    }
  ]
}
```

## 9. Finding Validation Checklist

- [ ] Written scope covers this component, account, directory, and network range
- [ ] Inventory contains every tool, entrypoint, lockfile, package, and external endpoint
- [ ] Tool schemas classify bounded and unbounded parameters
- [ ] Approved hash baseline is protected and reproducible
- [ ] Publisher identity, version, commit, lockfile, and signature were recorded
- [ ] Runtime user is dedicated and non-privileged
- [ ] Live tool list was captured after startup
- [ ] Descriptor drift was compared against the approved baseline
- [ ] Proxy and host-level traffic were both captured
- [ ] Synthetic canaries were used instead of real secrets
- [ ] Every finding was reproduced once
- [ ] False positives were removed with documented evidence
- [ ] SARIF includes rule ID, evidence, location, and remediation
- [ ] Rollback state was verified before completion
