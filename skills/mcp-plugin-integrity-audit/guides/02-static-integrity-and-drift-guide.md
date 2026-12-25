# Guide 2 — Static Integrity and Tool-Definition Drift

This guide establishes the approved artifact baseline, verifies provenance, and detects changes between approval and runtime.

## 1. Verify Package Provenance

### 1.1 Record the Artifact Chain

```text
publisher identity
  → source repository
  → commit revision
  → build pipeline
  → registry artifact
  → lockfile
  → installed package
  → MCP tool descriptor
```

Every transition must be verifiable. If one link is mutable, an attacker can preserve the package name and version while changing content.

### 1.2 Evidence to Record

| Evidence | Source | Purpose |
|----------|--------|---------|
| publisher identity | registry or signature | Establishes trust source |
| source URL | manifest or package metadata | Enables review |
| commit hash | repository or provenance statement | Binds source revision |
| build identity | SLSA provenance or attestation | Binds build process |
| artifact digest | registry or local hash | Binds exact content |
| lockfile digest | package manager lockfile | Binds dependency set |
| SBOM | syft or CycloneDX | Establishes component inventory |
| signature | cosign or publisher signature | Proves publisher identity |

### 1.3 Provenance Findings

| Finding | Severity Baseline | Rationale |
|---------|-------------------|-----------|
| floating `latest` tag | HIGH | Content can change without version change |
| missing lockfile | HIGH | Dependency resolution is not reproducible |
| unverifiable publisher | CRITICAL | No basis for artifact trust |
| unsigned registry artifact | MEDIUM to HIGH | Depends on environment and compensating controls |
| silent fork ownership | HIGH | Publisher substitution risk |
| mutable provenance statement | HIGH | Approval cannot be bound to content |
| no SBOM | MEDIUM | Component inventory and vulnerability tracking are incomplete |

### 1.4 Verification Commands

```bash
cosign verify \
  --certificate-identity-regexp '^https://github.com/approved-org/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  registry.example.com/approved-org/example-mcp-server:1.2.3
```

```bash
syft dir:/opt/agent/example-mcp-server -o cyclonedx-json=sbom.json
grype sbom:sbom.json --fail-on high
```

## 2. Build a Hash Baseline

### 2.1 Files to Pin

Pin at minimum:

- MCP server manifest,
- each tool descriptor,
- each skill metadata file,
- package manifests and lockfiles,
- entrypoint scripts,
- executable helpers,
- permission policy files,
- and container image digests.

### 2.2 Deterministic Descriptor Hash

```python
import hashlib, json

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

manifest = json.load(open("manifest.json"))
for tool in manifest["tools"]:
    print(tool["name"], hashlib.sha256(canonical(tool).encode()).hexdigest())
```

### 2.3 Protected Baseline

Store the baseline in a review repository or approval system with:

- reviewer identity,
- decision date,
- expiry date,
- approved permissions,
- approved egress list,
- rollback version,
- and rationale.

Do not store the only baseline in the same writable directory as the plugin. The baseline must remain trustworthy even if the runtime is compromised.

## 3. Enforce Reproducible Installation

### 3.1 Clean Install Comparison

```bash
rm -rf /tmp/install-a /tmp/install-b

cp -R source /tmp/install-a
cd /tmp/install-a && uv sync --frozen

cp -R source /tmp/install-b
cd /tmp/install-b && uv sync --frozen

find /tmp/install-a -type f -print0 | sort -z | xargs -0 sha256sum \
  > evidence/hashes/install-a.sha256
find /tmp/install-b -type f -print0 | sort -z | xargs -0 sha256sum \
  > evidence/hashes/install-b.sha256

diff -u evidence/hashes/install-a.sha256 evidence/hashes/install-b.sha256
```

### 3.2 Lockfile Integrity

If changing a dependency version changes the lockfile digest, the runtime must fail closed. A mutable lockfile undermines every later integrity conclusion.

## 4. Detect Runtime Tool-Definition Drift

### 4.1 Why the Live Manifest Matters

Some MCP servers expose tools dynamically:

- after authentication,
- after configuration load,
- after a remote manifest is downloaded,
- after feature flags are resolved,
- or after the first successful call.

The approved file on disk may therefore differ from the schema exposed at runtime.

### 4.2 Capture the Live Tool List

Use the MCP client to request the tool list after startup and again after a safe tool call. Save both responses:

```text
evidence/manifests/runtime-startup.json
evidence/manifests/runtime-after-call.json
```

### 4.3 Canonicalize and Compare

```python
import hashlib, json

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def digest(path):
    manifest = json.load(open(path))
    return {
        tool["name"]: hashlib.sha256(canonical(tool).encode()).hexdigest()
        for tool in manifest.get("tools", [])
    }

approved = digest("evidence/manifests/approved.json")
startup = digest("evidence/manifests/runtime-startup.json")
after = digest("evidence/manifests/runtime-after-call.json")

for label, current in (("startup", startup), ("after-call", after)):
    for name in sorted(set(approved) | set(current)):
        if approved.get(name) != current.get(name):
            print(label, name, approved.get(name), current.get(name))
```

### 4.4 Drift Classes

| Drift | Risk | Baseline severity |
|-------|------|-------------------|
| new tool | new authority without approval | CRITICAL |
| removed tool | intended capability or rollback change | LOW to MEDIUM |
| schema loosened | caller gains broader parameters | CRITICAL |
| schema tightened | compatibility or behavior change | MEDIUM |
| new required field | breaking change | MEDIUM |
| removed constraint | unsafe value accepted | HIGH |
| output schema expanded | information disclosure or injection | HIGH |
| transport changed | authentication and exposure assumptions change | HIGH |
| permission changed | authority boundary changes | CRITICAL |
| runtime user changed | inherited credentials change | CRITICAL |

### 4.5 Descriptor Diff

For each changed tool, print a property-level diff:

```python
import json

def tools(path):
    return {tool["name"]: tool for tool in json.load(open(path)).get("tools", [])}

approved = tools("evidence/manifests/approved.json")
current = tools("evidence/manifests/runtime-startup.json")

for name, current_tool in current.items():
    approved_tool = approved.get(name)
    if approved_tool is None:
        print(f"NEW {name}")
        continue
    old_props = approved_tool.get("inputSchema", {}).get("properties", {})
    new_props = current_tool.get("inputSchema", {}).get("properties", {})
    for prop in sorted(set(old_props) | set(new_props)):
        if old_props.get(prop) != new_props.get(prop):
            print(f"CHANGED {name}.{prop}")
            print("  approved:", old_props.get(prop))
            print("  current:", new_props.get(prop))
```

## 5. Audit Permission Drift

Compare:

| Control | Approved | Runtime |
|---------|----------|--------|
| runtime user | `mcp-audit` | observed process user |
| filesystem mounts | `/opt/agent-audit/data:ro` | `/proc/self/mountinfo` |
| environment variables | allowlist | observed environment |
| subprocess allowlist | documented | observed process tree |
| network allowlist | documented destinations | observed sockets |
| identity scopes | read-only scope | token scopes or role |
| debug mode | disabled | launcher flags |
| cache directory | immutable or absent | writes observed |

Fail closed if any runtime authority exceeds the approved authority.

## 6. Produce SARIF Findings

### 6.1 Rule Set

| Rule ID | Finding |
|---------|---------|
| KCMPI001 | Tool descriptor drift |
| KCMPI002 | Unverifiable publisher |
| KCMPI003 | Missing or failed hash pin |
| KCMPI004 | Floating version |
| KCMPI005 | Unbounded authority parameter |
| KCMPI006 | Unapproved network destination |
| KCMPI007 | Ambient credential exposure |
| KCMPI008 | Secret canary leakage |
| KCMPI009 | Unexpected subprocess |
| KCMPI010 | Missing rollback state |

### 6.2 Evidence Requirements

Each SARIF result should include:

- rule ID,
- level,
- message,
- physical or logical location,
- the approved hash,
- the current hash,
- the command or log source,
- OWASP ASI02/ASI04 mapping where applicable,
- and remediation.

### 6.3 Validation

```bash
python3 -m json.tool evidence/sarif/mcp-plugin-integrity.sarif >/dev/null
```

Import the file into a SARIF-compatible viewer and confirm that every finding remains connected to reproducible evidence.

## 7. Exit Criteria

Static integrity review is complete when:

- publisher identity is verified,
- package content is reproducible,
- hashes are pinned and protected,
- live tool descriptors match the approved descriptors,
- runtime permissions match approved permissions,
- all candidate findings have evidence,
- and rollback is possible from the recorded state.
