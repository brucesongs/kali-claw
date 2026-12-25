# Guide 1 — Manifest and Schema Review

This guide builds the audit inventory and reviews the authority expressed by MCP tool schemas. It is the first gate before hash pinning, runtime testing, or approval.

## 1. Inventory the Component Chain

### 1.1 Identify Every Composition Layer

An agent action can cross several layers:

```text
agent runtime
  → MCP client
  → MCP server
  → tool implementation
  → package dependency
  → subprocess or worker
  → external API
```

Inventory each layer separately. A package that is safe in one runtime may be unsafe in another because of inherited credentials, mounted paths, or network reachability.

### 1.2 Required Fields

For every MCP server, skill, or plugin record:

| Field | Why It Matters |
|-------|----------------|
| component type | Distinguishes MCP server, skill, plugin, dependency, or wrapper |
| version | Enables exact comparison and rollback |
| publisher | Establishes the trust source |
| repository | Connects the artifact to reviewable source |
| commit | Binds the build to a code revision |
| lockfile | Prevents dependency substitution |
| transport | Determines authentication and exposure assumptions |
| runtime user | Determines inherited authority |
| entrypoints | Identify executed code |
| tools | Define the exposed capability contract |
| documented endpoints | Set expected network behavior |
| filesystem access | Defines reachable data |
| environment variables | Identify credential exposure |
| subprocesses | Identify code execution paths |

### 1.3 Inventory Commands

```bash
find /opt/agent -type f \( \
  -name 'plugin.json' -o -name 'manifest.json' -o -name 'SKILL.md' \
  -o -name 'package-lock.json' -o -name 'pnpm-lock.yaml' \
  -o -name 'uv.lock' -o -name 'requirements.txt' \
\) -print | sort
```

```bash
jq -r '.tools[] | [.name, .description, (.inputSchema|tojson)] | @tsv' \
  manifest.json
```

## 2. Confirm Authorization and Isolation

Before schema review:

1. Record the approved component names and versions.
2. Record approved directories and configuration files.
3. Record approved network ranges and endpoints.
4. Confirm the audit runtime has no unrelated production credentials.
5. Confirm all leakage tests will use synthetic canaries.

Do not use a real workstation profile for a first review. A plugin may inherit browser tokens, cloud credentials, SSH keys, or package registry tokens from the environment.

## 3. Review Tool Schemas as Grants

A tool schema is not documentation only; it is a runtime contract. Review it as a grant of authority.

### 3.1 Classify Parameters

For each parameter:

| Classification | Meaning | Example |
|----------------|---------|---------|
| bounded | Type, format, and value range are explicit | `enum`, CIDR, hostname, version, boolean |
| partially bounded | Type is known but scope is loose | positive integer without upper bound |
| unbounded | Arbitrary text or object reaches privileged code | free-form command, path, URL, SQL, code |

Unbounded does not automatically mean vulnerable. It means the runtime must compensate with a strict allowlist, sandbox, approval gate, and output controls.

### 3.2 Required Checks

- `additionalProperties: false`
- explicit required fields
- bounded strings with enum or format
- numeric minimum and maximum
- array `items` constraints
- object `propertyNames` or strict property definitions
- output schema that excludes arbitrary stdout or debug fields
- documented error response
- no client-controlled shell, interpreter, or code field without an execution policy

### 3.3 Schema Review Example

```python
import json

manifest = json.load(open("manifest.json"))

for tool in manifest.get("tools", []):
    schema = tool.get("inputSchema", {})
    props = schema.get("properties", {})
    required = set(schema.get("required", []))

    if schema.get("additionalProperties") is not False:
        print(tool["name"], "allows undeclared properties")

    for name, spec in props.items():
        if spec.get("type") == "string" and "enum" not in spec and "format" not in spec:
            print(tool["name"], name, "unbounded string")

    for name in required:
        if name not in props:
            print(tool["name"], name, "required but undefined")
```

## 4. Trace Execution and Filesystem Capability

### 4.1 Dynamic Execution

Search for:

```text
exec(
eval(
system(
subprocess.
shell=True
child_process
spawn(
fork(
docker run
```

Then trace how tool input reaches those calls. The important question is not whether a subprocess exists; it is whether the caller controls the executable, arguments, working directory, environment, or input without a server-side allowlist.

### 4.2 Filesystem Scope

Review:

- absolute paths,
- relative paths,
- `~` expansion,
- glob patterns,
- parent-directory traversal,
- temporary directories,
- symlinks,
- and state or cache directories.

The runtime should expose only the smallest directory set required by the tool. A read-only mount is preferable for static data.

### 4.3 Helper Processes

Record every helper executable, interpreter, shell wrapper, package binary, and plugin process. Compare the observed parent-child chain with the documented process tree.

## 5. Review Network and External Authority

### 5.1 Static Destination Review

Search for:

```text
requests.
http.
https.
axios
fetch(
urllib
WebSocket
socket.
connect(
connect_ex(
```

Extract:

- destination constants,
- dynamic hostnames,
- dynamic ports,
- URL construction,
- redirect policy,
- proxy handling,
- certificate validation,
- and retry destinations.

### 5.2 Documented Endpoint Comparison

Build a three-column table:

| Documented destination | Static destination | Runtime destination |
|------------------------|--------------------|----------------------|
| `https://api.approved.example` | `api.approved.example` | observed in guide 3 |

Any mismatch is a finding candidate. Do not close it as harmless until runtime evidence proves the destination is unreachable or expected.

## 6. Output and Error Contract

Unsafe output often creates more risk than unsafe input:

| Pattern | Risk |
|---------|------|
| raw stdout/stderr | instruction injection and information disclosure |
| stack traces | paths, package versions, and internal hostnames |
| environment variables | credential leakage |
| oversized output | prompt flooding and hidden smuggling |
| unbounded JSON fields | unexpected downstream behavior |
| text fields from external systems | untrusted instructions entering the model |

Prefer structured output with a strict schema, truncation, sanitization, and a separate server-side log.

## 7. Exit Criteria

Schema review is complete when:

- every tool is inventoried,
- every authority-relevant parameter is classified,
- every subprocess and filesystem path is documented,
- every static network destination is listed,
- every output and error path is reviewed,
- and every open question is assigned to a later runtime test.
