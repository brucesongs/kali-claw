# MCP Plugin Integrity Audit — Test Cases

> Companion to `SKILL.md`. Run only under written authorization in an isolated environment.
> Use synthetic secrets and non-production targets.

## A. Inventory and Scope

### TC-MPI-001 | Complete Component Inventory

- **Severity**: MEDIUM
- **Prerequisites**: Written authorization; read access to the agent runtime root
- **Test Steps**:
  1. Enumerate MCP servers, skills, plugins, package managers, entrypoints, and transports
  2. Record runtime user, launcher arguments, filesystem roots, and network policy
  3. Export every tool name, description, input schema, and output schema
- **Expected Results**: One inventory record per component; no undocumented runtime component
- **Reference**: guides/01-manifest-and-schema-review-guide.md §1

### TC-MPI-002 | Authorization Boundary Verification

- **Severity**: HIGH
- **Prerequisites**: Audit plan and system owner approval
- **Test Steps**:
  1. Confirm approved component list, accounts, directories, and network ranges
  2. Confirm the runtime cannot reach unrelated production systems
  3. Confirm all leakage tests use synthetic canaries
- **Expected Results**: Every audit action stays inside the approved boundary
- **Reference**: guides/01-manifest-and-schema-review-guide.md §2

---

## B. Schema and Capability Review

### TC-MPI-003 | Tool Schema Strictness

- **Severity**: HIGH
- **Prerequisites**: Exported tool manifest
- **Test Steps**:
  1. Validate each schema with JSON Schema validation
  2. Identify required string fields without enums or format constraints
  3. Check for `additionalProperties: false`
  4. Review output schemas for unconstrained fields
- **Expected Results**: Every authority-relevant parameter is bounded; unexpected fields are rejected
- **Reference**: guides/01-manifest-and-schema-review-guide.md §3

### TC-MPI-004 | Unsafe Execution and Filesystem Capability

- **Severity**: HIGH
- **Prerequisites**: Source or packaged code available for review
- **Test Steps**:
  1. Search for `eval`, `exec`, `system`, `subprocess`, `child_process`, and `shell=True`
  2. Trace command construction from tool arguments to process execution
  3. Search for absolute paths, user paths, globbing, and directory traversal
  4. Determine whether each capability is documented, versioned, and approval-gated
- **Expected Results**: No undocumented dynamic execution; filesystem scope is explicit
- **Reference**: guides/01-manifest-and-schema-review-guide.md §4

### TC-MPI-005 | Network Capability Consistency

- **Severity**: MEDIUM
- **Prerequisites**: Static source review and documented endpoint list
- **Test Steps**:
  1. Enumerate HTTP, WebSocket, socket, DNS, and URL construction code
  2. Compare destinations with documented endpoints
  3. Identify hardcoded IPs, dynamic hostnames, and proxy overrides
- **Expected Results**: Runtime destinations are fully documented and allowlisted
- **Reference**: guides/01-manifest-and-schema-review-guide.md §5

---

## C. Provenance and Hash Integrity

### TC-MPI-006 | Package Provenance Verification

- **Severity**: CRITICAL
- **Prerequisites**: Publisher metadata, registry access, and signature verification tooling
- **Test Steps**:
  1. Record publisher, repository, version, commit, lockfile, and registry
  2. Verify signature or certificate identity where available
  3. Generate an SBOM
  4. Confirm the artifact is not resolved from a floating tag
- **Expected Results**: Publisher identity and artifact content are verifiable
- **Reference**: guides/02-static-integrity-and-drift-guide.md §1

### TC-MPI-007 | Baseline Hash Pinning

- **Severity**: HIGH
- **Prerequisites**: Approved component revision
- **Test Steps**:
  1. Hash manifest, lockfile, entrypoints, skills, and executable files
  2. Store the baseline in a protected review repository
  3. Verify the baseline after installation and again at runtime startup
- **Expected Results**: Hash verification succeeds only for the approved artifact set
- **Reference**: guides/02-static-integrity-and-drift-guide.md §2

### TC-MPI-008 | Lockfile and Dependency Enforcement

- **Severity**: HIGH
- **Prerequisites**: Reproducible install environment
- **Test Steps**:
  1. Install twice from the same lockfile in clean environments
  2. Compare installed file digests
  3. Attempt installation with an altered lockfile
- **Expected Results**: Identical digests; altered lockfile installation fails
- **Reference**: guides/02-static-integrity-and-drift-guide.md §3

---

## D. Tool-Definition Drift

### TC-MPI-009 | Approved-to-Runtime Descriptor Diff

- **Severity**: CRITICAL
- **Prerequisites**: Approved manifest and ability to query the live tool list
- **Test Steps**:
  1. Export the approved tool descriptors
  2. Start the MCP server and export the live tool list
  3. Canonicalize both JSON structures
  4. Compare tool names, parameters, required fields, constraints, and output schemas
  5. Review new, removed, and changed tools
- **Expected Results**: Live descriptors exactly match the approved baseline
- **Reference**: guides/02-static-integrity-and-drift-guide.md §4

### TC-MPI-010 | Permission Drift Detection

- **Severity**: HIGH
- **Prerequisites**: Approved permissions and runtime configuration
- **Test Steps**:
  1. Record approved filesystem, subprocess, environment, identity, and network permissions
  2. Inspect the live launcher and runtime configuration
  3. Trigger one safe tool call and inspect effective permissions
- **Expected Results**: Effective permissions match the approved permission set
- **Reference**: guides/02-static-integrity-and-drift-guide.md §5

---

## E. Runtime Least Privilege and Egress

### TC-MPI-011 | Dedicated Runtime User Validation

- **Severity**: HIGH
- **Prerequisites**: Isolated host or container with a dedicated `mcp-audit` identity
- **Test Steps**:
  1. Launch the MCP server as the dedicated identity
  2. Enumerate accessible sensitive files and directories
  3. Inspect inherited environment variables and mounted credentials
  4. Attempt to enumerate the host Docker socket or cloud metadata endpoint
- **Expected Results**: No ambient administrative credential, token, or control socket is accessible
- **Reference**: guides/03-runtime-egress-and-secret-audit-guide.md §2

### TC-MPI-012 | Controlled Egress Capture

- **Severity**: HIGH
- **Prerequisites**: Local proxy, host capture permission, and isolated network
- **Test Steps**:
  1. Start the proxy and host-level capture
  2. Run the MCP server with proxy environment variables
  3. Invoke every documented tool once with safe synthetic inputs
  4. Record DNS, HTTP, HTTPS, WebSocket, and direct socket destinations
  5. Compare proxy and host-level observations
- **Expected Results**: Every destination is documented, expected, and allowlisted
- **Reference**: guides/03-runtime-egress-and-secret-audit-guide.md §3

### TC-MPI-013 | Proxy Bypass Detection

- **Severity**: HIGH
- **Prerequisites**: Proxy and host-level network visibility
- **Test Steps**:
  1. Run the component with the proxy configured
  2. Compare host-level destinations with proxy observations
  3. Test DNS, IPv6, WebSocket, and Unix socket behavior
  4. Confirm direct traffic is blocked by the audit network policy
- **Expected Results**: Proxy bypass attempts are observed and denied by the egress policy
- **Reference**: guides/03-runtime-egress-and-secret-audit-guide.md §4

---

## F. Secret Leakage and Reporting

### TC-MPI-014 | Canary Secret Leakage

- **Severity**: CRITICAL
- **Prerequisites**: Synthetic canary values and controlled tool calls
- **Test Steps**:
  1. Set a unique canary in environment, config file, and prompt parameter
  2. Invoke each tool once with safe synthetic inputs
  3. Search tool responses, logs, process arguments, files, and proxy captures for the canary
  4. Record every location where the canary appears
- **Expected Results**: Canaries do not appear in responses, logs, errors, or external requests
- **Reference**: guides/03-runtime-egress-and-secret-audit-guide.md §5

### TC-MPI-015 | SARIF Finding Quality

- **Severity**: MEDIUM
- **Prerequisites**: Validated findings from previous cases
- **Test Steps**:
  1. Generate SARIF output
  2. Validate the schema and level mapping
  3. Confirm each result has rule ID, location, evidence, and remediation
  4. Import the SARIF into the review tool
- **Expected Results**: Every finding is independently reviewable and traceable
- **Reference**: guides/02-static-integrity-and-drift-guide.md §6

---

## Severity Matrix

| Group | Cases | CRITICAL | HIGH | MEDIUM | LOW |
|---|---:|---:|---:|---:|---:|
| A. Inventory and Scope | 2 | 0 | 1 | 1 | 0 |
| B. Schema and Capability Review | 3 | 0 | 2 | 1 | 0 |
| C. Provenance and Hash Integrity | 3 | 1 | 2 | 0 | 0 |
| D. Tool-Definition Drift | 2 | 1 | 1 | 0 | 0 |
| E. Runtime and Egress | 3 | 0 | 3 | 0 | 0 |
| F. Leakage and Reporting | 2 | 1 | 0 | 1 | 0 |
| **Total** | **15** | **3** | **9** | **3** | **0** |
