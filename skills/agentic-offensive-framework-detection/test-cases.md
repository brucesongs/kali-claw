# Test Cases

All tests must run in an authorized lab environment. No third-party systems may be targeted.

## A. Telemetry Coverage

### TC-AOFD-001 | Model Gateway Logging

- **Severity**: HIGH
- **Prerequisites**: Model gateway access and log ingestion
- **Test Steps**:
  1. Make one authorized model API call
  2. Confirm identity, request ID, trace ID, model, token count, and result are logged
  3. Confirm logs are retained and immutable
- **Expected Results**: Every model call has a durable, queryable audit record
- **Reference**: guides/01-framework-behavior-signatures.md

### TC-AOFD-002 | Tool-Call Logging

- **Severity**: HIGH
- **Prerequisites**: Agent runtime with tool-call instrumentation
- **Test Steps**:
  1. Invoke a non-destructive approved tool
  2. Confirm tool name, category, input summary, target, status, and approval result are logged
  3. Correlate the tool call to a trace ID and session ID
- **Expected Results**: Tool actions can be reconstructed without reading raw secrets
- **Reference**: guides/01-framework-behavior-signatures.md

### TC-AOFD-003 | Cloud Audit Correlation

- **Severity**: HIGH
- **Prerequisites**: Cloud audit logs and known service identity
- **Test Steps**:
  1. Perform an approved read-only discovery call
  2. Confirm the event appears in cloud audit logs
  3. Join the event by cloud principal, source IP, and runner identity
- **Expected Results**: Cloud actions are attributable to a specific workload or user
- **Reference**: guides/02-siem-and-cloud-detection.md

## B. Burst and API Detection

### TC-AOFD-004 | Five-Minute API Burst

- **Severity**: MEDIUM
- **Prerequisites**: Captured authorized burst sample and baseline
- **Test Steps**:
  1. Ingest the model gateway sample
  2. Run the Sigma or SIEM query
  3. Compare the alert count with the expected sample
- **Expected Results**: The query identifies the burst and includes identity and trace context
- **Reference**: payloads.md §1

### TC-AOFD-005 | Retry Pattern

- **Severity**: MEDIUM
- **Prerequisites**: Agent runtime log with repeated retries
- **Test Steps**:
  1. Search for repeated tool calls with the same session and tool
  2. Compare retry cadence with the baseline
  3. Verify the alert is not triggered by a single transient retry
- **Expected Results**: Sustained retry loops are detected, isolated failures are not
- **Reference**: payloads.md §4

## C. Cloud Permission Probing

### TC-AOFD-006 | IAM Enumeration Cluster

- **Severity**: HIGH
- **Prerequisites**: Authorized cloud test account and audit log
- **Test Steps**:
  1. Execute only permitted read-only enumeration calls
  2. Run the permission-probing query
  3. Confirm the service identity and time window are correct
- **Expected Results**: The cluster is detected and mapped to T1526
- **Reference**: payloads.md §2

### TC-AOFD-007 | Denied-Then-Successful Pattern

- **Severity**: HIGH
- **Prerequisites**: Cloud audit logs with controlled denied and successful events
- **Test Steps**:
  1. Submit a controlled denied call and an allowed discovery call from the same identity
  2. Run the transaction query
  3. Validate the result against the known test timeline
- **Expected Results**: The sequence is detected without blocking legitimate permission fixes
- **Reference**: payloads.md §3

## D. Runtime Detection

### TC-AOFD-008 | Falco Tool Process Detection

- **Severity**: HIGH
- **Prerequisites**: Falco installed on an authorized container host
- **Test Steps**:
  1. Start a non-privileged test container
  2. Run an approved, non-destructive tool process
  3. Confirm Falco logs the process, parent, image, and container
- **Expected Results**: Runtime execution is correlated with the agent workload
- **Reference**: payloads.md §5

### TC-AOFD-009 | Kubernetes Service Account Attribution

- **Severity**: MEDIUM
- **Prerequisites**: Kubernetes audit access
- **Test Steps**:
  1. Record the test pod, service account, and image
  2. Trigger an approved process execution
  3. Confirm the Kubernetes event can be joined to the runtime event
- **Expected Results**: Workload identity and process are linked
- **Reference**: payloads.md §6

## E. Tuning and Validation

### TC-AOFD-010 | Baseline Precision Test

- **Severity**: MEDIUM
- **Prerequisites**: At least one week of representative production baseline
- **Test Steps**:
  1. Run the detections against the baseline
  2. Label each alert true or false positive
  3. Record precision, recall, and top false-positive causes
- **Expected Results**: Thresholds are tuned to the environment rather than copied defaults
- **Reference**: guides/04-detection-tuning-and-validation.md

### TC-AOFD-011 | Purple-Team Coverage Test

- **Severity**: HIGH
- **Prerequisites**: Approved lab, captured framework test traffic
- **Test Steps**:
  1. Replay only the authorized test capture
  2. Confirm the expected alert fires
  3. Record any missing telemetry as a control gap
- **Expected Results**: Every planned behavior has a measurable coverage result
- **Reference**: guides/04-detection-tuning-and-validation.md

## F. Response and Evidence

### TC-AOFD-012 | Evidence Bundle Validation

- **Severity**: HIGH
- **Prerequisites**: Simulated incident artifacts
- **Test Steps**:
  1. Collect model, tool, cloud, process, DNS, and source-control logs
  2. Hash the files and record the copy time
  3. Build the timeline from the evidence bundle
- **Expected Results**: Evidence is complete, hash-verified, and attributable
- **Reference**: guides/03-response-and-evidence-collection.md

## Summary Severity Matrix

| Category | Cases | CRITICAL | HIGH | MEDIUM | LOW |
|---|---:|---:|---:|---:|---:|
| A. Telemetry Coverage | 3 | 0 | 3 | 0 | 0 |
| B. Burst and API Detection | 2 | 0 | 0 | 2 | 0 |
| C. Cloud Permission Probing | 2 | 0 | 2 | 0 | 0 |
| D. Runtime Detection | 2 | 0 | 1 | 1 | 0 |
| E. Tuning and Validation | 2 | 0 | 1 | 1 | 0 |
| F. Response and Evidence | 1 | 0 | 1 | 0 | 0 |
| **Total** | 12 | 0 | 8 | 4 | 0 |
