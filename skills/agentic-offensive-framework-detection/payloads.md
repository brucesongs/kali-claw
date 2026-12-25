# Defensive Detection Payloads

These payloads are detection and evidence-collection artifacts only. They do not contain exploit code or operational attack instructions. Field names are normalized examples and must be mapped to local schemas before deployment.

## 1. Model API Burst

### Sigma pattern

```yaml
title: Agentic Framework Model API Burst
id: 00000000-0000-0000-0000-000000000000
status: experimental
description: Detects a short-window spike in model API calls from one identity or runner, consistent with an agentic offensive framework in an authorized environment.
logsource:
  category: application
  product: ai_gateway
detection:
  selection:
    category: model_api_call
  condition: selection | count() by principal > 50
  timeframe: 5m
falsepositives:
  - batch summarization
  - code generation pipelines
  - load tests
  - legitimate research jobs
level: medium
tags:
  - attack.discovery
  - attack.t1595
```

### Elastic EQL sequence

```eql
sequence by user.name, process.entity_id with maxspan=5m
  [network where event.action == "model_api_call" and user.name != null]
  [network where event.action == "model_api_call"]
  [process where event.action == "execution"]
```

### Splunk SPL

```spl
index=ai_gateway sourcetype=model_api_call
| bin _time span=5m
| stats count AS calls, dc(model) AS models, dc(trace_id) AS traces
    by _time, user, source_ip, runner_id
| where calls > 50 AND traces > 3
```

## 2. Cloud Permission Probing

### Sigma pattern

```yaml
title: Cloud Permission and Role Enumeration Burst
id: 00000000-0000-0000-0000-000000000001
status: experimental
description: Detects a cluster of permission, role, policy, and resource discovery calls from one cloud principal.
logsource:
  category: cloud_audit
  service: iam
detection:
  selection_action:
    eventName:
      - ListRoles
      - GetPolicy
      - GetPolicyVersion
      - ListAttachedRolePolicies
      - ListUserPolicies
      - SimulatePrincipalPolicy
  filter_baseline:
    user: "*ci-runner"
    errorCode: ""
  condition: selection_action and not filter_baseline | count() by user > 20
  timeframe: 10m
level: medium
tags:
  - attack.discovery
  - attack.t1526
```

### Splunk SPL

```spl
index=cloud sourcetype=aws:cloudtrail
| bin _time span=10m
| stats count AS discovery_calls,
        count(eval(match(lower(eventName), "role|policy|permission|simulate"))) AS iam_calls
    by _time, userName, sourceIPAddress, aws_account_id
| where iam_calls > 20
```

## 3. Denied-Then-Successful Discovery

```spl
index=cloud sourcetype=aws:cloudtrail
| transaction user, sourceIPAddress maxspan=30m
| where searchmatch("errorCode=AccessDenied")
  AND searchmatch("eventName=GetCallerIdentity OR eventName=ListRoles OR eventName=ListPolicies")
  AND searchmatch("errorCode=\"\"")
| table _time, user, sourceIPAddress, eventName, errorCode
```

## 4. Tool-Call Abuse Pattern

### Sigma pattern

```yaml
title: Agentic Tool-Call Burst with Privileged Tool
id: 00000000-0000-0000-0000-000000000002
status: experimental
description: Detects repeated tool calls, including shell, browser, HTTP, file, cloud, or credential tools, in a short period.
logsource:
  category: application
  product: agent_runtime
detection:
  selection:
    event.action: tool_call
    tool.category:
      - shell
      - browser
      - http
      - file
      - cloud
      - credential
  condition: selection | count() by session_id > 30
  timeframe: 5m
level: high
tags:
  - attack.execution
  - attack.t1059
```

### Elastic ES|QL

```esql
FROM logs-agent_runtime*
| WHERE event.action == "tool_call"
| STATS calls = COUNT(*) BY user.name, session.id, bin(timestamp, 5 minutes)
| WHERE calls > 30
```

### jq triage

```bash
jq -c 'select(.event.action == "tool_call") |
  {time:.timestamp, session:.session.id, user:.user.name,
   tool:.tool.name, category:.tool.category, status:.tool.status}' \
  agent-runtime.jsonl | sort
```

## 5. Falco Runtime Detection

### Falco macro template

```yaml
- macro: agentic_runtime
  condition: container.image.repository intersects
              (agent-runtime, pentest-agent, ai-tool-runner)

- macro: model_egress
  condition: >
    (fd.sip in (model_provider_ips) and fd.sport in (443))

- rule: Agentic Runtime Executes Tool Process
  desc: Detect a process spawned by an AI tool runner in a monitored container.
  condition: >
    spawned_process and container and agentic_runtime
    and proc.name in (python3, node, bash, sh, curl, wget)
  output: >
    Tool process (user=%user.name proc=%proc.name parent=%proc.pname
    container=%container.name image=%container.image.repository)
  priority: WARNING
```

## 6. Kubernetes Workload Correlation

```bash
kubectl get pods -A -o custom-columns=\
NAMESPACE:.metadata.namespace,POD:.metadata.name,SA:.spec.serviceAccountName,IMAGE:.spec.containers[0].image

kubectl get events -A --sort-by=.lastTimestamp |
  grep -Ei 'exec|spawn|tool|model|security'
```

## 7. Evidence Bundle Template

```text
case_id:
detected_at:
analyst:
environment:
authorization_reference:

artifacts:
  - source: model_gateway
    path:
    sha256:
    first_event:
    last_event:
  - source: agent_runtime
    path:
    sha256:
  - source: cloud_audit
    path:
    sha256:
  - source: process_or_edr
    path:
    sha256:
  - source: dns_or_proxy
    path:
    sha256:
  - source: source_control_or_ci
    path:
    sha256:

timeline:
  - time:
    actor:
    action:
    target:
    evidence_ref:

conclusion:
  observed:
  inferred:
  not_established:
```

## 8. Chain-of-Custody Hashing

```bash
mkdir -p evidence/logs
cp model-gateway.jsonl agent-runtime.jsonl evidence/logs/

find evidence -type f -print0 |
  xargs -0 shasum -a 256 > evidence/SHA256SUMS

cat evidence/SHA256SUMS
```

## 9. Query Unit Test Checklist

- Confirm the rule fires on captured authorized test traffic
- Confirm it does not fire on normal CI/CD and batch jobs
- Confirm the mapping is correct for the local schema
- Confirm the timeframe is retained long enough for detection
- Confirm the alert contains identity, trace, process, and target context
- Confirm escalation includes the evidence location

