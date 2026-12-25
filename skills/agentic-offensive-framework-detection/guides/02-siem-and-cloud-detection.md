# SIEM and Cloud Detection Implementation

> Companion to `agentic-offensive-framework-detection/SKILL.md`. All examples are defensive and require local field mapping.

## 1. Field mapping first

Before deploying any query, map the local schema. Recommended normalized fields:

| Concept | ECS example | Splunk CIM example |
|---|---|---|
| Time | `@timestamp` | `_time` |
| User | `user.name` | `user` |
| Principal | `cloud.account.id`, `user.id` | `aws_account_id`, `user` |
| Runner | `process.entity_id`, `host.name` | `runner_id`, `host` |
| Session | `session.id` | `session_id` |
| Trace | `trace.id` | `trace_id` |
| Tool | `tool.name`, `tool.category` | `tool_name`, `tool_category` |
| Action | `event.action`, `event.code` | `eventName`, `action` |
| Outcome | `event.outcome`, `error.code` | `status`, `errorCode` |
| Source | `source.ip`, `source.domain` | `src_ip`, `src_domain` |
| Cloud API | `cloud.service.name`, `event.action` | `eventSource`, `eventName` |

## 2. Sigma design

Use Sigma for portable logic and ATT&CK mapping. For agentic detections, prefer aggregations over exact string matches:

- Count model calls by principal in a short timeframe
- Count tool calls by session
- Count IAM discovery events by cloud principal
- Join denied and successful events by principal
- Require a privileged tool category

Each rule should include false-positive notes, a medium or high level, and local validation evidence.

## 3. Elastic Security

### EQL sequence

Use sequences when the order matters:

```eql
sequence by user.name, process.entity_id with maxspan=10m
  [network where event.action == "model_api_call"]
  [process where event.action == "tool_call" and tool.category in ("shell", "http", "cloud")]
  [network where event.action == "cloud_api_call"]
```

### ES|QL threshold

Use ES|QL when the primary signal is volume:

```esql
FROM logs-agent_runtime*
| WHERE event.action == "tool_call"
| STATS calls = COUNT(*) BY user.name, session.id, bin(timestamp, 5m)
| WHERE calls > 30
```

## 4. Splunk

### API burst

```spl
index=ai_gateway sourcetype=model_api_call
| bin _time span=5m
| stats count AS calls, dc(model) AS models,
        dc(trace_id) AS traces, sum(token_count) AS tokens
    by _time, user, runner_id, source_ip
| where calls > 50 OR tokens > 500000
```

### IAM discovery

```spl
index=cloud sourcetype=aws:cloudtrail
| regex eventName="(?i)(listrole|listpolic|getpolic|simulateprincipal|listresource|getcalleridentity)"
| bin _time span=10m
| stats count AS discovery_calls,
        count(eval(if(isnotnull(errorCode), 1, 0))) AS denied_calls
    by _time, userName, sourceIPAddress, aws_account_id
| where discovery_calls > 20
```

### Process-to-tool correlation

```spl
index=edr OR index=agent_runtime
| eval join_key=coalesce(process.entity_id, runner_id)
| stats count, values(proc_name), values(tool_name), values(eventName)
    by join_key, user, _time
| where count > 30
```

## 5. Falco

Falco is useful for host and container behavior:

- Tool runner image
- Process parent and child
- Shell execution
- File writes followed by execution
- Network connection to model provider
- Privileged container or host mount

Example pattern is in `payloads.md` §5. Update image names, process names, and network sets to match the environment.

## 6. Cloud-native logs

### AWS CloudTrail

Focus on:

- `iam.amazonaws.com`
- `sts.amazonaws.com`
- `ec2.amazonaws.com`
- `s3.amazonaws.com`
- `lambda.amazonaws.com`
- Role, policy, and permission events
- `AccessDenied` followed by discovery or credential use

### Azure Activity Log and Entra ID

Focus on:

- Role assignment and directory reads
- Service principal activity
- Application registration or secret changes
- Unexpected management API calls

### Google Cloud Audit Logs

Focus on:

- IAM permission checks
- Service account activity
- Project and resource enumeration
- Unexpected API calls from a workload identity

## 7. Correlation keys

Use multiple keys when possible:

- Cloud principal ARN or object ID
- Pod UID and service account
- Process entity ID and parent
- Session ID
- Trace ID
- Source IP and network zone
- Repository commit
- CI run ID
- Change ticket

Do not rely only on user display name, which may be shared or changed.

## 8. Alert content requirements

An alert should include:

- Time window and count
- Principal, runner, and source IP
- Model and tool mix
- Cloud actions
- Top errors or denials
- Trace ID
- Baseline comparison
- Related change ticket, if any
- Evidence location

## 9. Deployment checklist

- Rule reviewed by a detection engineer
- Field mapping documented
- Tested against baseline
- Tested against authorized framework capture
- ATT&CK mapping validated
- False-positive notes documented
- Alert action and ownership assigned
- Rule and tests stored in version control
