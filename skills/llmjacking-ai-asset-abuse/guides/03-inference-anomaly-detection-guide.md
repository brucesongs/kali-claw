# Inference Anomaly Detection Guide

> Companion to `llmjacking-ai-asset-abuse/SKILL.md`. How to build, test, and validate detection coverage for LLMJacking-style inference abuse.

## 1. Build the Baseline First

Anomaly detection is meaningless without a baseline. For each LLM key or virtual key, collect at least 30 days where possible:

- Requests per minute and per hour
- Prompt, completion, and total tokens
- Model distribution and cost
- Source IP, ASN, geography, and user-agent
- API path (`/models`, `/chat/completions`, `/embeddings`, `/files`)
- Status codes and error rates
- Unique request IDs

Key dimensions:

```text
api_key_hash × model × 5-minute window → calls, tokens, cost
api_key_hash × source_country / ASN → first use, distinct count
identity → first use of high-cost model, new geography, new user-agent
```

## 2. High-Value Detections

| Detection | Logic | Rationale |
|---|---|---|
| Key validation sweep | Many 401/404 model-list calls across keys | Attackers enumerate stolen keys |
| First-use geography / ASN | New source for an existing key | Stolen key used elsewhere |
| High-cost model first use | Identity never used this model tier | Quota abuse for resale |
| Burst RPM/TPM | Calls or tokens above per-key percentile | Automated abuse |
| Slow-drip burn rate | Monthly cost above baseline | Idle-to-low usage stolen key |
| Many virtual keys, one upstream | Virtual-key cardinality spike | Proxy resale |
| Unattributed inference | Provider calls without matching user session | Gateway misuse |
| Prompt DLP hit | Secrets or system-prompt content in requests | Logging or extraction issue |

## 3. Sample Queries

### Splunk

```sql
index=llm_gateway sourcetype=openai:audit
| bin _time span=5m
| stats count() as calls, sum(total_tokens) as tokens,
        values(src_country) as countries by api_key_hash, model, _time
| where calls > 200 OR tokens > 500000 OR mvcount(countries) > 2
```

### Elastic

```json
{
  "size": 0,
  "query": {"range": {"total_tokens": {"gte": 10000}}},
  "aggs": {
    "keys": {"terms": {"field": "api_key_hash"}},
    "models": {"terms": {"field": "model"}}
  }
}
```

### KQL

```sql
LLMGatewayLogs
| summarize calls=count(), tokens=sum(total_tokens)
  by bin(TimeGenerated, 5m), tostring(api_key_hash), Model
| where calls > 200 or tokens > 500000
| order by tokens desc
```

## 4. Controlled Validation

Never validate by hammering production quota. Use an approved sequence:

1. **Baseline**: three minimal requests at normal spacing.
2. **Burst**: ten requests at 0.5-second intervals with `max_tokens=1`.
3. **Unusual model**: one call to a higher-cost model, if authorized.
4. **Missing request ID**: one call without `X-Request-ID`.

Then verify:

- An alert fires within the agreed SLA.
- The alert identifies key, identity, model, source, volume, and cost.
- Ticketing or automation can revoke or restrict the key.
- The alert does not contain the key or prompt text.
- Both burst and slow-drip patterns are covered.

## 5. Log Design Requirements

| Field | Required | Reason |
|---|---|---|
| `api_key_hash` | Yes | Alert without leaking the key |
| `identity` / `virtual_key` | Yes | Attribution |
| `model` | Yes | Cost and model-theft analysis |
| `total_tokens` | Yes | Quota and cost anomalies |
| `request_id` | Yes | Cross-layer correlation |
| `src_ip`, ASN, country | Yes | First-use geography |
| `user_agent` | Yes | Client mimicry detection |
| `status_code` | Yes | Key sweeps and validation |
| Prompt text | No | Log content only with DLP and retention controls |

## 6. Provider-Side Signals to Correlate

- Usage reports that show geographies with no business presence
- New model consumption that does not match a release or feature flag
- Failed authentication bursts against key prefixes
- Sudden billing burn-rate acceleration
- Anomaly or abuse notifications from the provider

## 7. Gaps to Document

- Stolen but idle keys generate no inference signal; only rotation and access review find them.
- Proxies can hide geography behind one stable ASN; workload identity is required.
- Slow-drip abuse stays under burst thresholds; use monthly burn-rate baselines.
- Cheap-model abuse may avoid cost alerts; alert per model tier.
- Content extraction can look like normal traffic; content-level DLP is needed.

## 8. Metrics

Track detection coverage as:

```text
alert_coverage = validated detections / modeled attack behaviors
time_to_detect = alert timestamp - first anomalous request
attribution_rate = alerts containing identity and request_id / total alerts
false_positive_rate = non-malicious alerts / total alerts
```

A report should state which of the modeled LLMJacking behaviors are covered, partially covered, or blind, and the exact next control needed for each gap.
