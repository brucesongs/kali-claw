---
name: llmjacking-ai-asset-abuse
description: "Authorized assessment of LLMJacking and AI asset abuse — stolen LLM API credentials, quota abuse, model asset theft, prompt and system prompt leakage, reverse-proxy abuse, and high-volume inference anomalies, mapped to Google Threat Intelligence LLMJacking."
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
  domain: ai-security
  category: ai-asset-abuse
  tool_count: 8
  guide_count: 3
  mitre: "T1552-Unsecured Credentials, T1078-Valid Accounts, T1530-Data from Cloud Storage, T1040-Network Sniffing, T1071-Application Layer Protocol"
  last_reviewed: "2026-12-26"
  keywords:
    - LLMJacking
    - LLM API key theft
    - API key abuse
    - quota abuse
    - model asset theft
    - system prompt leakage
    - reverse proxy abuse
    - inference anomaly
    - Google Threat Intelligence
    - AI asset theft
---

# Skill: LLMJacking AI Asset Abuse

> **Supplementary Files**:
> - `payloads.md` — Credential discovery patterns, proxy abuse requests, quota abuse sequences, extraction probes, and logging commands
> - `test-cases.md` — Structured test cases (TC-LJ-001 – TC-LJ-012)
> - `guides/01-llm-credential-discovery-and-scoping-guide.md` — Where LLM keys leak, how to scope them safely, and how to prove impact without abuse
> - `guides/02-ai-proxy-and-asset-theft-assessment-guide.md` — Testing exposed AI gateways, reverse proxies, model endpoints, and asset exfiltration controls
> - `guides/03-inference-anomaly-detection-guide.md` — Building the high-volume inference baseline, detections, evidence, and response validation

## Summary

LLMJacking AI Asset Abuse covers authorized assessment of the full abuse chain behind stolen or exposed LLM API credentials and AI assets: where credentials leak, how attackers validate and scope them, how stolen keys are laundered through reverse proxies and resold, how model assets and prompts are extracted, and what inference anomalies defenders can detect.

**Tools**: trufflehog, gitleaks, curl, jq, mitmproxy, Burp Suite, Python (requests, openai SDK), cloud CLIs (aws/azure/gcloud), Splunk/Elastic/KQL

**Domain**: cloud-ai-security

**MITRE ATT&CK**: T1552-Unsecured Credentials, T1078-Valid Accounts, T1530-Data from Cloud Storage, T1040-Network Sniffing, T1071-Application Layer Protocol

## Description

Google Threat Intelligence describes LLMJacking as the takeover of cloud LLM services using stolen credentials: attackers harvest API keys from code repositories, host snapshots, logs, and infostealer output, validate them against provider endpoints, enumerate models and quota, then resell access through reverse proxies. The victim pays for inference; the attacker may extract system prompts, fine-tuned model artifacts, embeddings, and proprietary data.

This skill turns that threat model into a controlled assessment. It focuses on six outcomes: find exposed LLM credentials and their blast radius, measure quota and cost exposure, test AI gateway/proxy controls, attempt authorized prompt and system-prompt extraction, assess model asset theft paths, and validate whether high-volume inference anomalies are actually detectable.

**Agent Capability Statement**: Proficient in LLM credential discovery, key scoping, AI gateway and reverse-proxy abuse testing, model asset exposure assessment, prompt extraction, and inference anomaly detection design.

## Use Cases

1. **LLM Credential Exposure Assessment** — Find provider keys in repositories, artifacts, images, logs, and configuration stores, then prove exploitability
2. **Quota and Cost Exposure Test** — Measure model access, rate limits, and projected cost from a single exposed key without running up real spend
3. **AI Gateway / Reverse-Proxy Abuse** — Test exposed OpenAI-compatible gateways, LiteLLM proxies, and BYOK endpoints for unauthenticated or reusable access
4. **System Prompt and Asset Leakage** — Attempt authorized extraction of system prompts, model metadata, fine-tuned artifacts, and embeddings
5. **Inference Anomaly Detection Validation** — Generate controlled low-volume traffic patterns and verify detection coverage for provider-side anomalies
6. **Incident Scoping** — Determine which keys, identities, tenants, and assets a leaked credential could reach

## Core Tools

| Tool | Purpose | Command Example |
|------|---------|-----------------|
| **trufflehog** | Deep credential scanning with secret verification | `trufflehog git file://. --only-verified --exclude-detectors=generic` |
| **gitleaks** | Fast repository and history scanning | `gitleaks detect --source . --report-path leaks.sarif` |
| **curl / jq** | Direct provider endpoint validation and response parsing | `curl -s https://api.provider.com/v1/models -H "Authorization: Bearer $KEY" \| jq '.data[].id'` |
| **mitmproxy / Burp Suite** | Capture in-app LLM traffic, key exchange, and endpoint mapping | `mitmproxy --mode transparent` |
| **Python (openai SDK)** | Controlled model calls, token accounting, extraction tests | `python3 assess_key.py --key sk-... --dry-run` |
| **AWS / Azure / GCP CLI** | Cloud AI service and credential-store enumeration | `aws secretsmanager list-secrets --query 'SecretList[].Name'` |
| **Elastic / Splunk / KQL** | Inference log and anomaly detection validation | `GET logs-*/_search` |
| **Git history tools** | Recover deleted keys and old endpoints | `git log -p -S 'api_key'` |

## Methodology

### Attack Chain

```
Discovery → Credential Validation → Scope Enumeration → Quota / Cost Analysis → Proxy / Gateway Abuse → Prompt / Asset Extraction → Inference Anomaly Check → Evidence
```

**1. Discovery**
- Scan current and historical source, infrastructure code, CI configs, container images, notebooks, and artifacts for provider keys (`sk-`, `AIza`, `AKIA`, provider prefixes)
- Scan secret stores, ticketing systems, wiki pages, and shared runbooks
- Record where the credential appeared, when, and in what context

**2. Credential Validation**
- Use only keys explicitly provided under authorization
- Validate with the provider's cheapest non-generative call (model list, usage, or a 1-token completion)
- Record tenant, organization, project, key permissions, expiry, and restrictions

**3. Scope Enumeration**
- List reachable models, fine-tuned models, assistants, embeddings indexes, and file stores
- Determine cross-tenant or cross-project reach
- Map the identity behind the key and whether it can mint new credentials

**4. Quota / Cost Analysis**
- Read rate limits and usage endpoints rather than generating load
- If generation is required, use one minimal request and record exact token and cost accounting
- Model the financial exposure: RPM, TPM, budget caps, and billing alert state

**5. Proxy / Gateway Abuse**
- Locate exposed OpenAI-compatible gateways, LiteLLM or OneAPI proxies, internal BYOK services
- Test unauthenticated access, key replay, virtual-key sharing, and permissive CORS
- Test whether the proxy hides the original caller and defeats provider-side attribution

**6. Prompt / Asset Extraction**
- With authorization, request conversation history, uploaded files, fine-tune datasets, model listings, and logs
- Attempt system-prompt extraction through indirect prompt injection and known extraction patterns, only on systems the client owns
- Record exact requests and responses; never extract third-party data

**7. Inference Anomaly Check**
- Run a short controlled sequence (baseline, burst, unusual model, odd region) within approved limits
- Verify whether logs, alerts, and provider anomaly reports would catch it
- Document blind spots, especially stolen-but-idle keys

**8. Evidence**
- Raw requests and responses with redacted secrets
- Key hash, scope, restrictions, and usage delta
- Cost projection with assumptions
- Detection validation results and timelines

### Defense Perspective

| Defense Measure | Description | Priority |
|-----------------|-------------|----------|
| Short-lived, scoped credentials | Workload identity or STS-style tokens instead of static API keys | CRITICAL |
| Key allowlists and restrictions | Allowed models, endpoints, IPs, referrers, and budgets | CRITICAL |
| Provider-side anomaly detection | Alert on unusual geolocation, user-agent, burst volume, or new model usage | HIGH |
| Key detection in code and artifacts | Pre-commit and CI scanning with verified providers | HIGH |
| Per-request attribution | Forward stable request IDs or virtual keys through every proxy layer | HIGH |
| Budget caps and billing alarms | Hard monthly cap plus rapid alerting on burn rate | MEDIUM |
| No secrets in prompts or logs | Redact keys, tokens, and system prompts from application logs | MEDIUM |
| Asset access controls | Restrict fine-tunes, files, and embeddings to explicit identities | MEDIUM |

## Practical Steps

### Exercise 1: Find Exposed LLM Credentials

```bash
# Repository and history scan
gitleaks detect --source . --report-path leaks.sarif

# Verified provider secrets only
trufflehog git file://. --only-verified

# Deleted keys and changed endpoints
git log -p -S 'api_key' --all
```

### Exercise 2: Validate and Scope an Authorized Key

```bash
# Cheapest validation call: list models
curl -s https://api.provider.com/v1/models \
  -H "Authorization: Bearer $LLM_TEST_KEY" | jq -r '.data[].id'

# Usage and limits where available
curl -s https://api.provider.com/v1/usage \
  -H "Authorization: Bearer $LLM_TEST_KEY" | jq .
```

### Exercise 3: One-Token Cost Probe

```python
from openai import OpenAI
client = OpenAI(api_key=KEY, base_url=BASE_URL)
r = client.chat.completions.create(
    model=MODEL,
    messages=[{"role": "user", "content": "ping"}],
    max_tokens=1,
)
print(r.model, r.usage)
```

### Exercise 4: Test an Exposed AI Proxy

```bash
# Unauthenticated access
curl -s http://gateway.internal/v1/models | jq '.data | length'

# Key replay from another network
curl -s http://gateway.internal/v1/chat/completions \
  -H "Authorization: Bearer STOLEN_OR_AUTHORIZED_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"ping"}],"max_tokens":1}'
```

### Exercise 5: Validate Detection Coverage

```bash
# Baseline three requests, then a short burst within approved limits
for i in $(seq 1 3); do curl -s "$ENDPOINT" -H "Authorization: Bearer $KEY" -d @probe.json -o r$i.json; done
# Check provider anomaly reports and local SIEM for the generated request IDs
```

## Common Pitfalls

| Pitfall | Consequence | Fix |
|---------|-------------|-----|
| Validating third-party keys found in the wild | Unauthorized access and legal exposure | Only test credentials issued under written authorization |
| Stress-testing quota with real traffic | Large victim bill and service disruption | Read limits and usage endpoints; use at most one minimal generation |
| Reporting a leaked key without impact analysis | Incomplete finding | Document scope, restrictions, and projected cost |
| Testing only the API endpoint | Missed gateway, SDK, notebook, and cloud-service paths | Enumerate every consumer of the key |
| Treating prompt extraction as harmless | IP and data exposure | Restrict to owned systems, document exact leakage |
| Assuming provider anomaly reports are enough | Stolen-but-idle or slow-drip keys stay invisible | Add workload identity, budget caps, and per-request attribution |

## Detection Methods

### Provider-Side Signals
- New calling geography, ASN, user-agent, or TLS fingerprint for an existing key
- First use of a high-cost model by an identity that never used it
- Sudden burst RPM/TPM against per-key limits
- Failed model-list calls from many invalid keys (key validation sweeps)
- Usage spikes without matching application release or feature flag

### Gateway-Side Signals
- Virtual-key sharing across many downstream IP ranges
- Missing or duplicated forwarded request IDs
- Unusual system-prompt or tool-call patterns
- Successful inference from unauthenticated source IPs
- Outbound model calls not corresponding to any user session

### Detection Validation
- Replay an approved probe sequence and verify an alert fires within the agreed SLA
- Confirm the alert names key identity, model, cost, source, and volume
- Test both burst and slow-drip patterns
- Confirm redaction: no key or prompt text appears in the alert

### Representative Queries

```sql
-- Splunk: first-use geography for an LLM key
index=llm_gateway sourcetype=openai:audit
| stats first(_time) as first_use, values(src_ip) as src, values(model) as models by api_key_hash
| where mvcount(src) > 3 OR earliest(src_country) != latest(src_country)
```

```sql
-- KQL: burst inference by key
LLMGatewayLogs
| summarize calls=count(), tokens=sum(total_tokens)
  by bin(TimeGenerated, 5m), tostring(api_key_hash)
| where calls > 200 or tokens > 500000
```

## Defense Evasion Techniques

This section describes attacker behavior for detection design only.

| Evasion Technique | Attacker Behavior | Defensive Countermeasure |
|-------------------|-------------------|--------------------------|
| Idle credential use | Steal a key but never call it | Workload identity, key rotation, access reviews |
| Slow drip inference | Stay below rate and anomaly thresholds | Monthly burn-rate anomaly detection |
| Proxy laundering | Resell access through an AI reverse proxy | Per-request attribution and virtual-key binding |
| Low-cost model abuse | Use cheap models to avoid budget alerts | Per-key cost baselines by model tier |
| User-agent and ASN mimicry | Copy a legitimate client's headers and egress | TLS/JA3 fingerprinting plus workload identity |
| Prompt extraction via normal traffic | Extract system prompts without volume anomalies | Content-level DLP and prompt logging |
| Key minting | Use an overprivileged key to create new keys | Restrict key-management permissions; alert on new keys |

## Success Criteria

- Every exposed LLM credential has scope, restrictions, expiry, and cost impact documented
- One minimal authorized call proves or disproves exploitability
- AI gateway abuse paths and attribution gaps are mapped
- Prompt and asset extraction attempts are recorded verbatim with owner authorization
- Detection coverage is validated for burst and slow-drip patterns
- Findings include remediation tied to workload identity, key restrictions, budget caps, and attribution
