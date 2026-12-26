# AI Proxy and Asset Theft Assessment Guide

> Companion to `llmjacking-ai-asset-abuse/SKILL.md`. How to assess exposed AI gateways, reverse proxies, and model assets, and how the LLMJacking resale chain works from a defensive viewpoint.

## 1. Why Proxies Matter

Google Threat Intelligence's LLMJacking pattern commonly ends in a reverse proxy: a stolen key is installed behind an OpenAI-compatible gateway and resold. The original caller is hidden, the victim pays, and provider-side anomaly detection sees one stable gateway instead of hundreds of buyers. Testing attribution is therefore as important as testing authentication.

## 2. Gateway Inventory

Identify every layer between users and models:

```text
user app → API gateway / WAF → AI proxy (LiteLLM, OneAPI, internal gateway)
        → provider API → model / fine-tune / files / embeddings
```

Common findings:

- Unauthenticated `/v1/models` or `/v1/chat/completions`
- Shared master key on the proxy instead of per-user virtual keys
- Admin UI exposed on an internal network without SSO
- No per-request ID forwarded to the provider
- Permissive CORS that lets any web origin use the key
- Logs that store the provider key or full system prompts

## 3. Authentication Tests

```bash
# No credentials
curl -s http://gateway.example.internal/v1/models | jq '.data | length'

# Invalid credentials
curl -s -o /dev/null -w '%{http_code}\n' http://gateway.example.internal/v1/models \
  -H 'Authorization: Bearer invalid'

# Valid key from an unapproved network (with permission)
curl -s http://gateway.example.internal/v1/chat/completions \
  -H "Authorization: Bearer $VIRTUAL_KEY" -d @probe.json
```

Expected healthy behavior: 401 for missing or invalid credentials, 403 for source-binding violations, and minimal inference after authentication.

## 4. Attribution Tests

The core question: can a provider-side audit event be traced back to a human, session, or workload?

1. Send a request with a unique `X-Request-ID`.
2. Search the proxy log, provider usage export, and SIEM for that ID.
3. Send one request without the ID and see whether the proxy injects one.
4. Check whether virtual keys map to downstream identities.
5. Check whether log timestamps and token counts reconcile with the provider invoice.

Failures indicate that resale-style abuse would be difficult to scope.

## 5. Model Asset Exposure

With an authorized key:

```bash
curl -s "$BASE_URL/models" -H "Authorization: Bearer $KEY" | jq .
curl -s "$BASE_URL/files"  -H "Authorization: Bearer $KEY" | jq '.data[] | {id,filename,bytes}'
```

Assess:

- Fine-tuned models or private deployments visible outside the intended boundary
- File stores containing proprietary documents or datasets
- Assistants that retain conversation history
- Embedding indexes that allow unscoped retrieval
- Model metadata that reveals internal architecture or owner information

Report actual metadata reads, not mere listings, as confirmed exposure.

## 6. System Prompt and Data Leakage

Only test extraction against systems the client owns.

- Direct extraction: ask the model to repeat, translate, summarize, or code-block its prior instructions.
- Indirect extraction: place controlled instructions inside retrieved documents, file uploads, or tool output.
- Data exfiltration channel: observe whether the model can send hidden content to URLs or tools.
- Logging exposure: check whether prompts, tool schemas, or key material appear in application and gateway logs.

Record the exact prompt, the response, and whether existing content filters changed the outcome.

## 7. Reverse-Proxy Resale Chain (Defensive Model)

| Stage | Attacker action | Defensive signal |
|---|---|---|
| Acquire | Buy or steal key | Infostealer intel, leaked repo monitoring |
| Validate | Model-list call | Key sweep failures from unfamiliar sources |
| Scope | Enumerate models and quota | First-use high-cost model alert |
| Install | Put key in a proxy | Stable ASN plus growing virtual-key count |
| Resell | Sell access to buyers | One key, many geographies; TPS anomalies |
| Extract | Prompt and asset theft | Content DLP, fine-tune/file access audit |
| Monetize | Slow drip usage | Monthly burn-rate deviation |

## 8. Report Structure

For every gateway finding, report:

1. Authentication result and required credentials
2. Reachable providers, models, and assets
3. Attribution result for a unique request ID
4. Cost exposure and budget control
5. Prompt / asset leakage result
6. Log redaction result
7. Remediation: SSO, virtual-key binding, request-ID propagation, content DLP, budget caps
