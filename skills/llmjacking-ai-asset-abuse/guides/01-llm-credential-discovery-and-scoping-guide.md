# LLM Credential Discovery and Scoping Guide

> Companion to `llmjacking-ai-asset-abuse/SKILL.md`. How to find exposed LLM credentials and determine their real blast radius without unnecessary inference spend.

## 1. Where LLM Keys Actually Leak

| Source | Typical Exposure | Check |
|---|---|---|
| Git history | Deleted `.env`, notebooks, test fixtures | `git log --all -p -S 'api_key'` |
| Frontend bundles | Keys accidentally embedded for "serverless" demos | grep the built JS for provider prefixes |
| CI/CD logs | Unmasked secret variables in debug logs | Search pipeline logs for `sk-`, `AIza`, `hf_` |
| Container images | `.env` copied into a layer | `dive` or layer-by-layer tar inspection |
| Wiki / tickets | "Temporary" keys in runbooks and pastes | Search knowledge base and issue tracker |
| Secret stores | Overbroad read permissions | Enumerate who can read each LLM secret |
| Infostealer data | Stolen workstation or developer credentials | Threat-intelligence feeds, validated only by the owner |
| Mobile and desktop apps | Strings and embedded config | Static strings plus runtime hooks |

## 2. Discovery Workflow

1. Inventory every provider in use: OpenAI, Anthropic, Azure OpenAI, Vertex, Bedrock, Cohere, Hugging Face, and internal gateways.
2. Run verified secret scanning. Prefer verified detectors because high-entropy strings cause false positives.
3. Search historical commits, all branches, and tags; old keys are often still valid.
4. Search artifacts: images, packages, notebooks, export files, and notebook outputs.
5. For each finding, record provider, prefix, first-seen commit, affected service, and likely owner.

```bash
trufflehog git file://. --only-verified --concurrency 4
gitleaks detect --source . --report-path llm-leaks.sarif
git log --all -p -S 'sk-' -- '*.py' '*.ipynb' '*.env*'
```

## 3. Authorized Validation

Only validate a key when the owner has issued or approved it for the assessment.

| Provider | Cheapest validation | Notes |
|---|---|---|
| OpenAI-compatible | `GET /v1/models` | No generation cost; reveals scope |
| Anthropic | 1-token message | Model list may not be public |
| Azure OpenAI | deployment enumeration | Key plus endpoint required |
| Vertex / Bedrock | endpoint and model listing | Requires cloud identity |
| LiteLLM / OneAPI | `GET /health`, `GET /v1/models` | May expose many upstream providers |

Record the response status, model list, key metadata, restrictions, and expiry. A model-list call is usually enough to prove exploitability.

## 4. Scoping the Blast Radius

Answer these questions before reporting:

1. **Identity**: Which user, service account, project, or organization does the key represent?
2. **Restrictions**: Are model, endpoint, IP, referrer, or budget restrictions present?
3. **Assets**: Can it read files, fine-tunes, assistants, embeddings, or logs?
4. **Escalation**: Can it mint new keys or modify quotas?
5. **Tenancy**: Does it cross project, organization, or tenant boundaries?
6. **Cost**: What are RPM/TPM limits and observed spend?
7. **Detection**: Is usage attributed to a workload or an anonymous key?

## 5. Measuring Cost Safely

- Read rate-limit and usage endpoints first.
- If generation is required, use one request with `max_tokens=1`.
- Compute exposure from limits, not from load testing:

```text
monthly_exposure ≈ RPM × 60 × 24 × 30 × (requests that fit TPM budget) × cost_per_request
```

Always state assumptions: whether the attacker would hit TPM before RPM, which model tier, and whether the provider enforces a hard budget cap.

## 6. Evidence Rules

- Store the key hash, never the key, in the report.
- Redact key patterns from every exported request and response.
- Preserve the model-list response as proof of scope.
- Record timestamp, source system, and authorization reference for each validation.
- Distinguish confirmed findings from exposure without validation.

## 7. Reporting

A complete LLM credential finding includes:

- Where the key was exposed and for how long
- Provider, key type, restrictions, and expiry
- Models and assets reachable
- Projected financial exposure with assumptions
- Whether usage is currently anomalous
- Remediation: revoke, rotate, restrict, move to workload identity, add budget cap and attribution
