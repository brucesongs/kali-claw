---
name: api-auth-signing-bypass
description: "Custom API signing and anti-replay testing — covering MD5+RSA, HMAC, and AES signature schemes, timestamp/nonce windows, signature bypass, short-lived token automation, and anti-scanner defenses that defeat standard tooling."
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
  domain: web-appsec
  category: api-security
  tool_count: 6
  guide_count: 4
  mitre: "T1078-Valid Accounts, T1539-Steal Web Session Cookie, T1552-Unsecured Credentials"
  last_reviewed: "2026-12-22"
  keywords:
    - API signing
    - apiSign
    - HMAC
    - RSA signature
    - AES
    - timestamp
    - nonce
    - replay
    - short-lived token
    - anti-scanner
    - custom client
---

# Skill: API Auth Signing Bypass

> **Supplementary Files**:
> - `payloads.md` — Signature generation snippets, bypass payloads, replay payloads, and token-refresh patterns
> - `test-cases.md` — Structured test cases (TC-SB-001 – TC-SB-012)
> - `guides/01-signature-scheme-identification-guide.md` — How to reverse the signing scheme from traffic, JS bundles, docs, and error messages
> - `guides/02-signature-bypass-matrix-guide.md` — Bypass tests: empty signature, algorithm downgrade, parameter order, encoding, duplicate parameters
> - `guides/03-short-lived-token-automation-guide.md` — Auto re-login, token cache, request queue, retry, and evidence persistence
> - `guides/04-anti-scanner-defense-guide.md` — Why standard scanners fail and how to build a custom client

## Summary

API Auth Signing Bypass covers the testing of APIs that reject standard tooling because every request requires a signature, a timestamp, and a nonce, and tokens live for seconds.

**Tools**: curl, httpie, Burp Suite, Python (requests + cryptography + pycryptodome), jq, mitmproxy

**Domain**: web-appsec

**MITRE ATT&CK**: T1078-Valid Accounts, T1539-Steal Web Session Cookie, T1552-Unsecured Credentials

## Description

Many enterprise APIs sit behind a signature layer: every request carries `sign`, `timestamp`, `nonce`, `appKey`, and a short-lived `token`. Standard scanners (nmap, sqlmap, ffuf, nuclei) send unsigned or stale requests and receive 401 for every path. The real test surface is invisible to them.

This skill covers the full chain: reverse the signing scheme from captured traffic and frontend JavaScript, build a signing client that produces valid requests, test the signature and replay controls for bypasses, and automate the client so it survives token expiry across hundreds of endpoints.

**Agent Capability Statement**: Proficient in signature-scheme identification, signing-client implementation, signature-bypass testing, replay-window analysis, and short-token automation.

## Use Cases

1. **Signed API Penetration Testing** — Test APIs behind `apiSign` (MD5+RSA), HMAC, or AES signing schemes where standard scanners fail
2. **Anti-Replay Assessment** — Measure timestamp tolerance, nonce reuse, and token binding
3. **Custom Test Harness** — Build a signing client that automates login, signing, retry, and evidence persistence
4. **API Gateway Red Team** — Assess whether the gateway's signature validation is the only defense and whether it can be bypassed
5. **Scanner-Augmentation** — Wrap existing tools (ffuf, nuclei) behind a signing proxy so their requests are accepted

## Core Tools

| Tool | Purpose | Command Example |
|------|---------|-----------------|
| **curl / httpie** | Raw request construction, header/body comparison | `curl -H "sign: ..." -H "timestamp: ..." https://target/api` |
| **Burp Suite** | Intercept legitimate requests, compare signed/unsigned responses | Match/replace on `sign`, `timestamp`, `nonce` |
| **Python (requests)** | Signing client, token refresh, batch execution | `python3 sign_client.py --target https://target --wordlist paths.txt` |
| **cryptography / pycryptodome** | RSA/HMAC/AES implementation and validation | `openssl dgst -sha256 -sign private.pem data.bin` |
| **jq** | Response diffing and field comparison | `jq -S . response.json` |
| **mitmproxy** | Capture mobile/desktop client traffic when the JS is unavailable | `mitmproxy --mode reverse:https://target` |

## Methodology

### Attack Chain

```
Recon → Scheme Identification → Signing Client → Bypass Matrix → Replay Window → Automated Coverage → Evidence
```

**1. Recon**
- Capture one legitimate request (browser, mobile app, or JS `fetch`/`axios` interceptor)
- Record every auth-related header and body field: `sign`, `timestamp`, `nonce`, `appKey`, `token`, `kid`, `alg`
- Note the token lifetime (observed, not documented)

**2. Scheme Identification**
- Inspect the frontend bundle for signing functions (`md5`, `HmacSHA256`, `RSA`, `CryptoJS`, `JSEncrypt`)
- Compare requests with one field changed at a time to infer which fields are signed
- Remove `sign` and observe the error message — it often names the required fields and the algorithm
- Check documentation, SDK samples, and Postman collections

**3. Signing Client**
- Implement the exact algorithm, including parameter sorting, URL encoding, and timestamp format
- Validate against a known-good request: same inputs → same signature
- Handle token refresh before expiry

**4. Bypass Matrix**
- Empty/missing signature
- Algorithm downgrade (RSA → none, HMAC → plaintext)
- Parameter order and duplicate parameters
- URL encoding and case variations
- Signature from a different endpoint/method
- Replay an old signature within/without the timestamp window

**5. Replay Window**
- Measure timestamp tolerance (try ±30s, ±5min, ±1h)
- Test nonce reuse: same nonce, same request, different times
- Test token binding: does the signature include the token?

**6. Automated Coverage**
- Wrap the signing client around a path list
- Re-login on 401, retry idempotent requests, persist every response
- Run the same matrix across all methods

**7. Evidence**
- Raw request/response for each bypass attempt
- The signing client and its validation record
- Timestamp/nonce experiment log

### Defense Perspective

| Defense Measure | Description | Priority |
|-----------------|-------------|----------|
| Server-Side Secret | HMAC key or RSA private key never shipped to the client; signing happens server-side | CRITICAL |
| Timestamp + Nonce | Tight window (≤60s), nonce stored with TTL, reject reuse | HIGH |
| Token Binding | Signature covers token/session, preventing cross-session replay | HIGH |
| Rate Limiting + Anomaly Detection | Per-key/per-IP limits, alert on signature-failure spikes | HIGH |
| Key Rotation | Short-lived keys, versioned `kid`, revocation | MEDIUM |
| Constant-Time Comparison | Prevent timing oracles on signature validation | MEDIUM |

## Practical Steps

### Exercise 1: Identify the Scheme from a Captured Request

```bash
# Capture a legitimate request
mitmproxy --mode reverse:https://target -p 8080

# Inspect headers and body
# Record: sign, timestamp, nonce, appKey, token
```

### Exercise 2: Build a Signing Client

```python
#!/usr/bin/env python3
"""Minimal signing client: MD5+RSA with timestamp and nonce."""
import hashlib, json, time, uuid, requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

PRIVATE_KEY = serialization.load_pem_private_key(open("private.pem", "rb").read(), password=None)
APP_KEY = "example-app-key"

def sign(payload: dict) -> dict:
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    ts = str(int(time.time()))
    nonce = uuid.uuid4().hex
    raw = f"{APP_KEY}{ts}{nonce}{body}".encode()
    sig = PRIVATE_KEY.sign(raw, padding.PKCS1v15(), hashes.SHA256())
    return {"appKey": APP_KEY, "timestamp": ts, "nonce": nonce,
            "sign": sig.hex(), "body": payload}

# Validate against a known-good request before using it at scale
```

### Exercise 3: Bypass Matrix

```bash
# Missing signature
curl -s -o /dev/null -w "%{http_code}" https://target/api/user -d '{}'

# Empty signature
curl -s -o /dev/null -w "%{http_code}" -H "sign: " https://target/api/user -d '{}'

# Old timestamp
curl -s -o /dev/null -w "%{http_code}" -H "sign: <valid>" -H "timestamp: 1600000000" \
     https://target/api/user -d '{}'
```

### Exercise 4: Replay Window

```bash
# Replay the exact same request twice
for i in 1 2; do
  curl -s -o /dev/null -w "%{http_code}\n" -H "sign: <valid>" \
       -H "timestamp: <ts>" -H "nonce: <nonce>" -d '<body>' https://target/api/user
done
```

### Exercise 5: Short-Token Automation

See `guides/03-short-lived-token-automation-guide.md` for the full harness (login, token cache, retry, evidence).

## Common Pitfalls

| Pitfall | Consequence | Fix |
|---------|-------------|-----|
| Guessing the algorithm from the header name | Wrong signatures, all 401 | Reverse from JS or differential analysis |
| Ignoring parameter sorting/encoding | Signature mismatch | Reproduce the exact canonicalization |
| Not handling token expiry | Requests fail mid-scan | Auto re-login on 401 |
| Reporting scanner 401s as "no auth" | False negatives | Build a signing client first |
| Bulk testing without throttle | Account lockout / WAF ban | Rate-limit and distribute |
| Testing replay with real user data | Privacy violation | Use test accounts and synthetic data |

## Detection Methods

### Signature Anomaly Detection

```sql
-- Splunk SPL: spike in signature failures per key
index=api_gateway signature_valid=false
| stats count by appKey, client_ip
| where count > 100
```

```yaml
# Sigma: nonce reuse
title: API Nonce Reuse Detected
logsource:
  product: api gateway
detection:
  selection:
    nonce: "*"
  condition: selection | count(nonce) by nonce > 1
  timeframe: 5m
```

### WAF / Gateway Alerts

- Alert when signature-failure rate per `appKey` exceeds baseline
- Alert when the same `nonce` appears more than once
- Alert when timestamp skew exceeds the configured window

## Defense Evasion Techniques

- **Mimic legitimate timing** — match the client's request interval; avoid burst patterns
- **Natural token rotation** — refresh tokens at the same cadence as the real client
- **Distribute across keys** — avoid a single key triggering rate limits
- **Avoid malformed payloads** — use realistic parameter values so validation errors don't stand out

## Hacker Laws

- **First Principles** — Reverse the algorithm from evidence, not from the header name
- **Trust but Verify** — Validate the signing client against a known-good request before scaling
- **Assume Breach** — Design the test assuming the key is already compromised; measure the blast radius
- **Divergent Thinking** — Try bypass, replay, and automation paths before concluding "the API is secure"

## Learning Resources

- OWASP API Security Top 10 — Broken Authentication, Broken Object Level Authorization
- RFC 6750 (Bearer Token), RFC 7519 (JWT)
- PortSwigger Web Security Academy — API testing
- Hash-length extension attacks and signature oracle research
