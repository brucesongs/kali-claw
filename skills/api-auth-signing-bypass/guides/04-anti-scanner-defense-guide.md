# Anti-Scanner Defense Guide

> Companion to `api-auth-signing-bypass/SKILL.md`. Why standard scanners fail against signed APIs, and how to test anyway.

## 1. Why Scanners Return 401

Standard tools send requests without the required signature, timestamp, and nonce:

| Tool | Why it fails |
|---|---|
| nmap | HTTP scripts do not implement application signatures |
| sqlmap | Cannot sign requests; every injection attempt is rejected before reaching the database |
| ffuf | Sends unsigned fuzz requests; 401 for every path |
| nuclei | Templates assume unsigned endpoints; signature errors look like "not vulnerable" |
| Burp Scanner | Requires a session handling rule to sign every request |

The result is a **false negative**: the API looks secure because the scanner never got past the front door.

## 2. Detection Signatures of a Signed API

- Every request carries `sign`, `timestamp`, `nonce`, `appKey`
- 401/403 responses mention "signature", "timestamp", or "nonce"
- Token lifetime is seconds, not hours
- The frontend bundle contains `md5`, `HmacSHA256`, `JSEncrypt`, or a custom `sign` function

## 3. Testing Strategy

### 3.1 Build the Client First

Do not run a scanner until you can produce a valid signed request. Validate against a known-good request.

### 3.2 Wrap the Scanner

Use a signing proxy (mitmproxy addon) so existing tools can be reused:

```
ffuf/nuclei/sqlmap → signing proxy → target
```

### 3.3 Limit the Scope

- Test authorization (BOLA) with the signed client
- Test injection with signed payloads
- Test replay and bypass separately
- Do not attempt DoS or high-rate fuzzing

### 3.4 Measure the Impact

If the signature is the only defense, document:

- Which endpoints are reachable only with a valid signature
- Whether the signature can be bypassed or replayed
- Whether the signing key is exposed in the frontend
- The blast radius if the key is compromised

## 4. Defensive Recommendations

| Control | Implementation |
|---|---|
| Server-side signing | Never ship the private key to the client |
| Short-lived tokens | 15–60 seconds, refresh endpoint |
| Nonce store | Redis with TTL, reject reuse |
| Timestamp window | ≤60 seconds |
| Rate limiting | Per key, per IP, per endpoint |
| Anomaly detection | Alert on signature-failure spikes |
| Key rotation | Versioned `kid`, revocation list |

## 5. Evidence

- A signed request that succeeds where the scanner failed
- The bypass/replay results (if any)
- The token lifetime measurement
- The list of endpoints that remain protected
