# Signature Scheme Identification Guide

> Companion to `api-auth-signing-bypass/SKILL.md`. How to reverse a signing scheme from evidence instead of guessing.

## 1. Capture a Known-Good Request

Before anything else, capture **one** legitimate request from a real client:

- Browser DevTools → Network → copy as cURL
- Mobile app → mitmproxy or Frida
- Frontend JS → locate the `axios`/`fetch` interceptor that adds headers

Record every field:

| Field | Example | Role |
|---|---|---|
| `appKey` / `appId` | `0fc86726-...` | Key identifier |
| `timestamp` / `ts` | `1734672000` | Freshness |
| `nonce` | `a1b2c3...` | Uniqueness |
| `sign` / `signature` | `304502...` | Proof |
| `token` / `User-Token` | `uuid-v4` | Session |
| `kid` | `rsa-20260917` | Key version |
| `alg` | `RSA-OAEP-256` | Algorithm hint |

## 2. Reverse from the Frontend Bundle

Search the JS bundle for signing-related tokens:

```bash
# Extract all JS chunks
grep -oE 'src="[^"]+\.js"' index.html | sed 's/src="//;s/"//' > chunks.txt

# Search for signing primitives
grep -nE 'md5|sha256|HmacSHA|RSA|JSEncrypt|CryptoJS|sign\s*=|signature' *.js
```

Common patterns:

```javascript
// Pattern 1: MD5 + RSA
const raw = appKey + timestamp + nonce + JSON.stringify(body);
const sign = rsaSign(md5(raw));

// Pattern 2: HMAC
const sign = CryptoJS.HmacSHA256(raw, secret).toString();

// Pattern 3: sorted parameters
const params = Object.keys(args).sort().map(k => `${k}=${args[k]}`).join('&');
```

## 3. Differential Analysis

If the JS is minified or unavailable, infer the scheme by changing one field at a time:

1. Send the known-good request → 200
2. Change `timestamp` by +1s → if 200, timestamp is not signed or the window is loose
3. Change `nonce` → if 200, nonce is not signed
4. Change one body field → if 401, that field is signed
5. Reorder body keys → if 401, canonicalization is order-sensitive

Build a signed-field map:

| Field | Signed? | Evidence |
|---|---|---|
| `appKey` | Yes | Changing it → 401 |
| `timestamp` | Yes | Changing it → 401 |
| `nonce` | Yes | Changing it → 401 |
| Body fields | Partial | Only some fields affect the signature |

## 4. Error-Message Oracle

Remove the `sign` header and inspect the response:

```json
{"StatusCode": 400, "StatusDesc": "sign is required, alg=RSA-SHA256, timestamp skew <= 60s"}
```

Error messages often reveal:

- Required fields
- Algorithm
- Timestamp tolerance
- Nonce policy

## 5. Algorithm Confirmation

Confirm the algorithm by signing a known payload and comparing:

```python
# Try candidate algorithms and compare with the captured signature
candidates = ["md5", "sha1", "sha256", "sha512"]
for alg in candidates:
    digest = hashlib.new(alg, raw).hexdigest()
    # compare with captured signature after RSA decryption or direct comparison
```

If the signature is RSA, decrypt the `sign` with the public key and compare the digest. If it is HMAC, try the candidate secret with each hash.

## 6. Common Schemes

| Scheme | Header pattern | Canonicalization | Typical weakness |
|---|---|---|---|
| MD5+RSA | `sign` hex, `appKey` | `appKey+ts+nonce+body` | MD5 collisions, static private key |
| HMAC-SHA256 | `signature` base64 | sorted query + body | Weak secret, missing nonce |
| AES-CMAC | `sign` hex | fixed-width fields | Key reuse across apps |
| JWT | `Authorization: Bearer` | header.payload.signature | Algorithm confusion, `none` |
| OAuth1 | `oauth_signature` | normalized request | Timestamp window, nonce reuse |

## 7. Evidence Record

- Known-good request (redacted)
- Signed-field map
- Algorithm and canonicalization notes
- The signing client that reproduces the signature
