# Short-Lived Token Automation Guide

> Companion to `api-auth-signing-bypass/SKILL.md`. How to keep a signed client alive when tokens expire in seconds.

## 1. The Problem

Observed in the 2026-12-20 engagement: the advertised token lifetime was hours, but the observed lifetime was seconds. Standard scanners cannot log in, sign, and complete a request inside that window, so every request returned 401.

## 2. Harness Requirements

| Component | Responsibility |
|---|---|
| Login manager | Authenticate, solve captcha if needed, capture token |
| Token cache | Store token + expiry; refresh before use |
| Signer | Produce `sign`, `timestamp`, `nonce` per request |
| Request queue | Idempotent retry on 401, bounded concurrency |
| Evidence store | Persist every request/response with timestamps |

## 3. Reference Implementation

```python
#!/usr/bin/env python3
"""Signed API harness: login, sign, retry, persist."""
import hashlib, json, threading, time, uuid, requests
from dataclasses import dataclass, field

@dataclass
class Session:
    base: str
    token: str = ""
    expires_at: float = 0.0
    lock: threading.Lock = field(default_factory=threading.Lock)

    def login(self):
        r = requests.post(f"{self.base}/api/login", json={
            "username": "test", "password": "test", "captcha": solve_captcha()
        }, timeout=10)
        self.token = r.json()["token"]
        # Observed lifetime is shorter than the advertised one; refresh early
        self.expires_at = time.time() + 20

    def ensure(self):
        with self.lock:
            if time.time() >= self.expires_at - 2:
                self.login()

def sign(app_key, token, body):
    ts = str(int(time.time()))
    nonce = uuid.uuid4().hex
    raw = f"{app_key}{ts}{nonce}{token}{json.dumps(body, sort_keys=True, separators=(',', ':'))}"
    return {"appKey": app_key, "timestamp": ts, "nonce": nonce,
            "sign": hashlib.md5(raw.encode()).hexdigest()}

def call(sess, path, body):
    sess.ensure()
    headers = sign("APP_KEY", sess.token, body)
    headers["User-Token"] = sess.token
    r = requests.post(f"{sess.base}{path}", json=body, headers=headers, timeout=10)
    if r.status_code == 401:
        sess.login()
        return call(sess, path, body)  # retry once
    return r

def run(paths):
    sess = Session("https://target")
    sess.login()
    for path in paths:
        r = call(sess, path, {})
        print(path, r.status_code, len(r.text))
```

## 4. Token Lifetime Measurement

Do not trust the documented expiry. Measure it:

```bash
TOKEN=$(login | jq -r .token)
START=$(date +%s)
while true; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" -H "User-Token: $TOKEN" https://target/api/me)
  [ "$CODE" != "200" ] && { echo "token died after $(( $(date +%s) - START ))s"; break; }
  sleep 1
done
```

Set the refresh threshold to **observed lifetime minus 20%**, not the advertised value.

## 5. Concurrency and Throttling

- Limit concurrency to 2–4 requests per session
- Add jitter between requests
- Stop on repeated 401/403 to avoid lockout
- Use test accounts only; never real user data

## 6. Wrapping Existing Tools

If a tool cannot sign, put a signing proxy in front of it:

```
ffuf → http://127.0.0.1:8081 → signer adds headers → https://target
```

Implement the proxy with mitmproxy:

```python
# mitmproxy addon
import json, time, uuid, hashlib
class Signer:
    def request(self, flow):
        body = flow.request.get_text() or "{}"
        ts = str(int(time.time()))
        nonce = uuid.uuid4().hex
        raw = f"APP_KEY{ts}{nonce}{TOKEN}{body}"
        flow.request.headers["sign"] = hashlib.md5(raw.encode()).hexdigest()
        flow.request.headers["timestamp"] = ts
        flow.request.headers["nonce"] = nonce
        flow.request.headers["User-Token"] = TOKEN
```

## 7. Evidence

- Token lifetime measurement (observed vs advertised)
- The harness and its configuration
- Per-endpoint status codes and response sizes
- Any 401/403 patterns that indicate lockout or rate limiting

## 8. Common Pitfalls

| Pitfall | Fix |
|---|---|
| Trusting the advertised expiry | Measure it |
| Refreshing on every request | Cache and refresh before expiry |
| Retrying non-idempotent requests | Retry only GET/HEAD or use idempotency keys |
| High concurrency | Throttle to avoid lockout |
| Hardcoding credentials | Use environment variables and test accounts |
