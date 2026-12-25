# Full-String Endpoint Extraction Guide

> Companion to `recon-osint/SKILL.md`. How to build a complete endpoint inventory from frontend assets — and why prefix whitelists fail.
> Grounded in the 2026-12-20 engagement: prefix filtering missed an integration namespace outside the expected prefixes, dropping coverage to 66% and hiding a critical private-key leak until a full-string pass.

## 1. The Failure Mode

A common shortcut is to extract endpoints by matching known prefixes (`/api/`, `/v1/`, `/admin/`). This fails when the application exposes a namespace you did not anticipate. In the 2026-12-20 engagement, an integration namespace was missed entirely; it contained an endpoint that returned application private keys.

## 2. Full-String Extraction

### 2.1 Collect All Assets

```bash
katana -u https://target -jc -d 3 | grep -E '\.(js|html|map)$' | sort -u > assets.txt
```

### 2.2 Extract Path-Like Strings

```bash
# From JS bundles
grep -ohE '"/[A-Za-z0-9_./{}:-]+"' bundles/*.js | tr -d '"' | sort -u > paths.txt

# From source maps
jq -r '.sources[]' app.js.map | sort -u >> paths.txt

# From HTML and inline config
grep -ohE '"/[A-Za-z0-9_./{}:-]+"' index.html >> paths.txt
```

### 2.3 Normalize and Dedupe

```bash
# Remove static assets, normalize template parameters
grep -vE '\.(js|css|png|jpg|svg|woff|ico|map)$' paths.txt \
  | sed -E 's/\$\{[^}]+\}/{id}/g' \
  | sort -u > endpoints.txt
```

### 2.4 Infer Methods

Search for `axios.get`, `fetch(`, `method:` near each path:

```bash
grep -oE '(get|post|put|delete|patch)\s*\(\s*"[^"]+"' bundles/*.js \
  | sed -E 's/.*\("//;s/"$//' | sort -u
```

## 3. Coverage Self-Check

Before declaring the inventory complete:

```bash
TOTAL=$(wc -l < endpoints.txt)
COVERED=$(wc -l < tested.txt)
echo "coverage: $COVERED / $TOTAL"
```

If coverage is below 100%, look for:

- Namespaces not matched by your prefix list
- Endpoints referenced only in source maps
- Endpoints constructed dynamically (`baseURL + path`)
- WebSocket or GraphQL endpoints

## 4. Why This Matters

| Prefix whitelist | Full-string extraction |
|---|---|
| Misses unknown namespaces | Captures every literal path |
| 66% coverage in the 2026-12-20 engagement | 100% after the full-string pass |
| Hides critical endpoints in new namespaces | Surfaces them |

## 5. Evidence Record

- Raw asset list
- Extracted endpoint list
- Coverage calculation
- The namespace that was missed (before/after)

## 6. Test Case

See `test-cases.md` TC-RECON-012.
