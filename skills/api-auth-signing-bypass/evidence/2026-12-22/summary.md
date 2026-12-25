# Skill Creation — api-auth-signing-bypass

**Date**: 2026-12-22
**Trigger**: 2026-12-20 PAM engagement — standard scanners returned 401 on every path because the API required `apiSign` (MD5+RSA), a timestamp, and a nonce, with a token lifetime far shorter than advertised.
**Gap**: No existing SKILL covered custom-signed APIs; `api-security` covers JWT/BOLA/mass assignment but not signing schemes or anti-scanner defenses.

## Contents Created

| File | Lines | Purpose |
|---|---|---|
| `SKILL.md` | 267 | Summary, description, use cases, tools, methodology (attack chain + defense perspective), practical steps, pitfalls, detection, evasion, hacker laws, resources |
| `guides/01-signature-scheme-identification-guide.md` | ~90 | Reverse the scheme from traffic, JS bundles, and error oracles |
| `guides/02-signature-bypass-matrix-guide.md` | ~120 | Bypass matrix: missing/empty signature, algorithm downgrade, replay, duplicate parameters, canonicalization |
| `guides/03-short-lived-token-automation-guide.md` | ~130 | Auto re-login, token cache, request queue, signing proxy |
| `guides/04-anti-scanner-defense-guide.md` | ~80 | Why scanners fail and how to test anyway |
| `payloads.md` | 169 | Signature generation, bypass, replay, token refresh, proxy snippets |
| `test-cases.md` | 179 | TC-SB-001 – TC-SB-012 |

## Validation

- `python3 validation/skill-lint.py --skill api-auth-signing-bypass` → 0 error / 0 warning
- `python3 validation/skill-lint.py` → 141/141 passed, 0 error / 0 warning
- `PYTHONPATH=src python3 -m unittest tests.test_skills` → 11/11 OK
- Python snippets in all guides/payloads: `ast.parse` clean (0 syntax errors)

## Provenance

- Grounded in a 2026-12-20 authorized PAM engagement (archive withheld; no client identifiers recorded).
- No credentials, private keys, or client identifiers are included in this SKILL.
