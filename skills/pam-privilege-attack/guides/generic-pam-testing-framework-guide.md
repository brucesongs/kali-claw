# Generic PAM Testing Framework (Vendor-Agnostic)

> Companion to `pam-privilege-attack/SKILL.md`. A vendor-neutral testing framework for PAM systems that are **not** covered by the vendor-specific sections (CyberArk, BeyondTrust, Delinea, One Identity, ManageEngine, WALLIX, Devolutions, Xton).
> Grounded in the 2026-12-20 engagement against a custom/domestic PAM: 45 findings, 2 critical, 67 false positives eliminated.

## 1. Scope Boundary

This guide applies when the target is a PAM product **not** in the vendor list. It does **not** replace the vendor-specific playbooks; it provides the five-layer framework that the vendor playbooks assume.

| Vendor-specific | Generic (this guide) |
|---|---|
| Known API paths, credential formats, CVEs | Unknown API surface, custom crypto, custom auth |
| Tooling: vendor CLI, decryptors | Tooling: generic HTTP client, signing client, browser automation |
| Findings: vendor CVEs | Findings: design flaws, authorization gaps, crypto misuse |

## 2. The Five-Layer Framework

```
Authentication → Authorization → Retrieval → Brokering → Rotation
```

### Layer 1 — Authentication

Test items:

| # | Test | Why it matters |
|---|---|---|
| 1 | Default credentials (admin/admin, vendor defaults) | First foothold |
| 2 | Captcha bypass (empty `validCode`, type confusion, reuse) | Automated login |
| 3 | MFA enforcement and TOTP brute force | Second factor |
| 4 | SSO callback validation (CAS/OAuth/SAML) | Identity federation |
| 5 | Username/USBKey enumeration oracle | Targeted attacks |
| 6 | Account lockout policy (per-account vs per-IP) | Password spraying |
| 7 | Signature check order (before or after auth) | Bypass |
| 8 | Password encryption (client-side RSA? key in JS?) | Credential recovery |

### Layer 2 — Authorization

Test items:

| # | Test | Why it matters |
|---|---|---|
| 1 | Role matrix: admin vs operator vs auditor | Vertical escalation |
| 2 | Data scope: which accounts/assets a role may see | Horizontal escalation |
| 3 | Endpoint-level authorization (not just menu-level) | Hidden endpoints |
| 4 | Authorization before parameter validation | False positives |
| 5 | URL access-control rule modification | Defense weakening |
| 6 | Config backup trigger by low privilege | Data exposure |
| 7 | Announcement/template upload without auth | Arbitrary file delete |
| 8 | Audit log read permission | Intelligence gathering |

### Layer 3 — Retrieval

Test items:

| # | Test | Why it matters |
|---|---|---|
| 1 | Credential export endpoints (`ExtractPwd`, `exportExtractPwd`) | Core secret |
| 2 | Vault/sealed-store export | Bulk secret |
| 3 | Password display in UI vs API | Accidental leak |
| 4 | API keys and app secrets in responses | Integration abuse |
| 5 | Private keys in frontend bundle | Crypto bypass |
| 6 | Application list returning `privateKey` | Critical leak |
| 7 | Session recording download | Intelligence |
| 8 | Backup file download | Config leak |

### Layer 4 — Brokering

Test items:

| # | Test | Why it matters |
|---|---|---|
| 1 | Session proxy API authentication | Session hijack |
| 2 | Session replay after logout | Persistence |
| 3 | Jump host connection without authorization | Lateral movement |
| 4 | Session recording integrity | Evidence tampering |
| 5 | Concurrent session limits | Account sharing |
| 6 | Token binding to session | Replay |

### Layer 5 — Rotation

Test items:

| # | Test | Why it matters |
|---|---|---|
| 1 | Rotation failure leaves old credential valid | Persistence |
| 2 | JIT window overrun | Access extension |
| 3 | Credential reuse across targets | Lateral movement |
| 4 | Rotation logs missing | Detection gap |
| 5 | Manual rotation by low privilege | Denial of service |

## 3. Cross-Cutting Checks

### 3.1 Crypto

- Is the password encrypted client-side? Where is the key?
- Is the private key in the JS bundle? (see `secret-management-attack/frontend-bundle-secret-extraction-guide.md`)
- Is the signature algorithm MD5+RSA? Is the private key static?
- Are keys rotated? Is there a `kid`?

### 3.2 File Upload / Delete

- Can a low-privilege user upload/delete arbitrary objects?
- Is the path validated against a whitelist prefix?
- Can a backup file be deleted (evidence destruction)?

### 3.3 Audit Blind Spots

Which actions leave no log?

| Action | Should log | Common gap |
|---|---|---|
| Enumeration | Yes | "User not found" not logged |
| Authorization failure | Yes | 401/403 not logged |
| Credential export attempt | Yes | Only success logged |
| Config change | Yes | Before/after values not logged |
| Login failure | Yes | Only success logged |

### 3.4 API Surface

- Full path inventory from JS bundles (not a prefix whitelist)
- Method matrix per endpoint
- Pre-auth parser exposure
- Mass assignment on sensitive fields

## 4. Test Orchestration

1. **Recon**: enumerate the full API surface from JS bundles and captured traffic
2. **Auth**: obtain two accounts (admin + operator), measure token lifetime
3. **Matrix**: run the five-layer test items with the dual-account matrix
4. **Verify**: apply the valid-parameter rule; eliminate false positives
5. **Chain**: combine findings into attack chains
6. **Report**: prioritize by impact on credential confidentiality

## 5. Evidence Record

- Role matrix and authorized scope
- Request/response pairs for each finding
- Data-scope counts (authorized vs actual)
- Audit-log gaps with timestamps
- Attack-chain diagrams

## 6. Common Pitfalls

| Pitfall | Fix |
|---|---|
| Assuming the vendor playbook applies | Use the generic framework |
| Testing with one account | Use two roles |
| Reporting empty-parameter results | Valid-parameter retest |
| Ignoring the frontend bundle | Extract keys and endpoints |
| Trusting the advertised token lifetime | Measure it |

## 7. Test Cases

See `test-cases.md` TC-PM-G001 through TC-PM-G010.
