---
name: username-enumeration
description: "OSINT username profiling only — cross-validate account existence across social platforms with Sherlock (breadth) and Maigret (depth). NOT a web login enumeration tool; for login-endpoint username oracles use web-auth-bypass (TC-B001) instead."
origin: openclaw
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
  domain: osint-recon
  tool_count: 6
  guide_count: 2
  mitre: "TA0043-Reconnaissance"
  keywords:
    - sherlock
    - maigret
    - username-enumeration
    - account-discovery
    - cross-validation
    - false-positive-control
    - osint
    - ndjson
    - evidence
    - opsec
  last_reviewed: "2026-12-15"
---

# Skill: Username Enumeration (Sherlock + Maigret Cross-Validation)

> **Supplementary Files**:
> - `payloads.md` — command catalogue for the dual-tool pipeline: installation, breadth pass, depth pass, report discovery, normalization with `jq`, control probes, proxies, and workbench evidence binding
> - `test-cases.md` — structured test cases (breadth pass, depth pass, join and classification, control probe, blocked-versus-absent, proxy routing, evidence binding, recursion guard) with severity levels
> - `guides/dual-tool-cross-validation.md` — how to join two different site databases and two different status vocabularies into one classification table
> - `guides/false-positive-control.md` — control probes, soft-404 traps, WAF and rate-limit handling, and the rules for promoting a candidate to a confirmed account

## Summary

Username enumeration skill domain covering account discovery and cross-tool verification.

**Tools**: Sherlock, Maigret, jq, curl, Tor, FlareSolverr

**Domain**: osint-recon

**MITRE ATT&CK**: TA0043-Reconnaissance

## Description

Answer one narrow question with evidence: **does an account with this username exist on this platform, and can I prove it?**

Two tools, two different jobs:

- **Sherlock** is the breadth pass. Roughly 400 social networks, one deterministic yes/no per site, a small status vocabulary, and an upstream false-positive exclusion list that is applied by default.
- **Maigret** is the depth pass. Ten thousand plus site records, the top 500 scanned by default, profile-data extraction, recursion on discovered identifiers, per-result confidence levels, and machine-readable exports.

The core rule of this skill: **a single tool's "Claimed" is a candidate, not a fact.** Both tools read public pages with heuristics that go stale as sites change. An account is promoted to *confirmed* only after a second, independent signal agrees and a control probe shows the site is not answering "yes" to everything.

This skill is built for agent pipelines: every step writes a machine-readable artifact, every classification is reproducible from those artifacts, and every confirmed account can be bound to a hashed evidence record in the kali-claw workbench.

### Relationship to `username-profiling`

The repository already ships `skills/username-profiling/`, which is a dossier-building skill (Maigret-first, HTML/PDF/graph reports, identity narrative). This skill is deliberately different:

| | `username-enumeration` (this skill) | `username-profiling` |
|---|---|---|
| Question | Does this account exist, and can I prove it? | Who is this person? |
| Output | machine-readable artifacts plus a classification table | human-readable dossier |
| Tool order | Sherlock breadth, then Maigret depth, then join | Maigret-first, optional cross-check |
| Verification | mandatory control probe and dual-tool agreement | recommended, not mandatory |
| Audience | agent pipeline, evidence store, report generator | analyst hand-off, client deliverable |

Run this skill first. Hand its confirmed set to `username-profiling` when a dossier is actually required — never the other way around, because a dossier built on unverified hits is the most expensive kind of wrong.

## Use Cases

- **Engagement recon**: confirm which accounts belong to a named in-scope identity before any social-engineering or impersonation analysis.
- **Attack-surface review for a client**: enumerate the client's own brand and executive handles to find abandoned, typosquatted, or impersonating accounts.
- **Incident response**: check whether a threat actor's handle is reused across platforms, with evidence that survives review.
- **Agent automation**: produce a deterministic, re-runnable artifact set that a pipeline can consume without parsing terminal output.
- **Pre-dossier triage**: decide whether a full identity investigation is worth the cost and the personal-data exposure.

## Core Tools

### Primary Tool — Sherlock (breadth)

- Version baseline: `0.16.0`, MIT licensed, maintained by the Sherlock Project.
- Coverage: 400 plus social networks; NSFW sites are excluded unless `--nsfw` is passed.
- Install: `pipx install sherlock-project` (`pip` or `uv` also work), `docker run -it --rm sherlock/sherlock`, or `dnf install sherlock-project`. Third-party packages for ParrotOS and Ubuntu 24.04 are reported broken upstream — prefer `uv` / `pipx` / `pip` or Docker.
- Status vocabulary per site (`QueryStatus`): `Claimed`, `Available`, `Unknown` (error during detection), `Illegal` (username not allowable on that site), `WAF` (request blocked, for example by Cloudflare).
- Detection strategies per site record: `message`, `status_code`, `response_url`, plus an optional `regexCheck` that marks a username `Illegal` when it cannot exist on that site.
- Upstream false-positive exclusions are downloaded and applied by default; `--ignore-exclusions` turns them off and may return more false positives.
- Site records carry `username_claimed` and `username_unclaimed` values for the project's own site-list maintenance. The query path does **not** issue an unclaimed-username control request, and `sites.py` regenerates the unclaimed value randomly at load time — so a control probe is the operator's job, not the tool's.
- Useful flags: `--site SITE_NAME` (repeatable), `--timeout` (default 60), `--proxy URL`, `--json JSON_FILE` (loads site data from a local file, a valid online JSON file, or an upstream PR number — this is an **input** option, not a result export), `--local`, `--nsfw`, `--print-all`, `--print-found`, `--no-color`, `--dump-response`, `--browse`, `--folderoutput`, `--output`, `--csv`, `--xlsx`, `--txt`, `--ignore-exclusions`, `--verbose`.
- Username patterns: `{?}` in a username is expanded to `_`, `-`, and `.`, so `user{?}name` checks similar handles in one run.
- Result files: `<username>.txt` is written only when `--txt` is passed (claimed URLs plus a total line). `--csv` writes `username,name,url_main,url_user,exists,http_status,response_time_s` for **every** site unless `--print-found` is used without `--print-all`, in which case only claimed rows are written. `--xlsx` writes the same data for Excel.

### Primary Tool — Maigret (depth)

- Coverage: 10,000 plus site records; the default run checks the top 500 by traffic, `-a` scans everything, `--tags` filters by category or country.
- Site database is refreshed from GitHub at most once every 24 hours, with an offline fallback to the bundled database.
- Install: `pip install maigret`, Snap, Docker (`soxoj/maigret:latest` for CLI, `soxoj/maigret:web` for the web UI), or a standalone Windows executable. Python 3.10 or newer.
- Recursion and pivoting: `--parse URL` extracts identifiers from a profile page and starts a recursive search; discovered usernames and ids are followed automatically; `--permute` generates variants from two or more inputs.
- Confidence: `--confidence` labels each claimed account `high`, `medium`, or `low` — extracted profile data or two page markers, a single marker or the username appearing on the page, or a status code alone.
- Reports: HTML, PDF, XMind, JSON (`ndjson` and `simple`), CSV, TXT, interactive D3 graph, Neo4j Cypher. `--keywords` highlights pages that mention given words.
- Status vocabulary per site (`MaigretCheckStatus`): `Claimed`, `Available`, `Unknown`, `Illegal`.
- **Report semantics that matter for automation**:
  - JSON reports (`ndjson` and `simple`) contain **claimed sites only** — a site that was not found or was blocked never appears.
  - The CSV report contains **every** site with `username,name,url_main,url_user,exists,http_status,error_reason`, which is the only machine-readable way to separate "not found" from "blocked".
  - In the ndjson export the per-site `status` field is an **object**, not a string: `{"username", "site_name", "url", "status", "ids", "confidence", "tags", "keywords", "keyword_match_status"}`. Filter with `.status.status == "Claimed"`, never with `.status == "Claimed"`.
  - Each ndjson line also carries the raw per-site result fields, including `sitename`, `url_user`, `url_main`, `http_status`, `rank`, `is_similar`, and `ids_data`.
- Agent invocation contract (from the project's own guidance): generate a machine-readable report and read the file, never the terminal — `maigret <user> -J ndjson -fo ./out --no-color --no-progressbar`. Add `--print-errors` to distinguish blocked checks from genuine not-found results.
- Control probe: search an impossible username on the same site, for example `maigret qzxvw93kfpl2 --site SiteName`.
- Transports: `--proxy`, `--tor-proxy socks5://127.0.0.1:9050`, `--i2p-proxy http://127.0.0.1:4444`. Maigret does not manage Tor or I2P daemons.
- Cloudflare bypass is experimental: `--cloudflare-bypass` hands matching sites to a local FlareSolverr instance (default port 8191) and only applies to site records whose `protection` field matches.
- `--ai` / `--ai-model` sends a Markdown summary of the results to an OpenAI-compatible endpoint and streams a short investigative summary; `--web 5000` starts the built-in web UI.
- Library use: `import maigret` exposes the same asynchronous search the CLI wraps.

### Companion Tools

- **jq** — normalization, joining, and classification of the two report formats.
- **curl** — independent single-site re-check when a candidate must be confirmed or rejected by hand.
- **Tor** — egress for full scans; mandatory for `.onion` targets.
- **FlareSolverr** — optional local service for Cloudflare-protected sites (experimental in Maigret).
- Out of scope here but adjacent: WhatsMyName and Holehe use different site lists and different detection logic; reach for them only when a platform is missing from both databases.

## Methodology

### Phase 0 — Authorization, Scope, and OPSEC Baseline

1. Confirm the lawful basis. An engagement authorizes systems; it does not automatically authorize profiling named individuals on personal platforms. Record who authorized what, in writing.
2. Write the username list down before touching a tool. Every extra handle multiplies requests and personal-data exposure.
3. Decide the egress path first: corporate egress is never acceptable for a full scan, because hundreds of sites will see it. Start Tor or a dedicated proxy before Phase 1.
4. Decide the budget: default scan (top 500 in Maigret, full list in Sherlock) or full scan (`-a`). A full scan is a deliberate cost decision, not a default.
5. Fix the working directory and the run label so artifacts from different runs never mix.

### Phase 1 — Breadth Pass with Sherlock

```bash
# Full status matrix: every site, including Available / Unknown / Illegal / WAF
sherlock <username> --csv --folderoutput ./out/sherlock --no-color --timeout 30
```

1. Do **not** pass `--print-found` in this phase: with `--print-found` alone the CSV keeps only claimed rows, and you lose the difference between "not found" and "blocked".
2. Read the `exists` column, not the terminal. `WAF` and `Unknown` are not negative results.
3. Keep the exclusions on. `--ignore-exclusions` is a debugging switch, not a collection switch.
4. For one platform, scope the run with `--site` instead of filtering afterwards.

### Phase 2 — Depth Pass with Maigret

```bash
# Machine-readable claimed detail plus the full per-site matrix
maigret <username> -J ndjson --csv -fo ./out/maigret --no-color --no-progressbar --print-errors
```

1. Discover the generated files instead of assuming names: `ls -1 ./out/maigret`.
2. Use the ndjson file for claimed detail and profile data; use the CSV file for the full matrix and `error_reason`.
3. Add `--confidence` when the result will be reported; add `-a` only when the budget decision in Phase 0 said so.
4. Add `--tags` to narrow by category or country instead of post-filtering a full scan.
5. Keep recursion bounded: `--parse` and discovered-identifier pivots can fan out. Fix a maximum depth and a maximum number of new handles before starting.

### Phase 3 — Cross-Validation and Classification

1. Normalize both sides to a common key. Site **names** differ between the two databases, so join on the URL host from `url_user`, lowercased with a leading `www.` stripped; fall back to a normalized name only when the host is missing.
2. Normalize the status vocabularies into four buckets: `claimed`, `available`, `blocked` (Sherlock `WAF`; Maigret `Unknown` with an error reason), `illegal` (username cannot exist on that site).
3. Classify every joined row:

| Class | Definition | Action |
|---|---|---|
| confirmed-high | both tools claim, control probe clean, Maigret confidence `high` or a manual re-check | may be reported |
| confirmed-medium | both tools claim, control probe clean, no profile data extracted | report as existing, make no profile claims |
| candidate | exactly one tool claims | never report as fact; re-check or drop |
| conflict | one tool claims, the other reports available | manual re-check mandatory |
| blocked | WAF, error, or rate limit on either side | not a negative result; retry later or drop |
| rejected | control probe fails, or the manual re-check shows a soft 404 | exclude and record why |

4. Record the join key and both raw statuses for every row, so the classification can be recomputed from artifacts alone.

### Phase 4 — False-Positive Control

1. For every row that would be reported, run a control probe on the same site with an impossible username:

```bash
maigret qzxvw93kfpl2 --site <SiteName> --no-color
sherlock qzxvw93kfpl2 --site <SiteName> --no-color
```

2. If the impossible username is also "claimed", the site's detection is broken for that pattern — reject the row and note the site.
3. Re-check anything you intend to act on with a single manual request. Auto-generated profile stubs, archived accounts, soft 404s, and impersonators all produce claimed results.
4. Treat a blocked site as unknown. Re-running later with a different egress is legitimate; recording it as "no account" is not.
5. Keep rejected rows in the artifact set with their reason. A deletion is not auditable; a rejection is.

### Phase 5 — Evidence Binding and Reporting

1. Keep the raw artifacts: Sherlock CSV, Maigret ndjson, Maigret CSV, and the control-probe output.
2. In the kali-claw workbench, run the tools through the argv-only wrapper so the raw output is archived and hashed:

```bash
kali-claw tool run --project <project-dir> --stage recon \
  --skill username-enumeration --tool maigret --tool-version <version-from-maigret---version> \
  --target <username> \
  --command "maigret <username> -J ndjson --csv -fo ./out/maigret --no-color --no-progressbar --print-errors" \
  --timeout 1800 --result-summary "claimed sites and full per-site matrix written to ./out/maigret"
```

3. Bind the classification table as evidence, with a judgement that matches the outcome — `asset-confirmed` only for confirmed rows, `informational` for candidates, `failure` when the run was blocked:

```bash
kali-claw evidence add --project <project-dir> --stage recon \
  --skill username-enumeration --tool maigret --tool-version <version> \
  --target <username> --command "dual-tool cross-validation of <username>" \
  --raw-output ./out/classification.tsv \
  --result-summary "N confirmed, M candidates, K blocked" \
  --judgement asset-confirmed
```

4. Submit the stage artifact through the broker rather than writing files directly:

```bash
kali-claw artifact submit --project <project-dir> --stage recon \
  --destination recon/username-enumeration.md --content "<report body>"
```

5. Report the split, not just the hits: confirmed count, candidate count, blocked count, and the list of sites that failed their control probe.

### Quick Selection Guide

| Scenario | Primary Approach | Alternative |
|---|---|---|
| Fast yes/no across popular platforms | `sherlock <user> --csv` | `maigret <user>` default top 500 |
| Maximum coverage | `maigret <user> -a` plus `sherlock <user>` | add WhatsMyName for missing platforms |
| One specific platform | `sherlock <user> --site <Site>` and `maigret <user> --site <Site>` | manual `curl` re-check |
| Profile data and confidence | `maigret <user> -J ndjson --confidence` | manual page review |
| Pivot from a known profile URL | `maigret --parse <URL>` with a depth cap | manual extraction, then Phase 1 |
| Username variants | `sherlock 'user{?}name'` and `maigret "first last" --permute` | hand-curated variant list |
| Cloudflare-protected sites | `maigret --cloudflare-bypass <user>` with FlareSolverr | drop those sites, record as blocked |
| Region-locked or sensitive targets | `--tor-proxy` for Maigret, `--proxy` for Sherlock | dedicated egress host |
| Blocked versus not found | Maigret CSV `exists` plus `error_reason`, Sherlock CSV `exists` | `--print-errors` on the terminal |
| Client-facing deliverable | hand the confirmed set to `username-profiling` | Maigret `--html` for a quick read |

## Defense Triple

### Defense Perspective

| Defense Measure | Description |
|---|---|
| **Handle reuse audit** | Enumerate your own brand and executive handles quarterly; abandoned accounts are the cheapest impersonation path. |
| **Pivot surface reduction** | Handles reused across corporate and personal platforms are exactly what the join in Phase 3 exploits; distinct handles per context break the chain. |
| **Profile metadata hygiene** | Bio, location, and outbound links are extracted verbatim by the depth pass; audit public profiles for stack, location, and internal project leaks. |
| **Impersonation monitoring** | A recurring dual-tool run on brand and executive names catches typosquatted accounts before customers do. |
| **Detection of enumeration against you** | Username-availability endpoints and profile lookups are the observable surface; rate-limit and alert on them. |
| **Investigator OPSEC** | A full scan exposes one egress IP to hundreds of sites; never run it from corporate egress. |
| **False-positive discipline** | A control probe is the difference between a finding and a rumor; require it before anything is published. |

## Detection Methods

### Username Enumeration Detection

- Bursts of profile-page reads for the same handle across unrelated platforms.
- Username-availability checks against registration or password-reset endpoints.
- Sequential probing of handle variants (`_`, `-`, `.` substitutions) from one source.
- A single source requesting hundreds of distinct platforms within minutes.

### SIEM Detection Rules

- Splunk: `index=web | stats count dc(uri_path) by src_ip | where count > 100`
- Alert on `/.well-known/`-adjacent profile lookups and on 404-heavy scanning patterns from one client.
- Endpoint telemetry: execution of `sherlock` or `maigret` binaries on corporate hosts, including inside containers.
- Egress telemetry: one host opening connections to hundreds of unrelated domains in a short window.

## Defense Evasion Techniques

### Username Enumeration Stealth

- Pace the run below per-platform rate limits; split the platform list across time windows.
- Route through Tor or a rotating proxy so no single egress sees the whole pattern.
- Prefer the default top-500 scan over a full scan unless coverage is required.
- Use the platform's sanctioned API where one exists instead of scraping profile pages.
- Re-run blocked sites later from different egress instead of hammering them now.

## Practical Steps

### Exercise 1 — Breadth Pass with a Full Status Matrix

```bash
mkdir -p out/sherlock
sherlock <username> --csv --folderoutput ./out/sherlock --no-color --timeout 30
column -s, -t < out/sherlock/<username>.csv | head -20
```

Expected: one row per site with `exists` in `Claimed / Available / Unknown / Illegal / WAF`.

### Exercise 2 — Depth Pass with Machine-Readable Reports

```bash
mkdir -p out/maigret
maigret <username> -J ndjson --csv -fo ./out/maigret --no-color --no-progressbar --print-errors
ls -1 out/maigret
```

Expected: an ndjson file with claimed sites only, and a CSV with every site plus `error_reason`.

### Exercise 3 — Read the ndjson Correctly

```bash
NDJSON=$(ls -1 out/maigret/*ndjson*.json | head -1)
jq -r '[.status.site_name, .url_user, (.status.confidence // "n/a")] | @tsv' "$NDJSON" | sort
```

Expected: one line per claimed site. If this returns nothing while the CSV shows claimed rows, the filter is wrong — `status` is an object, not a string.

### Exercise 4 — Normalize Both Sides to a Common Key

```bash
jq -r '[.url_user, .status.status] | @tsv' "$NDJSON" \
  | sed -E 's#https?://##; s#/.*##; s/^www\.//' | sort -u > out/maigret-hosts.tsv
awk -F, 'NR>1 {print $4 "\t" $5}' out/sherlock/<username>.csv \
  | sed -E 's#https?://##; s#/.*##; s/^www\.//' | sort -u > out/sherlock-hosts.tsv
comm -12 out/maigret-hosts.tsv out/sherlock-hosts.tsv
```

Expected: hosts claimed by both tools — the raw material for the confirmed classes.

### Exercise 5 — Control Probe on a Candidate

```bash
maigret qzxvw93kfpl2 --site <SiteName> --no-color
sherlock qzxvw93kfpl2 --site <SiteName> --no-color
```

Expected: not found. A claimed result here invalidates the candidate and flags the site's detection.

### Exercise 6 — Blocked Versus Not Found

```bash
awk -F, 'NR>1 {print $5 "\t" $7}' out/maigret/<username>.csv | sort | uniq -c | sort -rn | head
awk -F, 'NR>1 {print $5}' out/sherlock/<username>.csv | sort | uniq -c | sort -rn
```

Expected: a status histogram from each tool; `Unknown` with an error reason and `WAF` are blocked, not absent.

### Exercise 7 — Tor Routing for a Full Scan

```bash
tor &                                   # Maigret does not manage the daemon
curl --socks5-hostname 127.0.0.1:9050 https://api.ipify.org
maigret <username> -a --tor-proxy socks5://127.0.0.1:9050 -J ndjson -fo ./out/maigret-full --no-color
```

Expected: egress confirmed as Tor before the scan; a full scan that does not expose the operator's IP.

### Exercise 8 — Bind the Result as Workbench Evidence

```bash
kali-claw evidence add --project <project-dir> --stage recon \
  --skill username-enumeration --tool sherlock --tool-version <version> \
  --target <username> --command "sherlock <username> --csv --folderoutput ./out/sherlock" \
  --raw-output ./out/sherlock/<username>.csv \
  --result-summary "breadth pass complete" --judgement informational
```

Expected: an append-only evidence record whose hash matches the archived CSV.

## Reporting Formats

| Artifact | Source | Best For |
|---|---|---|
| Sherlock CSV | `--csv` | full per-site status matrix, `WAF` and `Unknown` visible |
| Sherlock XLSX | `--xlsx` | analyst review in Excel |
| Sherlock TXT | `--txt` | claimed URLs only, quick read |
| Maigret ndjson | `-J ndjson` | claimed detail, profile data, confidence, tags |
| Maigret simple JSON | `-J simple` | one nested document per username |
| Maigret CSV | `--csv` | every site plus `error_reason` — the blocked/absent split |
| Maigret HTML / PDF | `--html` / `--pdf` | client-facing read of the confirmed set |
| Maigret graph / Neo4j | `--graph` / `--neo4j` | relationship analysis after confirmation |
| Classification table | this skill | the actual deliverable: class, join key, both statuses, probe result |

## Proxies & Stealth

| Transport | Sherlock | Maigret |
|---|---|---|
| HTTP proxy | `--proxy http://host:port` | `--proxy http://host:port` |
| SOCKS5 proxy | `--proxy socks5://127.0.0.1:1080` | `--proxy socks5://127.0.0.1:1080` |
| Tor | `--proxy socks5://127.0.0.1:9050` | `--tor-proxy socks5://127.0.0.1:9050` |
| I2P | not supported | `--i2p-proxy http://127.0.0.1:4444` |
| Cloudflare bypass | not supported | `--cloudflare-bypass` with local FlareSolverr |

**OPSEC rules**:

- Never run a full scan from corporate egress.
- Rotate egress between usernames; one IP sweeping hundreds of platforms is trivially attributable.
- Tor and I2P daemons must be started first — neither tool manages them.
- Prefer the default scan; escalate to `-a` only with a written budget decision.
- Keep control-probe traffic on the same egress as the original run, otherwise the probe proves nothing.

## Safety Notes

- **Lawful basis first**: both tools read public pages, but correlating them into a profile is personal-data processing. GDPR, CCPA, PIPL, and equivalents put the obligation on the operator.
- **Scope is not implied**: a penetration test authorizes systems, not the personal accounts of employees. Get explicit authorization for named individuals.
- **Data minimization**: collect the handles you need, keep the raw artifacts only as long as the engagement requires, and encrypt them at rest.
- **No action on unverified rows**: candidates and conflicts must never appear in a deliverable as facts.
- **Rate and footprint**: a full scan sends thousands of requests from one identity; expect ISP throttling, WAF blocks, and operator-visible patterns.
- **No credential use**: this skill enumerates public accounts only. It never attempts authentication, and any discovered credential material must be reported and not used.
- **Respect the exclusions**: Sherlock's upstream false-positive exclusion list exists because those sites answer "yes" to everything; disabling it is a debugging action.

## Hacker Laws

- **Trust but Verify** — a claimed account is a hypothesis. The control probe and the second tool are what turn it into evidence.
- **Divergent Thinking First** — two databases, two detection strategies, two status vocabularies. Disagreement is information, not noise: it tells you which sites need a manual look.
- **First Principles** — the join key is the URL host, not the site name, because names are cosmetic and hosts are structural.
- **Assume Breach** — a site that claims an impossible username is a broken sensor. Trusting it contaminates every downstream conclusion.
- **Obscurity Is Not Security** — handle reuse is a human convenience; assume any public handle is linked to every other public handle until a control probe says otherwise.
- **Weakest Link Is Human** — the defense is handle hygiene and profile discipline, not blocking tools that only read public pages.

## Learning Resources

- **This skill's supplementary files**: `payloads.md`, `test-cases.md`
- **Guides**:
  - `guides/dual-tool-cross-validation.md` — joining two site databases and two status vocabularies into one classification table
  - `guides/false-positive-control.md` — control probes, soft 404s, WAF handling, promotion rules
- **Related skills**:
  - `skills/username-profiling/SKILL.md` — dossier building from a confirmed account set
  - `skills/osint/SKILL.md` — broader OSINT collection
  - `skills/recon-osint/SKILL.md` — active reconnaissance complement
  - `skills/social-intelligence/SKILL.md` — discourse analysis on confirmed accounts
  - `skills/safety-guard/SKILL.md` — authorization and handling guardrails
- **External resources**:
  - Sherlock: [github.com/sherlock-project/sherlock](https://github.com/sherlock-project/sherlock)
  - Sherlock site list: [sherlockproject.xyz/sites](https://sherlockproject.xyz/sites)
  - Maigret: [github.com/soxoj/maigret](https://github.com/soxoj/maigret)
  - Maigret docs: [maigret.readthedocs.io](https://maigret.readthedocs.io)
  - Maigret agent guidance: [maigret.readthedocs.io/en/latest/ai-agents.html](https://maigret.readthedocs.io/en/latest/ai-agents.html)
  - WhatsMyName: [github.com/webbreacher/whatsmyname](https://github.com/webbreacher/whatsmyname)
  - Holehe: [github.com/megadose/holehe](https://github.com/megadose/holehe)
  - OSINT Framework: [osintframework.com](https://osintframework.com)
- **Core system files**: `SOUL.md`, `TOOLS.md`, `IDENTITY.md`
