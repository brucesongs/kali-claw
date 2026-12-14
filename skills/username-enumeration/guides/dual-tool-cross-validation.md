# Dual-Tool Cross-Validation Guide

> Companion to `skills/username-enumeration/SKILL.md`.
> Purpose: turn two independent enumeration runs into one classification table that a reviewer can recompute from artifacts.

---

## 1. Why Two Tools

Sherlock and Maigret overlap, but they are not the same instrument:

| Dimension | Sherlock | Maigret |
|---|---|---|
| Site database | roughly 400 social networks | 10,000 plus site records, top 500 scanned by default |
| Default scope | full list (minus NSFW unless `--nsfw`) | top 500 by traffic; `-a` for everything |
| Detection strategies | `message`, `status_code`, `response_url`, optional `regexCheck` | per-site checkers with profile parsing and extraction |
| Status vocabulary | `Claimed`, `Available`, `Unknown`, `Illegal`, `WAF` | `Claimed`, `Available`, `Unknown`, `Illegal` |
| Profile extraction | none | ids, links, tags, confidence |
| False-positive exclusions | upstream list applied by default | database maintained with self-check tooling |
| Machine-readable result | CSV / XLSX (all sites) | ndjson / simple JSON (claimed only) plus CSV (all sites) |

The practical consequence: Sherlock is a fast, wide, shallow yes/no sweep; Maigret is a deeper sweep that also extracts profile data and labels confidence. Agreement between them is a much stronger signal than either alone, because their detection rules and their site records were written and maintained independently.

## 2. The Join Key

**Join on the URL host, not the site name.**

The two databases name the same platform differently — capitalization, spacing, and abbreviations vary. Hosts are structural: `https://www.github.com/<user>` and `https://github.com/<user>` normalize to `github.com`.

Normalization rules:

1. Parse the profile URL (`url_user` in both CSV formats; `url_user` or `status.url` in Maigret ndjson).
2. Lowercase the host.
3. Strip a leading `www.`.
4. Drop path, query, and fragment.
5. If the host is empty, fall back to a normalized site name and mark the row `name-joined` so it can be reviewed.

Never join on the raw URL: trailing slashes, `http` versus `https`, and locale subdomains will split one platform into several rows and hide agreement.

## 3. Status Mapping

Both vocabularies map into four buckets:

| Bucket | Sherlock | Maigret |
|---|---|---|
| claimed | `Claimed` | `Claimed` |
| available | `Available` | `Available` |
| blocked | `WAF`, `Unknown` | `Unknown` (with `error_reason` in the CSV) |
| illegal | `Illegal` (username cannot exist on that site) | `Illegal` |

Two rules that keep the table honest:

- **Blocked is not absence.** A `WAF` or `Unknown` row means the check did not complete. It must never be reported as "no account".
- **`Illegal` is not absence either.** It means the handle cannot exist on that platform by the site's own rules — useful for narrowing variant lists, useless as a negative finding about a person.

## 4. The Classification Model

| Class | Definition | Reporting rule |
|---|---|---|
| confirmed-high | both tools claim, control probe clean, Maigret confidence `high` or a manual re-check | may be reported as an existing account |
| confirmed-medium | both tools claim, control probe clean, no profile data extracted | report existence only; make no claims about profile content |
| candidate | exactly one tool claims and the other side is silent or absent from its database | never report as fact |
| conflict | one tool claims while the other reports available | manual re-check mandatory |
| blocked | either side blocked or errored | retry later from different egress, or drop as unknown |
| rejected | control probe fails, or manual re-check shows a soft 404 | exclude, and record the site and the reason |
| absent | both sides available or illegal | negative result for that platform |

The promotion rule in one line: **agreement plus a clean control probe plus (confidence or a manual look) equals confirmed.** Anything less stays a candidate.

## 5. Worked Example

Run:

```bash
sherlock <user> --csv --folderoutput ./out/sherlock --no-color --timeout 30
maigret <user> -J ndjson --csv -fo ./out/maigret --no-color --no-progressbar --print-errors
```

Sherlock CSV excerpt:

```text
username,name,url_main,url_user,exists,http_status,response_time_s
<user>,GitHub,https://github.com,https://github.com/<user>,Claimed,200,0.41
<user>,ExampleForum,https://exampleforum.com,https://exampleforum.com/u/<user>,WAF,403,1.92
<user>,PhotoHub,https://photohub.example,https://photohub.example/<user>,Available,404,0.33
```

Maigret ndjson excerpt (one line per claimed site, `status` is an object):

```json
{"sitename": "GitHub", "url_user": "https://github.com/<user>", "status": {"username": "<user>", "site_name": "GitHub", "url": "https://github.com/<user>", "status": "Claimed", "ids": {"fullname": "..."}, "confidence": "high", "tags": ["coding"], "keywords": [], "keyword_match_status": "No Keywords"}, "rank": 12}
```

Maigret CSV excerpt:

```text
username,name,url_main,url_user,exists,http_status,error_reason
<user>,GitHub,https://github.com,https://github.com/<user>,Claimed,200,
<user>,ExampleForum,https://exampleforum.com,https://exampleforum.com/u/<user>,Unknown,0,Connection reset by peer
<user>,PhotoHub,https://photohub.example,https://photohub.example/<user>,Available,404,
```

Joined table:

| host | maigret_status | maigret_confidence | sherlock_status | class |
|---|---|---|---|---|
| github.com | Claimed | high | Claimed | confirmed-high |
| exampleforum.com | Unknown | | WAF | blocked |
| photohub.example | Available | | Available | absent |

Reading the table:

- `github.com` is the only reportable row, and only after the control probe in `guides/false-positive-control.md`.
- `exampleforum.com` is unknown, not negative. A later run from different egress may resolve it.
- `photohub.example` is a genuine negative for that platform.

## 6. Pitfalls

1. **Filtering ndjson with `.status == "Claimed"`.** The field is an object; the string comparison matches nothing and produces a false "no accounts" result. Use `.status.status`.
2. **Reading the Maigret JSON report as a full matrix.** Both JSON report types contain claimed sites only. The CSV is the only machine-readable source for blocked and absent rows.
3. **Passing `--print-found` to Sherlock in the breadth pass.** With `--print-found` and without `--print-all`, the CSV keeps only claimed rows and the blocked/absent split disappears.
4. **Assuming the text file exists.** Sherlock writes `<username>.txt` only when `--txt` is passed.
5. **Treating `--json` as an export.** In Sherlock it loads site data — a local file, an online JSON file, or an upstream PR number.
6. **Disabling Sherlock's exclusions during collection.** `--ignore-exclusions` re-admits sites that are known to answer "yes" to everything.
7. **Joining on names.** See section 2; the result is silent row splitting.
8. **Promoting candidates.** A single-tool hit is a lead for a manual check, never a finding.

## 7. What to Keep

For every run, retain:

- the Sherlock CSV (full matrix),
- the Maigret ndjson (claimed detail) and CSV (full matrix),
- the classification table with both raw statuses and the join key,
- the control-probe output,
- both tool version strings.

With those five items a reviewer can recompute the entire classification without re-running anything.
