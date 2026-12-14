# False-Positive Control Guide

> Companion to `skills/username-enumeration/SKILL.md`.
> Purpose: define exactly what must happen before a claimed account becomes a reportable fact.

---

## 1. The Problem

Username enumeration is a heuristic. Every tool decides "this account exists" from an HTTP response, and sites change their responses without notice. Four failure modes produce false positives:

1. **Catch-all profile shells** — the site renders a profile page for any handle, including ones that were never registered.
2. **Soft 404s** — the site returns HTTP 200 with a "user not found" body, which status-code detection reads as claimed.
3. **Archived or squatted handles** — the account existed once, or belongs to someone else entirely.
4. **Impersonators** — the handle matches, the person does not.

A fifth failure mode is not a false positive but is routinely reported as one: **blocked checks**. A WAF response or a connection error says nothing about the account.

## 2. The Control Probe

The control probe asks a site the same question about a handle that cannot exist.

```bash
maigret qzxvw93kfpl2 --site <SiteName> --no-color
sherlock qzxvw93kfpl2 --site <SiteName> --no-color
```

Rules:

- Run the probe on the **same site**, from the **same egress**, in the **same session** as the original claim. A probe from a different network proves nothing about the response the original run saw.
- Use a handle that is long, random, and unlikely to be registered.
- If the impossible handle is also claimed, the site's detection is broken for that pattern. Reject every row from that site and record the site name and the probe output.

Neither tool runs this probe for you. Sherlock's site records carry `username_claimed` and `username_unclaimed` values for the project's own site-list maintenance, and the query path does not issue an unclaimed-username request — `sites.py` even regenerates the unclaimed value randomly at load time. Maigret exposes `--self-check` for maintainers, which validates claimed/unclaimed pairs against live sites; that is a database maintenance action, not a per-run control.

## 3. The Manual Re-Check

For any row that will appear in a deliverable:

```bash
curl -s -o body.html -w '%{http_code}\n' "<url_user>"
curl -s -o control.html -w '%{http_code}\n' "https://<host>/qzxvw93kfpl2"
diff <(sed -E 's/[0-9]+//g' body.html) <(sed -E 's/[0-9]+//g' control.html) | head -40
```

Interpretation:

- Bodies that differ materially, with profile-specific content in the first: treat as a real profile.
- Bodies that are identical or differ only in the handle string: soft 404 or catch-all shell. Reject.
- First body shows a login wall or a challenge: the check is inconclusive. Record as blocked, not as absent.

## 4. Blocked, Rate-Limited, and Errored

| Signal | Meaning | Action |
|---|---|---|
| Sherlock `WAF` | request blocked, for example by Cloudflare | record as blocked; retry later from different egress |
| Sherlock `Unknown` | error during detection | record as blocked; inspect with `--verbose --dump-response` if it matters |
| Maigret `Unknown` with `error_reason` | transport or parsing error | record as blocked; the reason string belongs in the notes |
| HTTP 429 | rate limited | slow down, back off, re-run later |
| HTTP 403 with a challenge body | bot protection | do not attempt to defeat it; drop or defer |

Maigret's `--print-errors` shows these on the terminal, and the CSV `error_reason` column preserves them for automation. Sherlock's `exists` column carries `WAF` and `Unknown` directly.

**Never convert a blocked row into "no account".** That is the single most common way an enumeration report becomes wrong.

## 5. Promotion Rules

An account may be reported as existing only when all of the following hold:

1. Both tools claim it, **or** one tool claims it and a manual re-check confirms a real profile.
2. The control probe on that site is clean.
3. The row is not blocked on either side.
4. For anything beyond existence — profile content, identity attribution, links to other accounts — there is a verbatim observation from the page or the extracted data, not an inference.

Anything else is a candidate. Candidates belong in the working notes, not in the deliverable.

## 6. Identity Attribution Is a Separate Claim

"An account with this handle exists" and "this account belongs to the target person" are different statements. Handle reuse, common names, and impersonators make the second claim much weaker than the first.

Rules:

- Report existence and attribution separately.
- Attribute only on converging evidence: matching profile data, matching outbound links, consistent timestamps, or a cross-link between accounts.
- When two platforms disagree about who owns a handle, report the disagreement instead of resolving it silently.

## 7. Decision Tree

```text
row claimed by a tool
├── other tool also claims?
│   ├── yes ──> control probe clean?
│   │           ├── yes ──> confidence high or manual re-check? ──> confirmed-high / confirmed-medium
│   │           └── no  ──> rejected (record site + probe output)
│   └── no ───> other side blocked?
│               ├── yes ──> blocked (retry later or drop)
│               └── no  ──> conflict or candidate ──> manual re-check ──> confirmed or rejected
└── blocked on either side ──> blocked, never "absent"
```

## 8. What to Record for Rejected Rows

Keep rejected rows in the artifact set with:

- the host and the original claimed URL,
- both raw statuses,
- the control-probe command and its result,
- the reason (`catch-all shell`, `soft 404`, `probe failed`, `impersonation suspected`, `blocked`).

A deletion is not auditable. A rejection with a reason is, and it stops the same site from being re-litigated on the next run.

## 9. Operator Checklist

- [ ] Control probe run on every site that produced a reportable row
- [ ] Blocked rows recorded as blocked, not absent
- [ ] Manual re-check completed for every row in the deliverable
- [ ] Existence and attribution reported separately
- [ ] Rejected rows retained with reasons
- [ ] Tool versions and egress recorded with the artifacts
