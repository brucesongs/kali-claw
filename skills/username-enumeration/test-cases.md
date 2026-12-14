# Username Enumeration Test Cases

> Companion to `SKILL.md`, containing structured test cases organized by category with severity ratings.
> All commands assume a non-production investigation target and lawful authorization (engagement scope, written consent, or self-audit).

---

## Statistics

| Category | Count | Severity Range |
|------|------|-----------|
| A. Breadth and Depth Passes | 3 | LOW - MEDIUM |
| B. Join and Classification | 2 | MEDIUM |
| C. False-Positive Control | 2 | MEDIUM - HIGH |
| D. OPSEC and Bounding | 2 | MEDIUM - HIGH |
| E. Evidence Binding | 1 | LOW - MEDIUM |
| **Total** | **10** | **LOW - HIGH** |

---

## A. Breadth and Depth Passes

### TC-UE-001: Breadth Pass with Full Status Matrix

| Field | Value |
|------|-------|
| **ID** | TC-UE-001 |
| **Name** | Breadth Pass with Full Status Matrix |
| **Severity** | LOW |
| **Category** | Breadth and Depth Passes |
| **Objective** | Obtain one row per site from Sherlock, including sites where the check failed, so that "not found" and "blocked" stay distinguishable. |
| **Prerequisites** | `pipx install sherlock-project`; lawful authorization for the handle; a run-scoped working directory. |
| **Test Steps** | 1. Arrange: `mkdir -p out/sherlock`<br>2. Act: `sherlock <user> --csv --folderoutput ./out/sherlock --no-color --timeout 30`<br>3. Assert: `awk -F, 'NR>1 {print $5}' out/sherlock/<user>.csv \| sort \| uniq -c \| sort -rn` |
| **Expected Results** | The CSV header is `username,name,url_main,url_user,exists,http_status,response_time_s`; the histogram shows `Claimed`, `Available`, and at least one of `Unknown` / `WAF` / `Illegal` on a normal run. |
| **False Positive Risk** | MEDIUM — a claimed row is a hypothesis until Phase 4; sites with broken detection answer "yes" to everything. |
| **Remediation (defense)** | Rate-limit and alert on username-availability and profile-lookup endpoints; monitor for one source sweeping many unrelated domains. |
| **Related Tools** | sherlock, awk |

### TC-UE-002: Depth Pass with Machine-Readable Reports

| Field | Value |
|------|-------|
| **ID** | TC-UE-002 |
| **Name** | Depth Pass with Machine-Readable Reports |
| **Severity** | LOW |
| **Category** | Breadth and Depth Passes |
| **Objective** | Produce claimed detail and a full per-site matrix from Maigret without parsing terminal output. |
| **Prerequisites** | `pip3 install maigret`; lawful authorization; run-scoped directory. |
| **Test Steps** | 1. Arrange: `mkdir -p out/maigret`<br>2. Act: `maigret <user> -J ndjson --csv -fo ./out/maigret --no-color --no-progressbar --print-errors`<br>3. Assert: `ls -1 out/maigret` and `head -1 out/maigret/*.csv` |
| **Expected Results** | An ndjson file containing claimed sites only, and a CSV whose header is `username,name,url_main,url_user,exists,http_status,error_reason`. The CSV row count is far larger than the ndjson line count. |
| **False Positive Risk** | LOW for the artifact shape; the claimed content still requires verification. |
| **Remediation (defense)** | Treat profile pages as public attack surface: minimize bio, location, and outbound links on corporate accounts. |
| **Related Tools** | maigret, ls, head |

### TC-UE-003: ndjson Schema Correctness

| Field | Value |
|------|-------|
| **ID** | TC-UE-003 |
| **Name** | ndjson Schema Correctness |
| **Severity** | MEDIUM |
| **Category** | Breadth and Depth Passes |
| **Objective** | Prove that the automation reads the current Maigret schema, where the per-site `status` field is an object rather than a string. |
| **Prerequisites** | A completed depth pass from TC-UE-002. |
| **Test Steps** | 1. Arrange: `NDJSON=$(ls -1 out/maigret/*ndjson*.json \| head -1)`<br>2. Act: `jq -r '[.status.site_name, .url_user, .status.status, (.status.confidence // "n/a")] \| @tsv' "$NDJSON"`<br>3. Assert: run the same file through `jq -r 'select(.status=="Claimed") \| .url_user' "$NDJSON"` and confirm it returns nothing |
| **Expected Results** | The first command prints one line per claimed site; the string-equality filter returns zero rows, which confirms that a `.status == "Claimed"` filter silently drops every result. |
| **False Positive Risk** | HIGH if unnoticed — a wrong filter produces an empty "no accounts found" conclusion that looks like a clean negative result. |
| **Remediation (defense)** | Not applicable to the target; for the operator, pin the schema in the pipeline and assert a non-zero row count before reporting a negative result. |
| **Related Tools** | jq, maigret |

## B. Join and Classification

### TC-UE-004: Host-Key Join and Classification

| Field | Value |
|------|-------|
| **ID** | TC-UE-004 |
| **Name** | Host-Key Join and Classification |
| **Severity** | MEDIUM |
| **Category** | Join and Classification |
| **Objective** | Join two different site databases into one table keyed by URL host and assign a class per row. |
| **Prerequisites** | Completed breadth and depth passes; the normalization script from `payloads.md` section 6. |
| **Test Steps** | 1. Arrange: both CSV files and the ndjson file present under `out/`<br>2. Act: run the normalization script to write `classification.tsv`<br>3. Assert: `awk -F'\t' 'NR>1 {print $5}' classification.tsv \| sort \| uniq -c \| sort -rn` |
| **Expected Results** | Every row has a host key, both raw statuses, and one class from `confirmed-high`, `confirmed-medium`, `candidate`, `conflict`, `blocked`, `absent`. No row is missing a status column. |
| **False Positive Risk** | MEDIUM — joining on site names instead of hosts silently splits the same platform into two rows and hides agreement. |
| **Remediation (defense)** | Not applicable to the target; for the operator, keep the raw statuses in the table so the classification can be recomputed. |
| **Related Tools** | python3, jq, awk |

### TC-UE-005: Conflict Handling

| Field | Value |
|------|-------|
| **ID** | TC-UE-005 |
| **Name** | Conflict Handling |
| **Severity** | MEDIUM |
| **Category** | Join and Classification |
| **Objective** | Verify that a row where one tool claims and the other reports the handle as available is classified as a conflict and never as confirmed. |
| **Prerequisites** | A classification table containing at least one disagreement; otherwise construct one by scanning a single site with both tools on a known-free handle. |
| **Test Steps** | 1. Arrange: pick a host present in both matrices<br>2. Act: `grep -F "<host>" classification.tsv`<br>3. Assert: the class column reads `conflict` or `candidate`, and the row is absent from any confirmed-only extract |
| **Expected Results** | No disagreement is promoted to a confirmed class; the row carries both raw statuses. |
| **False Positive Risk** | HIGH if conflicts are auto-promoted — that is exactly how a soft 404 becomes a reported account. |
| **Remediation (defense)** | Not applicable to the target; for the operator, treat disagreement as a mandatory manual re-check trigger. |
| **Related Tools** | grep, awk |

## C. False-Positive Control

### TC-UE-006: Control Probe with an Impossible Username

| Field | Value |
|------|-------|
| **ID** | TC-UE-006 |
| **Name** | Control Probe with an Impossible Username |
| **Severity** | HIGH |
| **Category** | False-Positive Control |
| **Objective** | Prove that a site's detection is not answering "claimed" to every request before any row from that site is reported. |
| **Prerequisites** | At least one confirmed-class row; same egress and same session as the original run. |
| **Test Steps** | 1. Arrange: `SITE=<site name from the confirmed row>`<br>2. Act: `maigret qzxvw93kfpl2 --site "$SITE" --no-color` and `sherlock qzxvw93kfpl2 --site "$SITE" --no-color`<br>3. Assert: neither tool reports the impossible handle as claimed |
| **Expected Results** | Not found on both tools. If either reports claimed, the site is flagged and every row from it is rejected with a recorded reason. |
| **False Positive Risk** | HIGH — sites with catch-all profile pages, SEO stubs, or soft 404s pass a naive claimed check. |
| **Remediation (defense)** | Return an explicit not-found response for unknown handles instead of a generic profile shell; avoid catch-all profile routes. |
| **Related Tools** | maigret, sherlock, curl |

### TC-UE-007: Manual Re-Check of a Soft 404

| Field | Value |
|------|-------|
| **ID** | TC-UE-007 |
| **Name** | Manual Re-Check of a Soft 404 |
| **Severity** | MEDIUM |
| **Category** | False-Positive Control |
| **Objective** | Catch sites that return HTTP 200 with a "not found" body, which status-code-based detection reads as claimed. |
| **Prerequisites** | One claimed row selected for reporting. |
| **Test Steps** | 1. Arrange: take `url_user` from the row<br>2. Act: `curl -s -o body.html -w '%{http_code}\n' "<url_user>"`<br>3. Assert: inspect `body.html` for not-found markers and compare against the body of an impossible handle on the same site |
| **Expected Results** | A real profile differs materially from the impossible-handle body. Identical or near-identical bodies mean the row is rejected. |
| **False Positive Risk** | MEDIUM — archived accounts and impersonators can still look real; the probe only removes the mechanical false positives. |
| **Remediation (defense)** | Serve a real 404 status for unknown profiles so clients and tools can distinguish absence from presence. |
| **Related Tools** | curl, diff |

## D. OPSEC and Bounding

### TC-UE-008: Tor Egress for a Full Scan

| Field | Value |
|------|-------|
| **ID** | TC-UE-008 |
| **Name** | Tor Egress for a Full Scan |
| **Severity** | HIGH |
| **Category** | OPSEC and Bounding |
| **Objective** | Confirm that a full-coverage scan does not expose the operator's egress IP to hundreds of platforms. |
| **Prerequisites** | Tor daemon available; authorization for a full scan; written budget decision. |
| **Test Steps** | 1. Arrange: `tor &` then `curl --socks5-hostname 127.0.0.1:9050 https://api.ipify.org`<br>2. Act: `maigret <user> -a --tor-proxy socks5://127.0.0.1:9050 -J ndjson -fo ./out/maigret-full --no-color`<br>3. Assert: the IP printed before the scan is not the host's normal egress, and the report was written |
| **Expected Results** | The scan completes over Tor; no request leaves from the corporate or residential egress. |
| **False Positive Risk** | LOW for the transport; Tor exit nodes are also blocked more often, which shows up as `Unknown` rows rather than absence. |
| **Remediation (defense)** | Not applicable to the target; for the operator, never run a full scan from corporate egress. |
| **Related Tools** | tor, curl, maigret |

### TC-UE-009: Bounded Recursion

| Field | Value |
|------|-------|
| **ID** | TC-UE-009 |
| **Name** | Bounded Recursion |
| **Severity** | MEDIUM |
| **Category** | OPSEC and Bounding |
| **Objective** | Keep `--parse` and discovered-identifier pivots inside a fixed depth and handle count. |
| **Prerequisites** | A depth pass that produced extracted identifiers. |
| **Test Steps** | 1. Arrange: decide maximum depth and maximum new handles, and write them into the run notes<br>2. Act: `jq -r '(.status.ids // {}) \| to_entries[] \| .value' "$NDJSON" \| sort -u \| head -5 > next-handles.txt` then run one second pass over that file only<br>3. Assert: the number of second-pass runs equals the cap, and no third pass was started |
| **Expected Results** | Fan-out stops at the documented cap; the run notes record the cap and the actual count. |
| **False Positive Risk** | LOW — the risk here is cost and footprint, not correctness. |
| **Remediation (defense)** | Not applicable to the target; for the operator, unbounded recursion turns one handle into a personal-data collection exercise. |
| **Related Tools** | jq, maigret |

## E. Evidence Binding

### TC-UE-010: Evidence Binding in the Workbench

| Field | Value |
|------|-------|
| **ID** | TC-UE-010 |
| **Name** | Evidence Binding in the Workbench |
| **Severity** | LOW |
| **Category** | Evidence Binding |
| **Objective** | Archive the raw artifacts and bind the classification table as append-only evidence with a matching hash. |
| **Prerequisites** | A kali-claw project directory; completed passes and a classification table. |
| **Test Steps** | 1. Arrange: capture both tool versions with `--version`<br>2. Act: run `kali-claw tool run` for each tool, then `kali-claw evidence add` with `--raw-output ./classification.tsv` and a judgement that matches the outcome<br>3. Assert: `kali-claw project status --project <project-dir>` shows the evidence records, and the recorded hash matches `sha256sum classification.tsv` |
| **Expected Results** | Two tool-run records plus one evidence record; the hash in the evidence index equals the file hash; the judgement is `asset-confirmed` only when a confirmed row exists. |
| **False Positive Risk** | LOW — but binding a candidate-only table as `asset-confirmed` misrepresents the result, so the judgement must follow the class counts. |
| **Remediation (defense)** | Not applicable to the target; for the operator, keep raw artifacts and the classification table together so a reviewer can recompute the result. |
| **Related Tools** | kali-claw, sha256sum |
