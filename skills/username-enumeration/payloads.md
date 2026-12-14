# Username Enumeration Payloads / Dual-Tool Command Catalogue

> Companion to `SKILL.md`. Every command here is reproducible on Kali Linux with `pipx install sherlock-project` and `pip3 install maigret`.
>
> Variable convention: `<user>` is the seed handle, `<site>` is a site name exactly as it appears in the tool's own database, `<project-dir>` is a kali-claw project directory.
>
> Every run writes into a run-scoped directory so artifacts from different runs never mix.

---

## 1. Installation and Version Capture

```bash
# Sherlock (breadth)
pipx install sherlock-project        # pip or uv also work
sherlock --version

# Maigret (depth)
pip3 install maigret
pip3 install 'maigret[pdf]'          # only if a PDF report is required
maigret --version

# Docker alternatives
docker run -it --rm sherlock/sherlock --version
docker run --rm soxoj/maigret:latest --version

# Optional: FlareSolverr for Cloudflare-protected sites (experimental in Maigret)
docker run -d -p 8191:8191 --name flaresolverr ghcr.io/flaresolverr/flaresolverr:latest
```

Record both version strings. They belong in the evidence record, not in a comment.

## 2. Run Scoping

```bash
export RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-<user>"
mkdir -p "out/$RUN_ID/sherlock" "out/$RUN_ID/maigret"
cd "out/$RUN_ID"
```

## 3. Breadth Pass — Sherlock

```bash
# Full status matrix: every site, including Available / Unknown / Illegal / WAF
sherlock <user> --csv --folderoutput ./sherlock --no-color --timeout 30

# Same run with the claimed-URL text file as well
sherlock <user> --csv --txt --folderoutput ./sherlock --no-color --timeout 30

# One platform only
sherlock <user> --site <site> --no-color

# Similar handles in one run: {?} expands to '_', '-' and '.'
sherlock 'user{?}name' --csv --folderoutput ./sherlock --no-color

# Debugging a single site (never use --ignore-exclusions for collection)
sherlock <user> --site <site> --dump-response --verbose --no-color
```

Notes:

- `--print-found` without `--print-all` keeps only claimed rows in the CSV. Do not use it in the breadth pass — the blocked/absent split disappears.
- `--txt` is off by default; the per-username text file only appears when it is passed.
- `--json` loads site data (local file, online JSON, or upstream PR number). It is not a result export.

## 4. Depth Pass — Maigret

```bash
# Agent contract: machine-readable report, no terminal parsing
maigret <user> -J ndjson -fo ./maigret --no-color --no-progressbar

# Full matrix plus claimed detail plus error visibility
maigret <user> -J ndjson --csv -fo ./maigret --no-color --no-progressbar --print-errors

# Confidence labels for every claimed account
maigret <user> -J ndjson --confidence -fo ./maigret --no-color --no-progressbar

# Full coverage (budget decision, not a default)
maigret <user> -a -J ndjson --csv -fo ./maigret --no-color --no-progressbar --print-errors

# Narrow by category or country instead of scanning everything
maigret <user> --tags photo,dating -J ndjson -fo ./maigret --no-color
maigret <user> --tags us -J ndjson -fo ./maigret --no-color

# Keyword highlighting inside profile pages
maigret <user> --keywords python rust -J ndjson -fo ./maigret --no-color

# Several handles in one run
maigret <user1> <user2> <user3> -a -J ndjson -fo ./maigret --no-color
```

## 5. Report Discovery and Schema

```bash
ls -1 ./maigret
ls -1 ./sherlock

NDJSON="$(ls -1 ./maigret/*ndjson*.json | head -1)"
MG_CSV="$(ls -1 ./maigret/*.csv | head -1)"
SH_CSV="$(ls -1 ./sherlock/*.csv | head -1)"

# Claimed detail: status is an object, so filter on .status.status
jq -r '[.status.site_name, .url_user, .status.status, (.status.confidence // "n/a")] | @tsv' "$NDJSON"

# Extracted profile data and discovered identifiers
jq -r 'select((.status.ids // {}) | length > 0) | [.status.site_name, (.status.ids | tostring)] | @tsv' "$NDJSON"

# Site popularity rank and similar-match flag
jq -r '[.status.site_name, (.rank // "unranked"), (.is_similar // false)] | @tsv' "$NDJSON"
```

Schema reminders:

- Maigret JSON reports contain claimed sites only.
- Maigret CSV columns: `username,name,url_main,url_user,exists,http_status,error_reason`.
- Sherlock CSV columns: `username,name,url_main,url_user,exists,http_status,response_time_s`.

## 6. Normalization and Join

```bash
python3 - <<'PY'
import csv, json, pathlib, urllib.parse

def host(u):
    if not u:
        return ""
    parts = urllib.parse.urlsplit(u if "//" in u else "https://" + u)
    h = parts.netloc.lower()
    return h[4:] if h.startswith("www.") else h

ndjson = sorted(pathlib.Path("maigret").glob("*ndjson*.json"))[0]
sh_csv = sorted(pathlib.Path("sherlock").glob("*.csv"))[0]

claimed = {}
for line in ndjson.read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue
    row = json.loads(line)
    st = row.get("status") or {}
    claimed[host(row.get("url_user") or st.get("url"))] = (st.get("status"), st.get("confidence"))

matrix = {}
with sh_csv.open(newline="", encoding="utf-8") as fh:
    for row in csv.DictReader(fh):
        matrix[host(row["url_user"])] = row["exists"]

rows = []
for key in sorted(set(claimed) | set(matrix)):
    if not key:
        continue
    mg_status, mg_conf = claimed.get(key, ("absent", ""))
    sh_status = matrix.get(key, "absent")
    mg_claim = mg_status == "Claimed"
    sh_claim = sh_status == "Claimed"
    if mg_claim and sh_claim:
        klass = "confirmed-high" if mg_conf == "high" else "confirmed-medium"
    elif mg_claim and sh_status in {"WAF", "Unknown"}:
        klass = "blocked"
    elif sh_claim and mg_status in {"Unknown"}:
        klass = "blocked"
    elif mg_claim or sh_claim:
        klass = "conflict" if (sh_status == "Available" or mg_status == "Available") else "candidate"
    elif sh_status in {"WAF", "Unknown"} or mg_status == "Unknown":
        klass = "blocked"
    else:
        klass = "absent"
    rows.append((key, mg_status, mg_conf or "", sh_status, klass))

with open("classification.tsv", "w", encoding="utf-8") as out:
    out.write("host\tmaigret_status\tmaigret_confidence\tsherlock_status\tclass\n")
    for row in rows:
        out.write("\t".join(str(v) for v in row) + "\n")

print(f"wrote classification.tsv with {len(rows)} rows")
PY

column -t -s $'\t' classification.tsv | head -30
awk -F'\t' 'NR>1 {print $5}' classification.tsv | sort | uniq -c | sort -rn
```

The join key is the URL host, not the site name: the two databases name the same platform differently.

## 7. Control Probes

```bash
# Impossible username on the same site, same egress, same session
maigret qzxvw93kfpl2 --site <site> --no-color
sherlock qzxvw93kfpl2 --site <site> --no-color

# Batch probe every site that produced a confirmed row
awk -F'\t' 'NR>1 && $5 ~ /^confirmed/ {print $1}' classification.tsv |
  while read -r h; do
    printf '%s\t' "$h"
    curl -s -o /dev/null -w '%{http_code}\n' "https://$h/qzxvw93kfpl2"
  done > probe-http-codes.tsv
```

Interpretation:

- Impossible username also claimed: the site's detection is broken for that pattern. Reject the row and record the site.
- Manual re-check returns a soft 404 (HTTP 200 with a "not found" body): reject.
- Blocked or rate-limited: not a negative result. Retry later from different egress or drop the row as blocked.

## 8. Blocked Versus Not Found

```bash
# Maigret: full matrix with error reasons
awk -F, 'NR>1 {print $5 "\t" $7}' "$MG_CSV" | sort | uniq -c | sort -rn

# Sherlock: status histogram
awk -F, 'NR>1 {print $5}' "$SH_CSV" | sort | uniq -c | sort -rn

# Terminal view of errors during the run
maigret <user> --print-errors --no-color --no-progressbar
```

`Unknown` with an error reason and `WAF` mean the check did not complete. They never mean "no account".

## 9. Recursion, Permutation, and Parse

```bash
# Pivot from a known profile URL (cap the fan-out before starting)
maigret --parse <profile-url> -J ndjson -fo ./maigret-parse --no-color --no-progressbar

# Variants from two or more inputs
maigret "first last" --permute -J ndjson -fo ./maigret-permute --no-color --no-progressbar

# Extract discovered identifiers for a bounded second pass
jq -r '(.status.ids // {}) | to_entries[] | .value' "$NDJSON" | sort -u | head -5 > next-handles.txt
while read -r h; do
  maigret "$h" -J ndjson -fo "./maigret-$h" --no-color --no-progressbar
done < next-handles.txt
```

Rules: fix a maximum depth and a maximum number of new handles before the first run; never recurse on an unbounded set.

## 10. Transports and Egress

```bash
# Tor must be running first; neither tool manages the daemon
tor &
curl --socks5-hostname 127.0.0.1:9050 https://api.ipify.org

maigret <user> --tor-proxy socks5://127.0.0.1:9050 -J ndjson -fo ./maigret-tor --no-color
sherlock <user> --proxy socks5://127.0.0.1:9050 --csv --folderoutput ./sherlock-tor --no-color

# Generic proxies
maigret <user> --proxy http://user:pass@proxy.local:8080 -J ndjson -fo ./maigret-proxy --no-color
sherlock <user> --proxy http://user:pass@proxy.local:8080 --csv --folderoutput ./sherlock-proxy --no-color

# I2P (Maigret only)
maigret <user> --i2p-proxy http://127.0.0.1:4444 -J ndjson -fo ./maigret-i2p --no-color

# Cloudflare-protected sites (experimental)
maigret <user> --cloudflare-bypass -J ndjson -fo ./maigret-cf --no-color --no-progressbar
```

## 11. Database Freshness and Maintainer Self-Check

```bash
# Maigret refreshes its site database from GitHub at most once every 24 hours
maigret <user> --no-color --no-progressbar        # first run after a day refreshes

# Maintainer-oriented verification of claimed/unclaimed pairs
maigret --self-check --no-color
maigret --self-check --auto-disable --no-color    # disables broken site records
```

`--self-check` is a database maintenance action. Do not run `--auto-disable` in the middle of an engagement run.

## 12. Workbench Evidence Binding

```bash
# argv-only execution; raw stdout/stderr/exit code are archived and hashed
kali-claw tool run --project <project-dir> --stage recon \
  --skill username-enumeration --tool sherlock --tool-version <sherlock-version> \
  --target <user> \
  --command "sherlock <user> --csv --folderoutput ./sherlock --no-color --timeout 30" \
  --timeout 900 --result-summary "breadth pass complete"

kali-claw tool run --project <project-dir> --stage recon \
  --skill username-enumeration --tool maigret --tool-version <maigret-version> \
  --target <user> \
  --command "maigret <user> -J ndjson --csv -fo ./maigret --no-color --no-progressbar --print-errors" \
  --timeout 1800 --result-summary "depth pass complete"

# Bind the classification table as evidence
kali-claw evidence add --project <project-dir> --stage recon \
  --skill username-enumeration --tool none --tool-version none \
  --target <user> --command "dual-tool cross-validation of <user>" \
  --raw-output ./classification.tsv \
  --result-summary "N confirmed, M candidates, K blocked" \
  --judgement asset-confirmed

# Submit the stage artifact through the broker instead of writing files directly
kali-claw artifact submit --project <project-dir> --stage recon \
  --destination recon/username-enumeration.md --content "<report body>"
```

Judgement mapping: `asset-confirmed` only when at least one row reached a confirmed class; `informational` for candidates only; `failure` when the run was blocked end to end.

## 13. Retention and Cleanup

```bash
# Keep rejected rows with their reason; never silently delete
awk -F'\t' 'NR>1 && $5 == "rejected"' classification.tsv > rejected.tsv

# Archive the run, then remove working copies when the engagement closes
tar -czf "run-$RUN_ID.tar.gz" classification.tsv rejected.tsv probe-http-codes.tsv maigret sherlock
sha256sum "run-$RUN_ID.tar.gz"
```

Personal data in profile extracts must be encrypted at rest and deleted when the engagement closes.
