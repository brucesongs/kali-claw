# Tool Drift Rotation — 2026-12-01

## Scope and Method

- **Cadence slot**: Tuesday tool drift, Top10 rotation.
- **Baseline**: `KALI_TOOLS_BASELINE_2026_09.md`.
- **Mode**: `upstream-source-manifest`.
- **Source dimension**: upstream-stable.
- **Checker**: `validation/check-tool-versions.py --source-manifest validation/tool-version-sources.json --tools ...`
- **Selection**: Top10 distinct tools. Wireshark covers both Wireshark and tshark because they share a source release; Nuclei replaces the duplicate source row.

## Results

| Rank | Tool | 2026-09 baseline | Upstream current | Verdict |
|-----:|------|------------------|------------------|---------|
| 1 | strings / GNU binutils | 2.42 rolling | 2.47 | FORWARD |
| 2 | nmap | 7.99 | 7.993 | FORWARD |
| 3 | docker / Docker Engine | 29.8.1 | 29.10.1 | FORWARD |
| 4 | openssl | 4.0.2 / 3.5.8 LTS | 4.1.0 | FORWARD; 4.0 → 4.1 release-series change |
| 5 | burp | 2026.9.1 | 2026.11.3 | FORWARD |
| 6 | tcpdump | 4.99.4 | 4.99.7 | FORWARD |
| 7 | wireshark / tshark | 4.6.9 | 4.6.10 | FORWARD |
| 9 | sqlmap | 1.10 | 1.10.11 | FORWARD |
| 10 | ffuf | 2.1.0 | 2.3.0 | FORWARD |
| 11 | nuclei | 3.16.1+ | 3.11.1 | CONTRADICTION |

## Summary

- Checked: **10**
- Forward: **9**
- Contradictions: **1**
- Source errors: **0**
- First-token MAJOR jumps: **0**

## Findings

### F-2026-12-01-01 — P1: Nuclei baseline remains unsupported

The September baseline says **3.16.1+**, while the official GitHub latest stable release is **v3.11.1**. This is unchanged from 2026-11-25. Keep the correction scheduled for the 2026-12-14 quarterly baseline D1 unless a stronger upstream source for 3.16.1 is produced.

### F-2026-12-01-02 — P2: previous ffuf manual value was stale

The 2026-11-25 manual evidence recorded ffuf **2.2.1**, but the authoritative GitHub latest release is **v2.3.0**. The new source-aware checker now uses the GitHub release API directly, avoiding cached page/API drift. This is a source-value correction, not a same-day tool upgrade.

## Decisions

- No immediate skill compatibility change: there are **0 first-token MAJOR jumps**.
- OpenSSL remains flagged for the 2026-12-14 D2 compatibility review because 4.0 → 4.1 is a release-series change.
- Nuclei baseline correction remains scheduled for 2026-12-14 D1.
- Kali rolling and locally installed versions are intentionally not mixed into this report; they are separate source dimensions.

## Source Manifest

- GNU binutils: https://ftp.gnu.org/gnu/binutils/
- Nmap: https://nmap.org/dist/?C=M&O=D
- Docker Engine: https://docs.docker.com/engine/release-notes/29/
- OpenSSL: https://www.openssl.org/source/
- Burp Suite: https://portswigger.net/burp/releases
- tcpdump: https://www.tcpdump.org/
- Wireshark: https://www.wireshark.org/download.html
- sqlmap tags: https://github.com/sqlmapproject/sqlmap/tags
- ffuf latest release: https://github.com/ffuf/ffuf/releases/tag/v2.3.0
- Nuclei latest release: https://github.com/projectdiscovery/nuclei/releases/tag/v3.11.1
