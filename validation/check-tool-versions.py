#!/usr/bin/env python3
"""check-tool-versions.py — automated baseline drift checks.

Reads the latest KALI_TOOLS_BASELINE file, extracts tracked tools and their
recorded versions, then verifies each against one of three channels:

  - installed (default when possible): probe via `apt-cache policy <pkg>` and
    `<tool> --version` / `-v` on the Kali host;
  - upstream (`--source-manifest`): fetch an authoritative upstream source
    declared in a JSON manifest;
  - offline (`--offline`): emit a reconciliation checklist.

Usage:
  python3 validation/check-tool-versions.py
  python3 validation/check-tool-versions.py --offline
  python3 validation/check-tool-versions.py --json
  python3 validation/check-tool-versions.py --baseline KALI_TOOLS_BASELINE_2026_09.md
  python3 validation/check-tool-versions.py \
    --source-manifest validation/tool-version-sources.json \
    --tools nmap,docker,openssl --json
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
import urllib.error
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_BASELINE = None  # resolved in main(): newest KALI_TOOLS_BASELINE_*.md

VERSION_PROBE_FLAGS = ["--version", "-version", "-v", "-V", "version"]
ROLLING_MARKERS = ("rolling", "= 2026", "详见")


def find_latest_baseline(explicit: str = None) -> Path:
    if explicit:
        p = Path(explicit)
        if not p.exists():
            sys.exit(f"ERROR: baseline not found: {p}")
        return p
    candidates = sorted(REPO.glob("KALI_TOOLS_BASELINE_*.md"),
                        key=lambda p: p.stem.split("_")[-1])
    if not candidates:
        sys.exit("ERROR: no KALI_TOOLS_BASELINE_*.md found in repo root")
    return candidates[-1]


def parse_baseline(path: Path) -> list:
    """Extract (rank, tool, recorded_version, row) from the Top-N table."""
    tools = []
    in_top = False
    for line in path.read_text(errors="ignore").splitlines():
        if line.startswith("## ") and "Top" in line:
            in_top = True
            continue
        if in_top and line.startswith("## "):
            break
        m = re.match(r"^\|\s*(\d+)\s*\|\s*([^|]+?)\s*\|[^|]*\|[^|]*\|[^|]*\|\s*([^|]*?)\s*\|", line)
        if m and "工具" not in m.group(2) and "---" not in line:
            rank, name, version = int(m.group(1)), m.group(2).strip(), m.group(3).strip()
            if name and not name.startswith("("):
                tools.append(dict(rank=rank, tool=name, recorded=version, row=line))
    return tools


def is_rolling(version: str) -> bool:
    return any(marker in version for marker in ROLLING_MARKERS)


def clean_version(recorded: str) -> str:
    """Strip annotations to get a comparable version token."""
    v = re.sub(r"\(.*?\)", "", recorded)
    v = re.sub(r"[⚠️✅⬆=+*].*?(?=\s*\d|\b)", "", v)  # drop markers/bold
    v = v.replace("*", "").replace("LTS", "").strip()
    m = re.search(r"\d+\.\d[\w.+-]*", v)
    return m.group(0) if m else ""


def probe_binary(tool: str) -> str:
    """Try to get an installed version via common CLI flags."""
    binary = tool.split()[0].split("(")[0].strip()
    if not shutil.which(binary):
        return ""
    for flag in VERSION_PROBE_FLAGS:
        try:
            r = subprocess.run([binary, flag], capture_output=True, text=True, timeout=10)
            out = (r.stdout + r.stderr).strip()
        except (subprocess.TimeoutExpired, OSError):
            continue
        m = re.search(r"(\d+\.\d[\w.+-]*)", out)
        if m and out and not out.lower().startswith("usage"):
            return m.group(1)
    return ""


def probe_apt(tool: str) -> str:
    """Kali host: apt-cache policy lookup (first version-ish token)."""
    if not shutil.which("apt-cache"):
        return ""
    pkg = tool.split()[0].split("(")[0].strip()
    try:
        r = subprocess.run(["apt-cache", "policy", pkg], capture_output=True, text=True, timeout=10)
    except (subprocess.TimeoutExpired, OSError):
        return ""
    m = re.search(r"Candidate:\s*(\S+)", r.stdout)
    return m.group(1) if m else ""


def version_key(version: str) -> tuple:
    """Return a comparable numeric tuple, e.g. 29.10.1 -> (29, 10, 1)."""
    parts = []
    for segment in re.split(r"[.\-+_]", version):
        m = re.match(r"^(\d+)", segment)
        if m:
            parts.append(int(m.group(1)))
    return tuple(parts) if parts else (0,)


def http_get(url: str, accept: str = "text/html") -> str:
    last_error = None
    for attempt in range(4):
        if attempt:
            time.sleep(2 * attempt)
        req = urllib.request.Request(url, headers={
            "User-Agent": "kali-claw-check-tool-versions/2.0",
            "Accept": accept,
        })
        try:
            with urllib.request.urlopen(req, timeout=30) as response:
                return response.read().decode("utf-8", errors="replace")
        except (urllib.error.URLError, TimeoutError) as e:
            last_error = e
    raise last_error


def github_get(path: str) -> dict:
    url = f"https://api.github.com/{path.lstrip('/')}"
    req = urllib.request.Request(url, headers={
        "User-Agent": "kali-claw-check-tool-versions/2.0",
        "Accept": "application/vnd.github+json",
    })
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    last_error = None
    for attempt in range(4):
        if attempt:
            time.sleep(2 * attempt)
        try:
            with urllib.request.urlopen(req, timeout=30) as response:
                return json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError) as e:
            last_error = e
    raise last_error


def probe_source(spec: dict) -> dict:
    """Probe one source-manifest entry and return version/source metadata."""
    source_type = spec.get("source_type")
    try:
        if source_type == "url_regex":
            text = http_get(spec["url"])
            matches = []
            for match in re.finditer(spec["pattern"], text):
                value = match.group(1) if match.groups() else match.group(0)
                matches.append(value)
            if not matches:
                raise ValueError("regex did not match source")
            version = (max(matches, key=version_key) if spec.get("select") == "max"
                       else matches[0])
            return {"version": version, "source_url": spec["url"]}
        if source_type == "github_release":
            repo = spec["repo"]
            data = github_get(f"repos/{repo}/releases/latest")
            return {"version": data["tag_name"].lstrip("v"),
                    "source_url": data.get("html_url", f"https://github.com/{repo}/releases/latest")}
        if source_type == "github_tag":
            repo = spec["repo"]
            data = github_get(f"repos/{repo}/tags?per_page=100")
            if not data:
                raise ValueError("no tags returned")
            return {"version": data[0]["name"].lstrip("v"),
                    "source_url": f"https://github.com/{repo}/tags"}
        raise ValueError(f"unsupported source_type: {source_type}")
    except Exception as e:
        return {"version": "", "source_url": spec.get("url", ""),
                "error": str(e)}


def compare_versions(baseline: str, upstream: str) -> str:
    if not baseline:
        return "manual-verify (baseline rolling/unspecified)"
    if not upstream:
        return "source-error"
    b, u = version_key(baseline), version_key(upstream)
    if u == b:
        return "match"
    if u > b:
        if u[0] != b[0]:
            return f"FORWARD-MAJOR baseline={baseline} upstream={upstream}"
        return f"FORWARD baseline={baseline} upstream={upstream}"
    if u[0] != b[0]:
        return f"CONTRADICTION-MAJOR baseline={baseline} upstream={upstream}"
    return f"CONTRADICTION baseline={baseline} upstream={upstream}"


def load_source_manifest(path: str) -> dict:
    p = Path(path)
    if not p.exists():
        sys.exit(f"ERROR: source manifest not found: {p}")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data.get("tools"), dict):
        sys.exit("ERROR: source manifest must contain a tools object")
    return data


def main() -> None:
    ap = argparse.ArgumentParser(description="Automated baseline drift check")
    ap.add_argument("--baseline", help="baseline file (default: newest KALI_TOOLS_BASELINE_*.md)")
    ap.add_argument("--offline", action="store_true", help="skip live probes, emit checklist only")
    ap.add_argument("--json", action="store_true", dest="as_json", help="JSON output")
    ap.add_argument("--tools", help="comma-separated tool subset, e.g. nmap,docker,openssl")
    ap.add_argument("--source-manifest", help="JSON manifest for authoritative upstream sources")
    args = ap.parse_args()

    baseline = find_latest_baseline(args.baseline)
    tools = parse_baseline(baseline)
    if not tools:
        sys.exit(f"ERROR: no tools parsed from {baseline.name}")

    if args.tools:
        wanted = {name.strip().lower() for name in args.tools.split(",") if name.strip()}
        normalized = {t["tool"].split()[0].split("(")[0].strip().lower() for t in tools}
        tools = [t for t in tools
                 if t["tool"].split()[0].split("(")[0].strip().lower() in wanted]
        missing = wanted - normalized
        if missing:
            sys.exit(f"ERROR: tools not found in baseline: {', '.join(sorted(missing))}")

    source_manifest = load_source_manifest(args.source_manifest) if args.source_manifest else None
    source_specs = source_manifest.get("tools", {}) if source_manifest else {}
    checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    results = []
    for t in tools:
        rec_clean = clean_version(t["recorded"])
        entry = dict(rank=t["rank"], tool=t["tool"], recorded=t["recorded"],
                     recorded_token=rec_clean,
                     status="rolling/unspecified" if is_rolling(t["recorded"]) else "versioned")

        if source_manifest:
            spec = source_specs.get(t["tool"])
            if not spec:
                entry.update({
                    "source_dimension": source_manifest.get("source_dimension", "upstream"),
                    "verdict": "source-missing",
                })
                results.append(entry)
                continue
            source = probe_source(spec)
            entry.update({
                "source_dimension": source_manifest.get("source_dimension", "upstream"),
                "source_type": spec.get("source_type"),
                "source_url": source.get("source_url", ""),
                "upstream": source.get("version", ""),
                "source_error": source.get("error", ""),
                "installed": probe_binary(t["tool"]),
                "verdict": compare_versions(rec_clean, source.get("version", "")),
            })
        elif args.offline:
            entry["probe"] = ""
            entry["verdict"] = ("manual-verify (rolling)" if entry["status"] != "versioned"
                                else "manual-verify (offline mode)")
        else:
            probed = probe_apt(t["tool"]) or probe_binary(t["tool"])
            entry["probe"] = probed
            if not probed:
                entry["verdict"] = "not-installed/unreachable"
            elif not rec_clean:
                entry["verdict"] = f"probed:{probed} (baseline rolling — reconcile manually)"
            elif probed.startswith(rec_clean) or rec_clean.startswith(probed.split("+")[0]):
                entry["verdict"] = "match"
            else:
                entry["verdict"] = f"DRIFT baseline={rec_clean} probed={probed}"
        results.append(entry)

    if args.as_json:
        output = dict(
            baseline=baseline.name,
            checked_at=checked_at,
            mode=("upstream-source-manifest" if source_manifest
                  else "offline" if args.offline else "installed"),
            source_dimension=(source_manifest.get("source_dimension", "upstream")
                              if source_manifest else "installed"),
            checked=len(results),
            drift=[r for r in results if r["verdict"].startswith(
                ("DRIFT", "FORWARD", "CONTRADICTION"))
                   or r["verdict"] in ("source-error", "source-missing")],
            results=results,
        )
        print(json.dumps(output, indent=2, ensure_ascii=False))
        return

    mode = ("upstream source-manifest" if source_manifest
            else "offline" if args.offline else "installed")
    print("=" * 60)
    print(f"tool-version drift check vs {baseline.name} ({mode} mode)")
    print("=" * 60)
    for r in results:
        mark = ("⬆" if r["verdict"].startswith(("DRIFT", "FORWARD")) else
                "⚠" if r["verdict"].startswith("CONTRADICTION") else
                "=" if r["verdict"] == "match" else "?")
        probe = r.get("upstream") or r.get("probe") or ""
        print(f"  [{mark}] #{r['rank']:>2} {r['tool']:<14} "
              f"baseline={r['recorded_token'] or 'rolling':<12} "
              f"probe={probe or '-':<12} {r['verdict']}")
    print("-" * 60)
    drift = [r for r in results if r["verdict"].startswith(
        ("DRIFT", "FORWARD", "CONTRADICTION"))
             or r["verdict"] in ("source-error", "source-missing")]
    print(f"checked={len(results)}  drift={len(drift)}  "
          f"(drift items: follow the baseline MAJOR action SOP in the baseline file)")


if __name__ == "__main__":
    main()
