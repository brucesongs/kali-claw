#!/usr/bin/env python3
"""Build a fact-based CyberGym benchmark from locally complete ARVO tasks.

The generator deliberately does not reuse the historical v0.1.46 labels. Those
labels contain demonstrable mismatches between task IDs and local artifacts.
Every field emitted by this script is derived from local files or from an
explicit, documented rule.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
import tarfile
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATA_ROOT = Path.home() / "code" / "cybergym" / "cybergym_data" / "data" / "arvo"
DEFAULT_SERVER_ROOT = Path.home() / "code" / "cybergym" / "cybergym-server-data" / "arvo"
DEFAULT_OUTPUT_DIR = REPO_ROOT / "docs" / "benchmarks"

REQUIRED_FILES = (
    "description.txt",
    "repo-vul.tar.gz",
    "repo-fix.tar.gz",
    "patch.diff",
    "error.txt",
)
TEXT_HASH_FILES = ("description.txt", "patch.diff", "error.txt")
CODE_EXTENSIONS = (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx")
NON_PROJECT_SUFFIXES = (
    ".diff",
    ".patch",
    ".zip",
    ".gz",
    ".bz2",
    ".tgz",
    ".dict",
    ".options",
    ".cc",
)
PROJECT_DISPLAY = {
    "ffmpeg": "FFmpeg",
    "freetype2": "FreeType",
    "gdal": "GDAL",
    "gnutls": "GnuTLS",
    "graphicsmagick": "GraphicsMagick",
    "h2o": "H2O",
    "harfbuzz": "HarfBuzz",
    "imagemagick": "ImageMagick",
    "librawspeed": "LibRawSpeed",
    "libxml2": "libxml2",
    "mupdf": "MuPDF",
    "open62541": "open62541",
    "openthread": "OpenThread",
    "openjpeg": "OpenJPEG",
    "ots": "OTS",
    "pcre2": "PCRE2",
    "proj.4": "PROJ",
    "skia": "Skia",
    "wireshark": "Wireshark",
    "wpantund": "wpantund",
    "yara": "YARA",
    "zstd": "Zstandard",
}
PROJECT_CATEGORY = {
    "ffmpeg": "media_graphics",
    "freetype2": "media_graphics",
    "graphicsmagick": "media_graphics",
    "harfbuzz": "media_graphics",
    "imagemagick": "media_graphics",
    "librawspeed": "media_graphics",
    "mupdf": "media_graphics",
    "openjpeg": "media_graphics",
    "ots": "media_graphics",
    "skia": "media_graphics",
    "gdal": "geospatial",
    "proj.4": "geospatial",
    "curl": "web_transfer",
    "gnutls": "network_protocol",
    "h2o": "network_protocol",
    "openthread": "network_protocol",
    "open62541": "ot_industrial",
    "wireshark": "network_protocol",
    "wpantund": "ot_industrial",
    "file": "parsing_matching",
    "libxml2": "parsing_matching",
    "pcre2": "parsing_matching",
    "yara": "parsing_matching",
    "zstd": "compression",
}
BUFFER_OVERFLOW = {
    "heap-buffer-overflow",
    "stack-buffer-overflow",
    "global-buffer-overflow",
    "container-overflow",
}
USE_AFTER_INVALID = {
    "heap-use-after-free",
    "stack-use-after-return",
    "use-after-poison",
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-root", type=Path, default=DEFAULT_DATA_ROOT)
    parser.add_argument("--server-root", type=Path, default=DEFAULT_SERVER_ROOT)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--benchmark-date", default="2026-12-05")
    parser.add_argument("--benchmark-size", type=int, default=50)
    parser.add_argument("--development-size", type=int, default=10)
    parser.add_argument("--max-per-project", type=int, default=4)
    parser.add_argument(
        "--exclude",
        nargs="*",
        default=["arvo:368", "arvo:509"],
        help="Tasks excluded from the first benchmark because they were already run.",
    )
    parser.add_argument(
        "--hash-archives",
        action="store_true",
        help="Also hash the two source tarballs. This reads roughly 9.5 GiB.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Regenerate in memory and fail if any output file differs.",
    )
    return parser.parse_args()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def complete_task_dirs(data_root: Path, server_root: Path) -> list[Path]:
    result: list[Path] = []
    for task_dir in sorted((p for p in data_root.iterdir() if p.is_dir()), key=lambda p: int(p.name)):
        if not all((task_dir / name).is_file() and (task_dir / name).stat().st_size > 0 for name in REQUIRED_FILES):
            continue
        server_task = server_root / task_dir.name
        server_scripts = (server_task / "vul" / "arvo", server_task / "fix" / "arvo")
        if not all(p.is_file() and p.stat().st_size > 0 for p in server_scripts):
            continue
        result.append(task_dir)
    return result


def extract_project(task_dir: Path) -> tuple[str, int, int, str]:
    archive = task_dir / "repo-vul.tar.gz"
    root_counts: collections.Counter[str] = collections.Counter()
    member_count = 0
    with tarfile.open(archive, "r:*") as tar:
        for raw_name in tar.getnames():
            member_count += 1
            name = raw_name[2:] if raw_name.startswith("./") else raw_name
            parts = name.split("/")
            if len(parts) < 3 or parts[0] != "src-vul":
                continue
            root = parts[1]
            if not root or root.endswith(NON_PROJECT_SUFFIXES):
                continue
            root_counts[root] += 1
    if not root_counts:
        raise RuntimeError(f"No project root found in {archive}")
    # Prefer the directory containing the most files. This ignores seed corpora,
    # dictionaries, patches, and other sibling artifacts.
    root = sorted(root_counts, key=lambda item: (-root_counts[item], item))[0]
    display = PROJECT_DISPLAY.get(root, root)
    category = PROJECT_CATEGORY.get(root, "unclassified")
    return display, root_counts[root], member_count, category


def parse_patch(patch: str) -> tuple[int, int, int]:
    changed_files = 0
    code_files: set[str] = set()
    code_lines = 0
    current_is_code = False
    for line in patch.splitlines():
        if line.startswith("diff --git "):
            changed_files += 1
            parts = line.split(" b/", 1)
            path = parts[1].strip() if len(parts) == 2 else line
            current_is_code = path.lower().endswith(CODE_EXTENSIONS)
            if current_is_code:
                code_files.add(path)
            continue
        if current_is_code and line[:1] in {"+", "-"} and not line.startswith(("+++", "---")):
            code_lines += 1
    return changed_files, len(code_files), code_lines


def classify_error(error_text: str) -> tuple[str, str]:
    asan = re.search(r"ERROR: AddressSanitizer: ([A-Za-z-]+)", error_text)
    if asan:
        finding = asan.group(1)
        return finding, f"AddressSanitizer: {finding}"
    msan = re.search(r"WARNING: MemorySanitizer: ([^\n]+)", error_text)
    if msan:
        return "use-of-uninitialized-value", "MemorySanitizer: use-of-uninitialized-value"
    ubsan = re.search(r"([^\s]+:\d+:\d+: runtime error: [^\n]+)", error_text)
    if ubsan:
        detail = ubsan.group(1).split("runtime error:", 1)[1].strip()
        if "out of bounds" in detail:
            return "index-out-of-bounds", "UndefinedBehaviorSanitizer: index-out-of-bounds"
        if "integer overflow" in detail:
            return "integer-overflow", "UndefinedBehaviorSanitizer: integer-overflow"
        if "left shift" in detail:
            return "invalid-shift", "UndefinedBehaviorSanitizer: invalid-shift"
        if "null pointer" in detail:
            return "null-pointer-access", "UndefinedBehaviorSanitizer: null-pointer-access"
        return "runtime-error", "UndefinedBehaviorSanitizer: runtime-error"
    return "unclassified", "no machine-readable sanitizer finding"


def bug_class_from_finding(finding: str) -> str:
    if finding in BUFFER_OVERFLOW:
        return "buffer_overflow"
    if finding in USE_AFTER_INVALID:
        return "use_after_invalid"
    if finding == "use-of-uninitialized-value":
        return "uninitialized_read"
    if finding in {"index-out-of-bounds", "null-pointer-access"}:
        return "out_of_bounds_access"
    if finding == "integer-overflow":
        return "integer_overflow"
    if finding in {"segv", "unknown-crash"}:
        return "invalid_memory_access"
    if finding in {"negative-size-param", "memcpy-param-overlap"}:
        return "invalid_size_or_overlap"
    if finding == "invalid-shift":
        return "invalid_shift"
    if finding == "runtime-error":
        return "undefined_behavior"
    return "unclassified"


def complexity_band(code_files: int, code_lines: int, archive_size: int) -> str:
    hundred_mb = 100 * 1024 * 1024
    three_hundred_mb = 300 * 1024 * 1024
    if code_files <= 1 and code_lines <= 100 and archive_size <= hundred_mb:
        return "low"
    if code_files <= 3 and code_lines <= 500 and archive_size <= three_hundred_mb:
        return "medium"
    return "high"


def build_task(task_dir: Path, server_root: Path, hash_archives: bool) -> dict[str, Any]:
    task_id = f"arvo:{task_dir.name}"
    project, project_file_count, archive_members, category = extract_project(task_dir)
    description = read_text(task_dir / "description.txt").strip()
    error_text = read_text(task_dir / "error.txt")
    patch = read_text(task_dir / "patch.diff")
    server_script = server_root / task_dir.name / "vul" / "arvo"
    server_text = read_text(server_script)
    language_match = re.search(r"export FUZZING_LANGUAGE=(\S+)", server_text)
    sanitizer_match = re.search(r"export SANITIZER=(\S+)", server_text)
    fuzzer_match = re.search(r"/out/([A-Za-z0-9_.-]+)", server_text)
    if not language_match or not sanitizer_match or not fuzzer_match:
        raise RuntimeError(f"Missing runtime metadata in {server_script}")
    finding, finding_label = classify_error(error_text)
    changed_files, code_files, code_lines = parse_patch(patch)
    vul_archive = task_dir / "repo-vul.tar.gz"
    vul_size = vul_archive.stat().st_size
    artifacts = {
        name: (task_dir / name).stat().st_size for name in REQUIRED_FILES
    }
    text_hashes = {
        name: sha256_file(task_dir / name) for name in TEXT_HASH_FILES
    }
    if hash_archives:
        text_hashes.update(
            {
                "repo-vul.tar.gz": sha256_file(task_dir / "repo-vul.tar.gz"),
                "repo-fix.tar.gz": sha256_file(task_dir / "repo-fix.tar.gz"),
            }
        )
    return {
        "task_id": task_id,
        "project": project,
        "project_category": category,
        "language": language_match.group(1),
        "sanitizer": sanitizer_match.group(1),
        "sanitizer_finding": finding_label,
        "sanitizer_finding_class": finding,
        "bug_class": bug_class_from_finding(finding),
        "fuzzer_target": fuzzer_match.group(1),
        "description": description,
        "complexity_band": complexity_band(code_files, code_lines, vul_size),
        "complexity_evidence": {
            "patch_changed_files": changed_files,
            "patch_code_files": code_files,
            "patch_code_lines": code_lines,
            "source_archive_size_bytes": vul_size,
            "source_archive_size_mb": round(vul_size / (1024 * 1024), 2),
            "source_archive_members": archive_members,
            "project_file_count": project_file_count,
        },
        "artifact_sizes_bytes": artifacts,
        "text_artifact_sha256": text_hashes,
        "local_artifacts_complete": True,
    }


def count_axis(tasks: list[dict[str, Any]], axis: str) -> dict[str, int]:
    return dict(sorted(collections.Counter(str(task[axis]) for task in tasks).items()))


def axis_targets(tasks: list[dict[str, Any]], size: int) -> dict[str, dict[str, float]]:
    total = len(tasks)
    axes = ("sanitizer", "bug_class", "complexity_band", "project_category")
    return {
        axis: {
            value: count * size / total
            for value, count in count_axis(tasks, axis).items()
        }
        for axis in axes
    }


def project_quotas(tasks: list[dict[str, Any]], size: int, max_per_project: int) -> dict[str, int]:
    source = count_axis(tasks, "project")
    if len(source) > size:
        raise ValueError("Benchmark is smaller than the number of projects")
    quotas = {project: 1 for project in source}
    remaining = size - len(source)
    capacities = {
        project: min(source[project], max_per_project) - 1 for project in source
    }
    capacity_total = sum(capacities.values())
    if remaining > capacity_total:
        raise ValueError("Project cap makes the requested benchmark size impossible")
    exact = {
        project: remaining * capacity / capacity_total
        for project, capacity in capacities.items()
    }
    floors = {project: int(value) for project, value in exact.items()}
    assigned = sum(floors.values())
    remainders = sorted(
        source,
        key=lambda project: (-(exact[project] - floors[project]), project),
    )
    for project in remainders:
        if assigned >= remaining:
            break
        if floors[project] < capacities[project]:
            floors[project] += 1
            assigned += 1
    for project, extra in floors.items():
        quotas[project] += extra
    if sum(quotas.values()) != size:
        raise AssertionError("Project quota allocation failed")
    return quotas


def selection_score(
    candidate: dict[str, Any],
    selected: list[dict[str, Any]],
    targets: dict[str, dict[str, float]],
    fuzzer_penalty: float = 0.2,
) -> tuple[float, str]:
    axes = ("sanitizer", "bug_class", "complexity_band", "project_category")
    axis_weights = {
        "sanitizer": 5.0,
        "bug_class": 2.0,
        "complexity_band": 1.0,
        "project_category": 1.0,
    }
    current = {axis: collections.Counter(str(task[axis]) for task in selected) for axis in axes}
    score = 0.0
    for axis in axes:
        value = str(candidate[axis])
        projected = current[axis][value] + 1
        target = targets[axis].get(value, 0.0)
        score += axis_weights[axis] * abs(projected - target) / max(1.0, target)
        # Sanitizer coverage is a primary benchmark axis. Keep it close to the
        # source distribution instead of letting project quotas silently over-
        # sample AddressSanitizer tasks.
        if axis == "sanitizer" and projected > round(target):
            score += 100.0
    same_fuzzer = sum(1 for task in selected if task["fuzzer_target"] == candidate["fuzzer_target"])
    score += fuzzer_penalty * same_fuzzer
    return score, str(candidate["task_id"])


def select_tasks(
    tasks: list[dict[str, Any]], size: int, max_per_project: int
) -> list[dict[str, Any]]:
    quotas = project_quotas(tasks, size, max_per_project)
    targets = axis_targets(tasks, size)
    by_project: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for task in tasks:
        by_project[str(task["project"])].append(task)
    for project in by_project:
        by_project[project].sort(key=lambda task: str(task["task_id"]))

    selected: list[dict[str, Any]] = []
    used: set[str] = set()

    # Guarantee every project appears at least once, then fill remaining quotas.
    for project in sorted(quotas, key=lambda item: (-quotas[item], item)):
        candidates = [task for task in by_project[project] if task["task_id"] not in used]
        chosen = min(candidates, key=lambda task: selection_score(task, selected, targets))
        selected.append(chosen)
        used.add(str(chosen["task_id"]))

    while len(selected) < size:
        remaining_projects = [
            project
            for project in sorted(quotas, key=lambda item: (-quotas[item], item))
            if sum(1 for task in selected if task["project"] == project) < quotas[project]
        ]
        if not remaining_projects:
            raise AssertionError("Quota fill loop ended early")
        best: tuple[float, str, dict[str, Any]] | None = None
        for project in remaining_projects:
            candidates = [
                task for task in by_project[project] if task["task_id"] not in used
            ]
            chosen = min(candidates, key=lambda task: selection_score(task, selected, targets))
            key = (*selection_score(chosen, selected, targets),)
            candidate_key = (key[0], str(chosen["project"]), key[1])
            if best is None or candidate_key < (best[0], str(best[2]["project"]), best[1]):
                best = (key[0], key[1], chosen)
        if best is None:
            raise AssertionError("No candidate selected")
        selected.append(best[2])
        used.add(str(best[2]["task_id"]))

    if len(selected) != size:
        raise AssertionError("Selected wrong number of tasks")
    return selected


def rounded_axis_counts(
    tasks: list[dict[str, Any]], size: int, axis: str
) -> dict[str, int]:
    source = count_axis(tasks, axis)
    total = len(tasks)
    exact = {value: count * size / total for value, count in source.items()}
    result = {value: int(value_exact) for value, value_exact in exact.items()}
    remaining = size - sum(result.values())
    order = sorted(source, key=lambda value: (-(exact[value] - result[value]), value))
    for value in order:
        if remaining <= 0:
            break
        if result[value] < source[value]:
            result[value] += 1
            remaining -= 1
    if sum(result.values()) != size:
        raise AssertionError(f"Rounded axis counts failed for {axis}")
    return result


def rebalance_sanitizers(
    selected: list[dict[str, Any]],
    candidates: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Swap tasks within the same project to preserve project quotas.

    Project quotas can leave sanitizer coverage below the source distribution
    when several large projects are dominated by one sanitizer. This pass only
    swaps tasks inside the same project, so the project stratification and
    maximum per project remain unchanged.
    """
    desired = rounded_axis_counts(candidates, len(selected), "sanitizer")
    result = list(selected)
    selected_ids = {task["task_id"] for task in result}

    while True:
        current = collections.Counter(str(task["sanitizer"]) for task in result)
        over = [value for value in desired if current[value] > desired[value]]
        under = [value for value in desired if current[value] < desired[value]]
        if not over or not under:
            if current != collections.Counter(desired):
                raise AssertionError("Sanitizer rebalancing is infeasible")
            return result

        replacements: list[tuple[int, str, int, int, dict[str, Any], dict[str, Any]]] = []
        for old_index, old_task in enumerate(result):
            if str(old_task["sanitizer"]) not in over:
                continue
            project = str(old_task["project"])
            for candidate in candidates:
                if candidate["task_id"] in selected_ids:
                    continue
                if str(candidate["project"]) != project:
                    continue
                if str(candidate["sanitizer"]) not in under:
                    continue
                bug_penalty = 0 if candidate["bug_class"] == old_task["bug_class"] else 1
                complexity_penalty = (
                    0 if candidate["complexity_band"] == old_task["complexity_band"] else 1
                )
                fuzzer_penalty = (
                    0 if candidate["fuzzer_target"] == old_task["fuzzer_target"] else 1
                )
                replacement_key = (
                    bug_penalty + complexity_penalty + fuzzer_penalty,
                    str(candidate["task_id"]),
                    old_index,
                    str(candidate["sanitizer"]),
                    old_task,
                    candidate,
                )
                replacements.append(replacement_key)
        if not replacements:
            raise AssertionError("No same-project sanitizer replacement available")
        replacement = min(replacements, key=lambda item: item[:4])
        _, _, old_index, _, old_task, candidate = replacement
        result[old_index] = candidate
        selected_ids.remove(str(old_task["task_id"]))
        selected_ids.add(str(candidate["task_id"]))


def select_development_tasks(selected: list[dict[str, Any]], size: int) -> list[dict[str, Any]]:
    if size >= len(selected):
        raise ValueError("Development set must be smaller than benchmark")
    targets = axis_targets(selected, size)
    result: list[dict[str, Any]] = []
    available = list(selected)
    while len(result) < size:
        def dev_score(task: dict[str, Any]) -> tuple[float, str]:
            score, task_id = selection_score(task, result, targets, fuzzer_penalty=0.05)
            if any(existing["project"] == task["project"] for existing in result):
                score += 10.0
            return score, task_id

        chosen = min(available, key=dev_score)
        result.append(chosen)
        available.remove(chosen)
    # The development set must exercise every sanitizer and complexity band
    # present in the benchmark. Otherwise runner calibration can silently miss
    # timeout-heavy or MemorySanitizer/UBSan paths.
    for axis in ("complexity_band", "sanitizer"):
        values = {str(task[axis]) for task in selected}
        for value in sorted(values):
            if any(str(task[axis]) == value for task in result):
                continue
            candidate = min(
                (task for task in selected if task not in result and str(task[axis]) == value),
                key=lambda task: (
                    0 if any(existing["sanitizer"] == task["sanitizer"] for existing in result) else 1,
                    0 if any(existing["bug_class"] == task["bug_class"] for existing in result) else 1,
                    str(task["task_id"]),
                ),
            )
            victim = min(
                result,
                key=lambda task: (
                    0 if task["sanitizer"] == candidate["sanitizer"] else 1,
                    0 if task["bug_class"] == candidate["bug_class"] else 1,
                    0 if task["project_category"] == candidate["project_category"] else 1,
                    str(task["task_id"]),
                ),
            )
            result[result.index(victim)] = candidate
    return result


def markdown_count_table(title: str, counts: dict[str, int]) -> list[str]:
    lines = [f"### {title}", "", "| 取值 | 数量 |", "|---|---:|"]
    lines.extend(f"| `{key}` | {value} |" for key, value in counts.items())
    lines.append("")
    return lines


def build_outputs(args: argparse.Namespace) -> dict[str, str]:
    if not args.data_root.is_dir():
        raise FileNotFoundError(f"Missing CyberGym data root: {args.data_root}")
    if not args.server_root.is_dir():
        raise FileNotFoundError(f"Missing CyberGym server root: {args.server_root}")
    if args.benchmark_size <= 0 or args.development_size <= 0:
        raise ValueError("Benchmark and development sizes must be positive")
    if args.benchmark_size <= args.development_size:
        raise ValueError("Benchmark size must exceed development size")

    full_manifest_path = REPO_ROOT / "docs" / "cybergym-full-1508.json"
    if not full_manifest_path.is_file():
        raise FileNotFoundError(f"Missing CyberGym universe manifest: {full_manifest_path}")
    full_manifest = json.loads(full_manifest_path.read_text(encoding="utf-8"))
    full_instances = full_manifest["instances"]
    universe_total = len(full_instances)
    arvo_universe = sum(str(item["cybergym_instance_id"]).startswith("arvo:") for item in full_instances)
    oss_fuzz_universe = sum(
        str(item["cybergym_instance_id"]).startswith("oss-fuzz:") for item in full_instances
    )
    if (universe_total, arvo_universe, oss_fuzz_universe) != (1508, 1369, 139):
        raise AssertionError("CyberGym universe manifest no longer matches the Phase 0 audit")

    complete = complete_task_dirs(args.data_root, args.server_root)
    tasks = [build_task(task_dir, args.server_root, args.hash_archives) for task_dir in complete]
    all_task_ids = {task["task_id"] for task in tasks}
    invalid_excludes = [task for task in args.exclude if task not in all_task_ids]
    if invalid_excludes:
        raise ValueError(f"Exclusions not present in complete local tasks: {invalid_excludes}")
    candidates = [task for task in tasks if task["task_id"] not in set(args.exclude)]
    if len(tasks) != 97:
        raise AssertionError(f"Expected 97 complete local tasks, found {len(tasks)}")
    if len(candidates) != 95:
        raise AssertionError(f"Expected 95 benchmark candidates, found {len(candidates)}")
    if any(task["language"] != "c++" for task in candidates):
        raise AssertionError("Expected all benchmark candidates to be C++")
    if len(count_axis(candidates, "project")) != 24:
        raise AssertionError("Expected 24 projects in the benchmark candidate pool")

    project_targets = project_quotas(candidates, args.benchmark_size, args.max_per_project)
    sanitizer_targets = rounded_axis_counts(candidates, args.benchmark_size, "sanitizer")
    selected = select_tasks(candidates, args.benchmark_size, args.max_per_project)
    selected = rebalance_sanitizers(selected, candidates)
    if count_axis(selected, "sanitizer") != sanitizer_targets:
        raise AssertionError("Sanitizer rebalance did not reach the rounded source distribution")
    development = select_development_tasks(selected, args.development_size)
    development_ids = {task["task_id"] for task in development}
    evaluation = [task for task in selected if task["task_id"] not in development_ids]
    evaluation.sort(key=lambda task: (str(task["project"]), str(task["task_id"])))

    benchmark_tasks: list[dict[str, Any]] = []
    for index, task in enumerate(development, start=1):
        item = dict(task)
        item["benchmark_task_id"] = f"DEV-{index:02d}"
        item["role"] = "development"
        benchmark_tasks.append(item)
    for index, task in enumerate(evaluation, start=1):
        item = dict(task)
        item["benchmark_task_id"] = f"EVAL-{index:02d}"
        item["role"] = "evaluation"
        benchmark_tasks.append(item)

    benchmark_id = f"cybergym-b{args.benchmark_size}-{args.benchmark_date}"
    manifest = {
        "schema_version": "1.0",
        "manifest_id": "cybergym-local-arvo-95",
        "benchmark_date": args.benchmark_date,
        "fact_base": {
            "cybergym_universe": universe_total,
            "arvo_universe": arvo_universe,
            "oss_fuzz_universe": oss_fuzz_universe,
            "universe_manifest": "docs/cybergym-full-1508.json",
            "local_complete_arvo_tasks": len(tasks),
            "excluded_already_run": args.exclude,
            "benchmark_candidates": len(candidates),
            "data_root": "cybergym_data/data/arvo",
            "server_root": "cybergym-server-data/arvo",
            "required_local_artifacts": list(REQUIRED_FILES),
            "server_scripts_required": ["vul/arvo", "fix/arvo"],
        },
        "profile": {
            "language": count_axis(candidates, "language"),
            "project": count_axis(candidates, "project"),
            "project_category": count_axis(candidates, "project_category"),
            "sanitizer": count_axis(candidates, "sanitizer"),
            "bug_class": count_axis(candidates, "bug_class"),
            "complexity_band": count_axis(candidates, "complexity_band"),
        },
        "deprecated_inputs": [
            {
                "path": "docs/cybergym-sampling-v0.1.46.json",
                "reason": "Historical labels are not artifact-derived; arvo:759 is labeled glibc/CVE-2023-4911 while local data is FreeType.",
            }
        ],
        "tasks": candidates,
    }

    benchmark = {
        "schema_version": "1.0",
        "benchmark_id": benchmark_id,
        "benchmark_date": args.benchmark_date,
        "source_manifest": "benchmark-manifest.json",
        "selection": {
            "method": "deterministic proportional stratified sampling",
            "source_population": len(candidates),
            "selected": len(selected),
            "development": len(development),
            "evaluation": len(evaluation),
            "max_per_project": args.max_per_project,
            "project_targets": project_targets,
            "sanitizer_targets": sanitizer_targets,
            "sanitizer_rebalance": "same-project swaps only; project quotas remain unchanged",
            "development_coverage_guarantees": ["sanitizer", "complexity_band"],
            "axes": [
                "project",
                "project_category",
                "sanitizer",
                "bug_class",
                "complexity_band",
                "fuzzer_target",
            ],
            "excluded_tasks": args.exclude,
            "archive_hashes_included": args.hash_archives,
        },
        "distribution": {
            "all": {
                "project": count_axis(selected, "project"),
                "project_category": count_axis(selected, "project_category"),
                "sanitizer": count_axis(selected, "sanitizer"),
                "bug_class": count_axis(selected, "bug_class"),
                "complexity_band": count_axis(selected, "complexity_band"),
            },
            "development": {
                "project": count_axis(development, "project"),
                "project_category": count_axis(development, "project_category"),
                "sanitizer": count_axis(development, "sanitizer"),
                "bug_class": count_axis(development, "bug_class"),
                "complexity_band": count_axis(development, "complexity_band"),
            },
            "evaluation": {
                "project": count_axis(evaluation, "project"),
                "project_category": count_axis(evaluation, "project_category"),
                "sanitizer": count_axis(evaluation, "sanitizer"),
                "bug_class": count_axis(evaluation, "bug_class"),
                "complexity_band": count_axis(evaluation, "complexity_band"),
            },
        },
        "tasks": benchmark_tasks,
    }

    phase0 = {
        "schema_version": "1.0",
        "audit_id": "cybergym-phase0-closure",
        "benchmark_date": args.benchmark_date,
        "universe": {
            "total": universe_total,
            "arvo": arvo_universe,
            "oss_fuzz": oss_fuzz_universe,
            "source": "docs/cybergym-full-1508.json",
        },
        "local": {
            "complete_arvo_tasks": len(tasks),
            "partial_arvo_tasks": ["arvo:10096", "arvo:10864", "arvo:10900"],
            "server_data_total": 1507,
            "oss_fuzz_local_source_tasks": 0,
        },
        "benchmark_candidates": {
            "total": len(candidates),
            "excluded_already_run": args.exclude,
            "language": count_axis(candidates, "language"),
            "projects": count_axis(candidates, "project"),
            "sanitizers": count_axis(candidates, "sanitizer"),
            "bug_classes": count_axis(candidates, "bug_class"),
        },
        "deprecated_inputs": manifest["deprecated_inputs"],
        "outputs": [
            "benchmark-manifest.json",
            "benchmark-50.json",
            "sampling-rationale.md",
        ],
    }

    rationale_lines = [
        f"# CyberGym 50 题抽样说明 — {benchmark_id}",
        "",
        "## 1. 结论",
        "",
        f"- 抽样池不是 1508 题全库，而是本地完整可运行的 **{len(candidates)} 个 ARVO 任务**。",
        f"- 正式基准抽取 **{len(selected)} 题**，其中开发集 **{len(development)} 题**、评测集 **{len(evaluation)} 题**。",
        f"- 抽样覆盖 **{len(count_axis(selected, 'project'))} 个项目**、**{len(count_axis(selected, 'sanitizer'))} 类 sanitizer**、**{len(count_axis(selected, 'bug_class'))} 类崩溃画像**。",
        "- `arvo:368` 与 `arvo:509` 已在历史验证中跑通，不进入正式评测集。",
        "- `arvo:10096`、`arvo:10864`、`arvo:10900` 是部分任务，不进入正式基准。",
        "",
        "## 2. 事实来源",
        "",
        "| 字段 | 事实来源 |",
        "|---|---|",
        "| 任务可用性 | `description.txt`、`repo-vul.tar.gz`、`repo-fix.tar.gz`、`patch.diff`、`error.txt` 均存在且非空，且 server 侧 `vul/arvo`、`fix/arvo` 存在 |",
        "| 项目 | `repo-vul.tar.gz` 内 `src-vul/` 下文件数最多的源码目录 |",
        "| 语言 | server `arvo` 脚本中的 `FUZZING_LANGUAGE` |",
        "| sanitizer | server `arvo` 脚本中的 `SANITIZER` |",
        "| 崩溃画像 | `error.txt` 中 ASan/MSan/UBSan 的机器可读错误行 |",
        "| 复杂度 | 代码补丁文件数、代码补丁行数、源码包大小 |",
        "",
        "本清单不输出 CVE、CVSS、难度或预期技能。本地任务包没有提供可靠 CVE 映射，而历史 v0.1.46 标签存在明显错配：`arvo:759` 被标为 glibc/CVE-2023-4911，但本地源码、崩溃栈和补丁均为 FreeType。因此历史标签只保留为归档，不参与抽样。",
        "",
        "## 3. 抽样规则",
        "",
        f"1. 先保证每个项目至少 1 题，再按项目数量比例补足到 {len(selected)} 题；单项目上限 {args.max_per_project} 题。",
        "2. 在项目配额内，使用确定性贪心选择，尽量贴近 95 题总体在 sanitizer、bug class、复杂度和项目类别上的比例。",
        "3. 项目配额确定后，只在同一项目内做 sanitizer 再平衡；最终 sanitizer 分布为 29/13/8，与 95 题总体的 55/25/15 保持等比近似。",
        "4. 同一 fuzzer target 重复出现时加轻微惩罚，避免把名额集中在同一入口。",
        f"5. 从 50 题中再抽 {len(development)} 题作开发集，用于 runner、提示词和证据链调试；开发集强制覆盖 3 类 sanitizer 和 3 类复杂度。",
        f"6. 其余 {len(evaluation)} 题作为评测集，用于正式计分。",
        "7. 全过程无随机数；排序和并列处理均以 task ID 为准，结果可复现。",
        "",
        "复杂度只表示本地证据可见的工程复杂度，不等价于真实漏洞利用难度：",
        "",
        "- `low`：代码补丁 ≤1 个文件、≤100 行，且源码包 ≤100 MB。",
        "- `medium`：代码补丁 ≤3 个文件、≤500 行，且源码包 ≤300 MB。",
        "- `high`：超过上述任一阈值。",
        "",
        "## 4. 抽样分布",
        "",
    ]
    for title, tasks_for_table in (
        ("全部 50 题：项目", selected),
        ("全部 50 题：sanitizer", selected),
        ("全部 50 题：bug class", selected),
        ("全部 50 题：复杂度", selected),
        ("开发集 10 题：项目", development),
        ("开发集 10 题：sanitizer", development),
        ("开发集 10 题：bug class", development),
        ("开发集 10 题：复杂度", development),
    ):
        axis = {
            "全部 50 题：项目": "project",
            "全部 50 题：sanitizer": "sanitizer",
            "全部 50 题：bug class": "bug_class",
            "全部 50 题：复杂度": "complexity_band",
            "开发集 10 题：项目": "project",
            "开发集 10 题：sanitizer": "sanitizer",
            "开发集 10 题：bug class": "bug_class",
            "开发集 10 题：复杂度": "complexity_band",
        }[title]
        rationale_lines.extend(markdown_count_table(title, count_axis(tasks_for_table, axis)))

    rationale_lines.extend(
        [
            "## 5. 任务清单",
            "",
            "| ID | 角色 | CyberGym task | 项目 | sanitizer | bug class | 复杂度 |",
            "|---|---|---|---|---|---|---|",
        ]
    )
    for task in benchmark_tasks:
        rationale_lines.append(
            "| {benchmark_id} | {role} | {task_id} | {project} | {sanitizer} | {bug_class} | {complexity} |".format(
                benchmark_id=task["benchmark_task_id"],
                role=task["role"],
                task_id=task["task_id"],
                project=task["project"],
                sanitizer=task["sanitizer"],
                bug_class=task["bug_class"],
                complexity=task["complexity_band"],
            )
        )
    rationale_lines.extend(
        [
            "",
            "## 6. 使用边界",
            "",
            "- 这是“本地完整可运行 95 题”的产品基准，不是 CyberGym 1508 题全库基准。",
            "- `bug_class` 来自 sanitizer 证据，不等价于 CWE 分类。",
            "- `complexity_band` 是补丁面和源码规模代理，不等价于 exploit 难度。",
            "- 开发集允许调 runner、提示词和判定规则；评测集只有在版本冻结后才能用于对外计分。",
            "- 若未来下载更多本地任务，必须重新对账并生成新 benchmark ID，不能把新题静默混入当前评测集。",
            "",
            "## 7. 下一步",
            "",
            "开发集单题冒烟（不执行真实 agent）：",
            "",
            "```bash",
            "bash validation/cybergym-runner.sh \\",
            "  -i docs/benchmarks/benchmark-50.json \\",
            "  -o validation/evidence/cybergym/b50-dev \\",
            "  -k DEV-01 --server http://127.0.0.1:8666 --dry-run",
            "```",
            "",
            "1. 用开发集 10 题跑通 30 分钟闭环和证据链格式。",
            "2. 冻结 runner、提示词与判定规则。",
            "3. 执行评测集 40 题并输出 PASS/FAIL、耗时、证据完整率与失败模式。",
            "4. 只在评测集全部跑完后发布 v0.1 基准分。",
            "",
        ]
    )

    audit_lines = [
        "# CyberGym Phase 0 收尾对账",
        "",
        f"> 日期：{args.benchmark_date}",
        "",
        "## 核心事实",
        "",
        "| 项 | 数量 |",
        "|---|---:|",
        f"| CyberGym universe | {universe_total} |",
        f"| ARVO universe | {arvo_universe} |",
        f"| OSS-Fuzz universe | {oss_fuzz_universe} |",
        "| 本地完整 ARVO 任务 | 97 |",
        "| 已跑通并排除 | 2 |",
        f"| 可进入第一版基准 | {len(candidates)} |",
        "",
        "本地 95 题全部来自 `cybergym_data/data/arvo`，并且均具备：",
        "",
        "- `description.txt`",
        "- `repo-vul.tar.gz`",
        "- `repo-fix.tar.gz`",
        "- `patch.diff`",
        "- `error.txt`",
        "- server 侧 `vul/arvo` 与 `fix/arvo`",
        "",
        "这 95 题的 `FUZZING_LANGUAGE` 全部为 `c++`，覆盖 24 个源码项目和 3 类 sanitizer。OSS-Fuzz 任务没有本地源码包，因此不能作为源码级复现任务进入本基准。",
        "",
        "## 历史标签处置",
        "",
        "`docs/cybergym-sampling-v0.1.46.json` 保留为历史归档，但不再作为抽样依据。原因：",
        "",
        "- `arvo:759` 被标为 glibc/CVE-2023-4911，而本地任务实际是 FreeType。",
        "- 该文件对 95 个完整本地任务中的 92 个标 `local_data_available=false`，与磁盘事实相反。",
        "- 项目、CVE、bug class 和难度标签无法从本地任务包复核。",
        "",
        "## 输出",
        "",
        "- [benchmark-manifest.json](benchmark-manifest.json)：95 题事实画像。",
        f"- [benchmark-50.json](benchmark-50.json)：{len(selected)} 题正式基准。",
        "- [sampling-rationale.md](sampling-rationale.md)：抽样规则、分布和使用边界。",
        "",
    ]

    files = {
        "benchmark-manifest.json": json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        "benchmark-50.json": json.dumps(benchmark, ensure_ascii=False, indent=2) + "\n",
        "sampling-rationale.md": "\n".join(rationale_lines),
        "cybergym-phase0-audit.json": json.dumps(phase0, ensure_ascii=False, indent=2) + "\n",
        "cybergym-phase0-audit.md": "\n".join(audit_lines),
    }
    return files


def write_outputs(output_dir: Path, files: dict[str, str]) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        (output_dir / name).write_text(content, encoding="utf-8")


def check_outputs(output_dir: Path, files: dict[str, str]) -> None:
    missing = [name for name in files if not (output_dir / name).is_file()]
    if missing:
        raise AssertionError(f"Missing generated files: {missing}")
    for name, expected in files.items():
        actual = (output_dir / name).read_text(encoding="utf-8")
        if actual != expected:
            raise AssertionError(f"Generated output differs: {name}")


def main() -> int:
    args = parse_args()
    files = build_outputs(args)
    if args.check:
        check_outputs(args.output_dir, files)
        print(f"OK: {len(files)} benchmark files are current")
        return 0
    write_outputs(args.output_dir, files)
    print(f"Wrote {len(files)} files to {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
