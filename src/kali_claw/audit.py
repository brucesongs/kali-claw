"""Project tree audit for external agent runs.

An external agent writes files directly, so the stage runner cannot validate
what it produced through returned artifacts. The audit snapshots the project
tree before and after a run and records exactly which paths appeared, changed,
or disappeared.
"""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

MAX_HASH_BYTES = 1 << 20
REPORT_LIMIT = 200


@dataclass(frozen=True)
class TreeChange:
    """Difference between two project tree snapshots."""

    added: tuple[str, ...] = ()
    changed: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()

    @property
    def total(self) -> int:
        return len(self.added) + len(self.changed) + len(self.removed)

    def is_empty(self) -> bool:
        return self.total == 0


def _fingerprint(path: Path, max_hash_bytes: int) -> str:
    try:
        info = path.lstat()
    except OSError:
        return "unreadable"
    if stat.S_ISLNK(info.st_mode):
        try:
            return f"symlink:{os.readlink(path)}"
        except OSError:
            return "symlink:unreadable"
    if not stat.S_ISREG(info.st_mode):
        return f"special:{info.st_mode}"
    if info.st_size > max_hash_bytes:
        return f"size:{info.st_size}:mtime:{int(info.st_mtime)}"
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return "unreadable"
    return f"sha256:{digest.hexdigest()}"


def snapshot_tree(root: str | Path, *, max_hash_bytes: int = MAX_HASH_BYTES) -> dict[str, str]:
    """Return a ``{relative_path: fingerprint}`` snapshot of one directory tree."""

    base = Path(root)
    snapshot: dict[str, str] = {}
    if not base.is_dir():
        return snapshot
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames.sort()
        current = Path(dirpath)
        for name in sorted(dirnames):
            candidate = current / name
            if candidate.is_symlink():
                relative = candidate.relative_to(base).as_posix()
                snapshot[f"{relative}/"] = _fingerprint(candidate, max_hash_bytes)
        for name in sorted(filenames):
            candidate = current / name
            relative = candidate.relative_to(base).as_posix()
            snapshot[relative] = _fingerprint(candidate, max_hash_bytes)
    return snapshot


def diff_snapshots(before: Mapping[str, str], after: Mapping[str, str]) -> TreeChange:
    """Compare two snapshots and return the added, changed, and removed paths."""

    added = tuple(sorted(set(after) - set(before)))
    removed = tuple(sorted(set(before) - set(after)))
    changed = tuple(sorted(name for name in set(before) & set(after) if before[name] != after[name]))
    return TreeChange(added=added, changed=changed, removed=removed)


def render_change_report(change: TreeChange, *, limit: int = REPORT_LIMIT) -> str:
    """Render a human-readable audit section for the evidence raw output."""

    lines = [
        f"added={len(change.added)} changed={len(change.changed)} removed={len(change.removed)}"
    ]
    for label, items in (("added", change.added), ("changed", change.changed), ("removed", change.removed)):
        if not items:
            continue
        lines.append(f"{label}:")
        for item in items[:limit]:
            marker = {"added": "+", "changed": "~", "removed": "-"}[label]
            lines.append(f"  {marker} {item}")
        if len(items) > limit:
            lines.append(f"  ... {len(items) - limit} more")
    if change.is_empty():
        lines.append("no project file changed during the agent run")
    return "\n".join(lines)
