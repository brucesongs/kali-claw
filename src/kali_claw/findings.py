"""Finding registry for evidence-bound security findings."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .assets import AssetGraph
from .project import load_project, utc_now, write_json
from .scope import is_target_in_scope
from .schemas import SCHEMA_VERSION


class FindingError(ValueError):
    """Raised when a finding violates the registry contract."""


FINDING_RISKS = {"high", "medium", "low", "info"}
FINDING_STATUSES = {"candidate", "verified", "false-positive", "remediated", "rejected"}


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise FindingError(f"invalid JSON file: {path}") from exc


def _validate_evidence_ids(project_path: Path, evidence_ids: list[str]) -> None:
    index_path = project_path / "evidence" / "evidence-index.json"
    if not index_path.is_file():
        raise FindingError("evidence index is missing; add evidence before creating findings")
    document = _load_json(index_path)
    if not isinstance(document, dict) or not isinstance(document.get("records"), list):
        raise FindingError("evidence index must contain a records array")
    available = {str(record.get("evidence_id")) for record in document["records"]}
    missing = [evidence_id for evidence_id in evidence_ids if evidence_id not in available]
    if missing:
        raise FindingError(f"finding references missing evidence IDs: {', '.join(missing)}")


class FindingRegistry:
    """Append and update findings in `vulnerabilities/finding-registry.json`."""

    def __init__(self, project_path: str | Path):
        self.project_path = Path(project_path).expanduser()
        self.project = load_project(self.project_path)
        self.registry_path = self.project_path / "vulnerabilities" / "finding-registry.json"
        self.candidate_path = self.project_path / "vulnerabilities" / "candidate-list.json"
        self.document = self._load_or_initialize()

    def _load_or_initialize(self) -> dict[str, Any]:
        if not self.registry_path.exists():
            return {
                "schema_version": SCHEMA_VERSION,
                "project_id": self.project["project_id"],
                "findings": [],
            }
        document = _load_json(self.registry_path)
        if not isinstance(document, dict) or not isinstance(document.get("findings"), list):
            raise FindingError("finding registry must be an object with a findings array")
        if document.get("project_id") != self.project["project_id"]:
            raise FindingError("finding registry project_id does not match project.json")
        return document

    def _next_finding_id(self) -> str:
        numbers = []
        for finding in self.document["findings"]:
            value = str(finding.get("finding_id", ""))
            if value.startswith("F-"):
                try:
                    numbers.append(int(value[2:]))
                except ValueError:
                    continue
        return f"F-{max(numbers, default=0) + 1:04d}"

    def get_finding(self, finding_id: str) -> dict[str, Any]:
        for finding in self.document["findings"]:
            if str(finding.get("finding_id")) == finding_id:
                return finding
        raise FindingError(f"finding not found: {finding_id}")

    def add_finding(
        self,
        *,
        title: str,
        risk: str,
        asset: str,
        skill: str,
        evidence_ids: list[str],
        status: str = "candidate",
        description: str = "",
        asset_id: str | None = None,
    ) -> dict[str, Any]:
        if not title.strip():
            raise FindingError("finding title is required")
        if risk not in FINDING_RISKS:
            raise FindingError(f"risk must be one of: {', '.join(sorted(FINDING_RISKS))}")
        if status not in FINDING_STATUSES:
            raise FindingError(f"status must be one of: {', '.join(sorted(FINDING_STATUSES))}")
        if not asset.strip():
            raise FindingError("finding asset is required")
        if not skill.strip():
            raise FindingError("finding skill is required")
        if not is_target_in_scope(asset, self.project["target"]["assets"]):
            raise FindingError(f"finding asset is outside the authorized scope: {asset}")
        evidence_ids = list(dict.fromkeys(evidence_ids))
        if not evidence_ids:
            raise FindingError("at least one evidence ID is required")
        _validate_evidence_ids(self.project_path, evidence_ids)

        resolved_asset_id = None
        if asset_id is not None:
            candidate = asset_id.strip()
            if not candidate:
                raise FindingError("asset_id cannot be empty")
            if not AssetGraph(self.project_path).has_asset(candidate):
                raise FindingError(
                    f"asset not found in the asset graph: {candidate}; "
                    "import observations with `asset add` first"
                )
            resolved_asset_id = candidate

        timestamp = utc_now()
        finding = {
            "finding_id": self._next_finding_id(),
            "title": title.strip(),
            "risk": risk,
            "status": status,
            "asset": asset.strip(),
            "asset_id": resolved_asset_id,
            "skill": skill.strip(),
            "description": description.strip(),
            "evidence_ids": evidence_ids,
            "verification": None,
            "report_section": f"report/technical-findings/{self._next_finding_id()}.md",
            "created_at": timestamp,
            "updated_at": timestamp,
        }
        self.document["findings"].append(finding)
        self.save()
        return finding

    def save(self) -> None:
        write_json(self.registry_path, self.document)
        candidates = [
            {
                "finding_id": finding["finding_id"],
                "title": finding["title"],
                "risk": finding["risk"],
                "status": finding["status"],
                "asset": finding["asset"],
            }
            for finding in self.document["findings"]
        ]
        write_json(
            self.candidate_path,
            {
                "schema_version": SCHEMA_VERSION,
                "project_id": self.project["project_id"],
                "candidates": candidates,
            },
        )
