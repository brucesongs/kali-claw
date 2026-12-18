"""Deterministic remediation tasks for uncovered in-scope endpoints.

The task file is append-only: task creation and status transitions are stored
as immutable events.  Current status is derived from the latest event, so a
status update never rewrites an older audit record.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from .assets import AssetGraph
from .evidence import EvidenceError, EvidenceStore
from .findings import FindingRegistry
from .project import load_project, utc_now, write_json
from .schemas import SCHEMA_VERSION


COVERAGE_TASKS_RELATIVE_PATH = "assets/coverage-tasks.json"

TASK_STATUSES = ("open", "in_progress", "blocked", "completed", "cancelled")

REQUIRED_EVIDENCE_TYPE = "verified-request-response"

RECOMMENDED_ACTION = (
    "Run an authorized request for this endpoint, save raw request/response "
    "evidence, verify its SHA-256, and anchor that evidence to the endpoint."
)

_ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "open": frozenset({"in_progress", "blocked", "completed", "cancelled"}),
    "in_progress": frozenset({"blocked", "completed", "cancelled"}),
    "blocked": frozenset({"in_progress", "completed", "cancelled"}),
    "completed": frozenset(),
    "cancelled": frozenset(),
}


class CoverageTaskError(ValueError):
    """Raised when a coverage task request violates the task contract."""


def task_id_for(project_id: str, asset_id: str) -> str:
    """Return a deterministic, project-local task identifier."""

    digest = hashlib.sha256(f"{project_id}\0{asset_id}".encode("utf-8")).hexdigest()
    return f"CT-{digest[:16]}"


class CoverageTaskStore:
    """Append-only task store rooted at ``<project>/assets/coverage-tasks.json``."""

    def __init__(self, project_path: str | Path):
        self.project_path = Path(project_path).expanduser()
        self.project = load_project(self.project_path)
        self.tasks_path = self.project_path / COVERAGE_TASKS_RELATIVE_PATH
        self.document = self._load_or_initialize()

    def _load_or_initialize(self) -> dict[str, Any]:
        if not self.tasks_path.is_file():
            timestamp = utc_now()
            return {
                "schema_version": SCHEMA_VERSION,
                "project_id": self.project["project_id"],
                "created_at": timestamp,
                "updated_at": timestamp,
                "tasks": [],
                "events": [],
            }
        try:
            document = json.loads(self.tasks_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise CoverageTaskError(
                f"coverage task index is not valid JSON: {self.tasks_path}"
            ) from exc
        if not isinstance(document, dict):
            raise CoverageTaskError("coverage task index must be a JSON object")
        if document.get("schema_version") != SCHEMA_VERSION:
            raise CoverageTaskError("coverage task index has an unsupported schema_version")
        if document.get("project_id") != self.project["project_id"]:
            raise CoverageTaskError("coverage task index project_id does not match project.json")
        for key in ("tasks", "events"):
            if not isinstance(document.get(key), list):
                raise CoverageTaskError(f"coverage task field '{key}' must be an array")
            if not all(isinstance(item, dict) for item in document[key]):
                raise CoverageTaskError(f"every coverage task {key[:-1]} must be an object")
        return document

    def _save(self) -> None:
        self.tasks_path.parent.mkdir(parents=True, exist_ok=True)
        file_descriptor, temporary_name = tempfile.mkstemp(
            dir=self.tasks_path.parent,
            prefix=".coverage-tasks.",
            suffix=".tmp",
        )
        os.close(file_descriptor)
        temporary_path = Path(temporary_name)
        try:
            write_json(temporary_path, self.document)
            os.replace(temporary_path, self.tasks_path)
        finally:
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass

    def _task(self, task_id: str) -> dict[str, Any]:
        for task in self.document["tasks"]:
            if str(task.get("task_id")) == task_id:
                return task
        raise CoverageTaskError(f"coverage task not found: {task_id}")

    def _next_event_id(self) -> str:
        numbers = []
        for event in self.document["events"]:
            value = str(event.get("event_id", ""))
            if value.startswith("CTE-"):
                try:
                    numbers.append(int(value[4:]))
                except ValueError:
                    continue
        return f"CTE-{max(numbers, default=0) + 1:05d}"

    def _current_tasks(self) -> list[dict[str, Any]]:
        events_by_task: dict[str, list[dict[str, Any]]] = {}
        for event in self.document["events"]:
            events_by_task.setdefault(str(event.get("task_id")), []).append(event)
        anchored_asset_ids = {
            str(anchor["asset_id"]) for anchor in AssetGraph(self.project_path).anchors()
        }

        result: list[dict[str, Any]] = []
        for task in self.document["tasks"]:
            history = events_by_task.get(str(task.get("task_id")), [])
            history = [dict(event, status=event.get("to_status")) for event in history]
            current = dict(task)
            if history:
                latest = history[-1]
                current["status"] = str(latest.get("to_status", task.get("status", "open")))
                current["updated_at"] = str(latest.get("changed_at", task.get("updated_at")))
            current["history"] = history
            current["coverage_status"] = (
                "covered" if str(task.get("asset_id")) in anchored_asset_ids else "uncovered"
            )
            result.append(current)
        return sorted(result, key=lambda item: str(item.get("asset_id")))

    def create_task(
        self,
        *,
        asset_id: str,
        reason: str | None = None,
        action: str | None = None,
        operator: str = "web-operator",
    ) -> dict[str, Any]:
        """Create one append-only task for a specific uncovered endpoint."""

        asset_id = asset_id.strip()
        coverage = AssetGraph(self.project_path).coverage()
        gap = next(
            (
                item
                for item in coverage.get("untested_endpoints", [])
                if str(item.get("asset_id")) == asset_id
            ),
            None,
        )
        if gap is None:
            assets = AssetGraph(self.project_path).view()
            asset = next(
                (item for item in assets if str(item.get("asset_id")) == asset_id),
                None,
            )
            if asset is None:
                raise CoverageTaskError(f"coverage task asset not found: {asset_id}")
            if not bool(asset.get("in_scope")):
                raise CoverageTaskError(
                    f"coverage task asset is out of scope: {asset_id}"
                )
            raise CoverageTaskError(
                f"coverage task asset is already covered: {asset_id}"
            )

        task_id = task_id_for(str(self.project["project_id"]), asset_id)
        existing = next(
            (
                task
                for task in self.document["tasks"]
                if str(task.get("task_id")) == task_id
            ),
            None,
        )
        current = None
        if existing:
            current = next(
                item
                for item in self._current_tasks()
                if str(item.get("task_id")) == task_id
            )
        if current is not None:
            return {"task": current, "created": False, "coverage": coverage}

        timestamp = utc_now()
        normalized_reason = (
            reason.strip()
            if isinstance(reason, str) and reason.strip()
            else "uncovered in-scope endpoint"
        )
        normalized_action = (
            action.strip()
            if isinstance(action, str) and action.strip()
            else RECOMMENDED_ACTION
        )
        task = {
            "task_id": task_id,
            "asset_id": asset_id,
            "value": str(gap.get("value", "")),
            "reason": normalized_reason,
            "action": normalized_action,
            "recommended_action": normalized_action,
            "required_evidence_type": REQUIRED_EVIDENCE_TYPE,
            "status": "open",
            "source": "operator",
            "created_at": timestamp,
            "updated_at": timestamp,
        }
        self.document["tasks"].append(task)
        self.document["events"].append(
            {
                "event_id": self._next_event_id(),
                "task_id": task_id,
                "from_status": None,
                "to_status": "open",
                "reason": normalized_reason,
                "changed_at": timestamp,
                "operator": operator,
            }
        )
        self.document["updated_at"] = timestamp
        self._save()

        current = next(
            item for item in self._current_tasks() if str(item.get("task_id")) == task_id
        )
        return {"task": current, "created": True, "coverage": coverage}

    def generate_tasks(self, *, operator: str = "web-operator") -> dict[str, Any]:
        """Create one deterministic task for every uncovered in-scope endpoint."""

        coverage = AssetGraph(self.project_path).coverage()
        existing_ids = {str(task.get("task_id")) for task in self.document["tasks"]}
        timestamp = utc_now()
        created: list[str] = []

        for gap in coverage["untested_endpoints"]:
            asset_id = str(gap["asset_id"])
            value = str(gap["value"])
            task_id = task_id_for(str(self.project["project_id"]), asset_id)
            if task_id in existing_ids:
                continue
            task = {
                "task_id": task_id,
                "asset_id": asset_id,
                "value": value,
                "recommended_action": RECOMMENDED_ACTION,
                "required_evidence_type": REQUIRED_EVIDENCE_TYPE,
                "status": "open",
                "source": "coverage-gap",
                "created_at": timestamp,
                "updated_at": timestamp,
            }
            self.document["tasks"].append(task)
            self.document["events"].append(
                {
                    "event_id": self._next_event_id(),
                    "task_id": task_id,
                    "from_status": None,
                    "to_status": "open",
                    "reason": "uncovered in-scope endpoint detected",
                    "changed_at": timestamp,
                    "operator": operator,
                }
            )
            existing_ids.add(task_id)
            created.append(task_id)

        if created:
            self.document["updated_at"] = timestamp
            self._save()

        current = self._current_tasks()
        return {
            "tasks": current,
            "created_task_ids": created,
            "created_count": len(created),
            "coverage": coverage,
        }

    def list_tasks(self) -> dict[str, Any]:
        """Return current tasks, status statistics, and the coverage snapshot."""

        tasks = self._current_tasks()
        coverage = AssetGraph(self.project_path).coverage()
        stats = {status: 0 for status in TASK_STATUSES}
        for task in tasks:
            stats[str(task["status"])] = stats.get(str(task["status"]), 0) + 1
        return {
            "tasks": tasks,
            "stats": {**stats, "total": len(tasks)},
            "coverage": coverage,
        }

    def _validate_completion(
        self,
        *,
        task: dict[str, Any],
        evidence_id: str | None,
        finding_id: str | None,
    ) -> None:
        if bool(evidence_id) == bool(finding_id):
            raise CoverageTaskError(
                "completed coverage tasks require exactly one evidence_id or finding_id"
            )
        record_type = "evidence" if evidence_id else "finding"
        record_id = evidence_id or finding_id
        anchors = AssetGraph(self.project_path).anchors()
        if not any(
            str(anchor.get("asset_id")) == str(task.get("asset_id"))
            and str(anchor.get("record_type")) == record_type
            and str(anchor.get("record_id")) == str(record_id)
            for anchor in anchors
        ):
            raise CoverageTaskError(
                f"completion record is not anchored to {task.get('asset_id')}: {record_id}"
            )

        if evidence_id:
            try:
                EvidenceStore(self.project_path).show(evidence_id)
            except EvidenceError as exc:
                raise CoverageTaskError(f"completion evidence is not verifiable: {exc}") from exc
        else:
            FindingRegistry(self.project_path).get_finding(finding_id)

    def update_status(
        self,
        *,
        task_id: str,
        status: str,
        reason: str | None = None,
        evidence_id: str | None = None,
        finding_id: str | None = None,
        operator: str = "web-operator",
    ) -> dict[str, Any]:
        """Append one status transition; the original task record stays immutable."""

        task_id = task_id.strip()
        status = status.strip()
        if status not in TASK_STATUSES:
            raise CoverageTaskError(
                f"coverage task status must be one of: {', '.join(TASK_STATUSES)}"
            )
        task = self._task(task_id)
        current = next(
            item for item in self._current_tasks() if str(item.get("task_id")) == task_id
        )
        current_status = str(current["status"])
        if current_status == status:
            return {"task": current, "updated": False}
        if status not in _ALLOWED_TRANSITIONS[current_status]:
            raise CoverageTaskError(
                f"invalid coverage task transition: {current_status} -> {status}"
            )
        if status in {"blocked", "cancelled"} and not (reason and reason.strip()):
            raise CoverageTaskError(f"a reason is required to mark a task {status}")
        if status != "completed" and (evidence_id or finding_id):
            raise CoverageTaskError(
                "evidence_id and finding_id may only be supplied when completing a task"
            )
        if status == "completed":
            self._validate_completion(
                task=task, evidence_id=evidence_id, finding_id=finding_id
            )

        timestamp = utc_now()
        event = {
            "event_id": self._next_event_id(),
            "task_id": task_id,
            "from_status": current_status,
            "to_status": status,
            "reason": reason.strip() if isinstance(reason, str) and reason.strip() else None,
            "evidence_id": (
                evidence_id.strip()
                if isinstance(evidence_id, str) and evidence_id.strip()
                else None
            ),
            "finding_id": (
                finding_id.strip()
                if isinstance(finding_id, str) and finding_id.strip()
                else None
            ),
            "changed_at": timestamp,
            "operator": operator,
        }
        self.document["events"].append(event)
        self.document["updated_at"] = timestamp
        self._save()

        updated = next(
            item for item in self._current_tasks() if str(item.get("task_id")) == task_id
        )
        return {"task": updated, "updated": True}
