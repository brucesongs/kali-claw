"""Computed asset graph and test-coverage model for a kali-claw project.

Callers submit raw observations only.  Entity type, parent relation and the
dedupe key are computed here, so an agent or an operator can never invent an
asset hierarchy.  Coverage counts in-scope endpoints that carry at least one
evidence or finding anchor; running a tool is never enough on its own.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from .project import load_project, utc_now, write_json
from .schemas import SCHEMA_VERSION
from .scope import is_target_in_scope


ASSET_TYPES: tuple[str, ...] = (
    "root_domain",
    "subdomain",
    "ip",
    "service",
    "app",
    "endpoint",
)

ANCHOR_RECORD_TYPES: tuple[str, ...] = ("evidence", "finding")

GRAPH_RELATIVE_PATH = "assets/asset-graph.json"

EVIDENCE_INDEX_RELATIVE_PATH = "evidence/evidence-index.json"

FINDING_REGISTRY_RELATIVE_PATH = "vulnerabilities/finding-registry.json"

DEFAULT_SCHEME_PORTS: dict[str, int] = {
    "http": 80,
    "https": 443,
    "ftp": 21,
    "ssh": 22,
    "ws": 80,
    "wss": 443,
}

# Heuristic list of two-label public suffixes.  It is deliberately small: an
# unusual suffix can always be submitted with an explicit ``root_domain`` hint.
MULTI_LABEL_SUFFIXES: frozenset[str] = frozenset(
    {
        "ac.cn",
        "ac.uk",
        "co.in",
        "co.jp",
        "co.kr",
        "co.uk",
        "com.au",
        "com.br",
        "com.cn",
        "com.hk",
        "com.mx",
        "com.sg",
        "com.tr",
        "com.tw",
        "edu.cn",
        "gov.cn",
        "gov.uk",
        "ne.jp",
        "net.au",
        "net.cn",
        "or.jp",
        "org.au",
        "org.cn",
        "org.uk",
    }
)

_RESERVED_ATTRIBUTES = frozenset({"host", "port", "name", "method"})

_HOSTNAME_PATTERN = re.compile(
    r"^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)*$"
)


class AssetError(ValueError):
    """Raised when an observation or an anchor violates the asset contract."""


@dataclass(frozen=True)
class AssetSpec:
    """One computed asset, before it is merged into the stored graph."""

    type: str
    key: str
    value: str
    parent_key: str | None
    scope_target: str
    attributes: dict[str, Any] = field(default_factory=dict)


def _canonical_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def _host_key(host: str) -> str:
    """Return the dedupe form of a host: canonical IP or lowercase hostname."""
    canonical = _canonical_ip(host)
    if canonical is not None:
        return canonical
    return host.strip().lower().rstrip(".")


def _host_display(host: str) -> str:
    """Return a host safe for ``host:port`` composition (IPv6 is bracketed)."""
    key = _host_key(host)
    if _canonical_ip(key) is not None and ":" in key:
        return f"[{key}]"
    return key


def _validate_hostname(host: str) -> str:
    hostname = _host_key(host)
    if not hostname:
        raise AssetError("hostname must not be empty")
    if "*" in hostname:
        raise AssetError(f"a wildcard is a scope entry, not an asset: {host}")
    if not _HOSTNAME_PATTERN.fullmatch(hostname):
        raise AssetError(f"invalid hostname: {host}")
    return hostname


def registrable_domain(hostname: str) -> str:
    """Return the computed root domain of a hostname (heuristic, stdlib-only)."""
    host = _host_key(hostname)
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return last_two


def _normalize_path(path: str) -> str:
    segments = [segment for segment in path.split("/") if segment]
    return "/" + "/".join(segments)


def _split_host_port(value: str) -> tuple[str, int] | None:
    candidate = value.strip()
    if not candidate or "://" in candidate:
        return None
    if candidate.startswith("["):
        host_part, separator, rest = candidate.partition("]")
        if not separator or not rest.startswith(":"):
            return None
        host = host_part[1:]
        port_part = rest[1:]
    else:
        if candidate.count(":") != 1:
            return None
        host, _, port_part = candidate.partition(":")
    if not host or not port_part.isdigit():
        return None
    port = int(port_part)
    if not 1 <= port <= 65535:
        raise AssetError(f"invalid port: {port_part}")
    return host, port


def _split_url(value: str) -> tuple[str, str, int, str, str]:
    try:
        parsed = urlsplit(value.strip())
        port = parsed.port
    except ValueError as exc:
        raise AssetError(f"invalid URL: {value}") from exc
    scheme = parsed.scheme.lower()
    if not scheme or not parsed.hostname:
        raise AssetError(f"URL observation needs a scheme and a host: {value}")
    host = _host_key(parsed.hostname)
    if port is None:
        port = DEFAULT_SCHEME_PORTS.get(scheme, 0)
    if port <= 0:
        raise AssetError(f"cannot derive a port for scheme '{scheme}': {value}")
    return scheme, host, port, _normalize_path(parsed.path or "/"), parsed.query


def _host_specs(host: str, *, explicit_root: bool = False) -> list[AssetSpec]:
    canonical = _canonical_ip(host)
    if canonical is not None:
        return [AssetSpec("ip", f"ip:{canonical}", canonical, None, canonical, {})]
    hostname = _validate_hostname(host)
    root = hostname if explicit_root else registrable_domain(hostname)
    root_spec = AssetSpec("root_domain", f"root_domain:{root}", root, None, root, {})
    if hostname == root:
        return [root_spec]
    subdomain = AssetSpec(
        "subdomain", f"subdomain:{hostname}", hostname, root_spec.key, hostname, {}
    )
    return [root_spec, subdomain]


def _service_spec(host: str, port: int, attributes: Mapping[str, Any]) -> AssetSpec:
    display = _host_display(host)
    parent = _host_specs(host)[-1]
    return AssetSpec(
        "service",
        f"service:{display}:{port}",
        f"{display}:{port}",
        parent.key,
        _host_key(host),
        dict(attributes),
    )


def _endpoint_spec(
    scheme: str,
    host: str,
    port: int,
    path: str,
    query: str,
    method: str | None,
    attributes: Mapping[str, Any],
) -> AssetSpec:
    display = _host_display(host)
    port_part = "" if port == DEFAULT_SCHEME_PORTS.get(scheme) else f":{port}"
    value = f"{scheme}://{display}{port_part}{path}"
    payload = dict(attributes)
    if method:
        payload["method"] = method.strip().upper()
    if query:
        payload["query"] = query
    return AssetSpec(
        "endpoint",
        f"endpoint:{value}",
        value,
        f"service:{display}:{port}",
        _host_key(host),
        payload,
    )


def _app_spec(
    host: str,
    port: int,
    name: str,
    attributes: Mapping[str, Any],
) -> AssetSpec:
    display = _host_display(host)
    label = name.strip().strip("/").lower()
    if not label:
        raise AssetError("app observation needs a non-empty name")
    if port:
        value = f"{display}:{port}/{label}"
        key = f"app:{display}:{port}:{label}"
        parent_key = f"service:{display}:{port}"
    else:
        value = f"{display}/{label}"
        key = f"app:{display}:{label}"
        parent_key = _host_specs(host)[-1].key
    return AssetSpec("app", key, value, parent_key, _host_key(host), dict(attributes))


def _observation_parts(observation: Mapping[str, Any] | str) -> tuple[str, str | None, dict[str, Any]]:
    if isinstance(observation, str):
        return observation.strip(), None, {}
    if not isinstance(observation, Mapping):
        raise AssetError("observations must be strings or objects")
    value = observation.get("value")
    if not isinstance(value, str) or not value.strip():
        raise AssetError("every observation object must carry a non-empty string 'value'")
    hint = observation.get("type")
    if hint is not None and hint not in ASSET_TYPES:
        raise AssetError(f"unknown asset type: {hint}")
    attributes = observation.get("attributes") or {}
    if not isinstance(attributes, Mapping):
        raise AssetError("observation attributes must be an object")
    return value.strip(), hint, dict(attributes)


def derive_assets(observation: Mapping[str, Any] | str) -> list[AssetSpec]:
    """Compute the assets implied by one raw observation (ancestors first)."""
    value, hint, attributes = _observation_parts(observation)
    if not value:
        raise AssetError("observation value is required")
    extra = {key: item for key, item in attributes.items() if key not in _RESERVED_ATTRIBUTES}
    method = attributes.get("method")
    method = method if isinstance(method, str) and method.strip() else None
    explicit_root = hint == "root_domain"

    specs: list[AssetSpec]
    if "://" in value:
        scheme, host, port, path, query = _split_url(value)
        host_specs = _host_specs(host, explicit_root=explicit_root)
        if hint == "service":
            specs = host_specs + [_service_spec(host, port, extra)]
        elif hint == "app":
            name = attributes.get("name")
            label = name if isinstance(name, str) and name.strip() else path.strip("/") or host
            specs = host_specs + [
                _service_spec(host, port, {}),
                _app_spec(host, port, label, extra),
            ]
        elif hint in {"root_domain", "subdomain", "ip"}:
            specs = host_specs
        else:
            specs = host_specs + [
                _service_spec(host, port, {}),
                _endpoint_spec(scheme, host, port, path, query, method, extra),
            ]
    else:
        host_port = _split_host_port(value)
        if host_port is not None:
            host, port = host_port
            host_specs = _host_specs(host, explicit_root=explicit_root)
            if hint == "app":
                name = attributes.get("name")
                label = name if isinstance(name, str) and name.strip() else host
                specs = host_specs + [
                    _service_spec(host, port, {}),
                    _app_spec(host, port, label, extra),
                ]
            elif hint in {"root_domain", "subdomain", "ip"}:
                specs = host_specs
            else:
                specs = host_specs + [_service_spec(host, port, extra)]
        elif hint == "app":
            host = attributes.get("host")
            if not isinstance(host, str) or not host.strip():
                raise AssetError(
                    "an app observation needs a URL or an explicit 'host' attribute"
                )
            host_specs = _host_specs(host)
            port_attribute = attributes.get("port")
            port = int(port_attribute) if isinstance(port_attribute, int) else 0
            name = attributes.get("name")
            label = name if isinstance(name, str) and name.strip() else value
            if port:
                specs = host_specs + [
                    _service_spec(host, port, {}),
                    _app_spec(host, port, label, extra),
                ]
            else:
                specs = host_specs + [_app_spec(host, 0, label, extra)]
        else:
            if "/" in value:
                raise AssetError(
                    f"an endpoint observation must be a URL with a scheme: {value}"
                )
            specs = _host_specs(value, explicit_root=explicit_root)

    primary = specs[-1]
    if hint is not None and primary.type != hint:
        raise AssetError(
            f"type hint '{hint}' contradicts the computed asset type "
            f"'{primary.type}' for observation: {value}"
        )
    return specs


def _node_id(key: str) -> str:
    return "n" + hashlib.sha1(key.encode("utf-8")).hexdigest()[:10]


def _sort_key(asset: Mapping[str, Any]) -> tuple[int, str]:
    order = ASSET_TYPES.index(str(asset.get("type"))) if asset.get("type") in ASSET_TYPES else len(ASSET_TYPES)
    return order, str(asset.get("asset_id", ""))


def render_tree(assets: Iterable[Mapping[str, Any]]) -> str:
    """Render the asset graph as an indented text tree."""
    items = [dict(asset) for asset in assets]
    known = {str(item.get("asset_id")) for item in items}
    children: dict[str | None, list[dict[str, Any]]] = {}
    for item in items:
        parent = item.get("parent_id")
        parent_key = str(parent) if parent in known else None
        children.setdefault(parent_key, []).append(item)

    lines = [f"Asset graph: {len(items)} assets"]
    visited: set[str] = set()

    def walk(parent_key: str | None, depth: int) -> None:
        for item in sorted(children.get(parent_key, []), key=_sort_key):
            asset_id = str(item.get("asset_id"))
            if asset_id in visited:
                continue
            visited.add(asset_id)
            flags = ["in-scope" if item.get("in_scope") else "out-of-scope"]
            anchors = item.get("anchors") or []
            if anchors:
                flags.append(f"anchored={len(anchors)}")
            lines.append(
                f"{'  ' * depth}- {item.get('type')} {item.get('value')} "
                f"[{', '.join(flags)}] ({asset_id})"
            )
            walk(asset_id, depth + 1)

    walk(None, 0)
    for item in sorted(items, key=_sort_key):
        if str(item.get("asset_id")) not in visited:
            lines.append(f"- {item.get('type')} {item.get('value')} (unreachable: {item.get('asset_id')})")
    return "\n".join(lines)


def render_mermaid(assets: Iterable[Mapping[str, Any]]) -> str:
    """Render the asset graph as a Mermaid flowchart."""
    items = sorted((dict(asset) for asset in assets), key=_sort_key)
    ids = {str(item.get("asset_id")): _node_id(str(item.get("asset_id"))) for item in items}
    lines = ["graph TD"]
    for item in items:
        asset_id = str(item.get("asset_id"))
        label = f"{item.get('type')} {item.get('value')}".replace('"', "'")
        lines.append(f'    {ids[asset_id]}["{label}"]')
    for item in items:
        parent = str(item.get("parent_id")) if item.get("parent_id") is not None else None
        if parent in ids:
            lines.append(f"    {ids[parent]} --> {ids[str(item.get('asset_id'))]}")
    return "\n".join(lines)


def _read_records(path: Path, key: str) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return []
    if not isinstance(document, Mapping):
        return []
    records = document.get(key)
    if not isinstance(records, list):
        return []
    return [record for record in records if isinstance(record, dict)]


class AssetGraph:
    """Append-only asset graph rooted at ``<project>/assets/asset-graph.json``."""

    def __init__(self, project_path: str | Path):
        self.project_path = Path(project_path).expanduser()
        self.project = load_project(self.project_path)
        self.graph_path = self.project_path / GRAPH_RELATIVE_PATH
        self.scope_entries = [str(item) for item in self.project["target"]["assets"]]
        self.document = self._load_or_initialize()

    def _load_or_initialize(self) -> dict[str, Any]:
        if not self.graph_path.is_file():
            timestamp = utc_now()
            return {
                "schema_version": SCHEMA_VERSION,
                "project_id": self.project["project_id"],
                "created_at": timestamp,
                "updated_at": timestamp,
                "assets": [],
                "anchors": [],
                "observations": [],
            }
        try:
            document = json.loads(self.graph_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise AssetError(f"asset graph is not valid JSON: {self.graph_path}") from exc
        if not isinstance(document, dict):
            raise AssetError("asset graph must be a JSON object")
        if document.get("project_id") != self.project["project_id"]:
            raise AssetError("asset graph project_id does not match project.json")
        for key in ("assets", "anchors", "observations"):
            if not isinstance(document.get(key), list):
                raise AssetError(f"asset graph field '{key}' must be an array")
        if not all(isinstance(item, dict) for item in document["assets"]):
            raise AssetError("every asset graph asset must be an object")
        return document

    def save(self) -> None:
        self.graph_path.parent.mkdir(parents=True, exist_ok=True)
        file_descriptor, temporary_name = tempfile.mkstemp(
            dir=self.graph_path.parent,
            prefix=".asset-graph.",
            suffix=".tmp",
        )
        os.close(file_descriptor)
        temporary_path = Path(temporary_name)
        try:
            write_json(temporary_path, self.document)
            os.replace(temporary_path, self.graph_path)
        finally:
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass

    def add_observations(
        self,
        observations: Iterable[Mapping[str, Any] | str],
        *,
        source: str = "operator",
    ) -> dict[str, Any]:
        """Merge raw observations into the graph; never rewrites existing assets."""
        if isinstance(observations, (str, bytes, Mapping)):
            raise AssetError("observations must be a sequence of observations")
        items = list(observations)
        if not items:
            raise AssetError("at least one observation is required")

        timestamp = utc_now()
        stored = {str(asset.get("asset_id")): asset for asset in self.document["assets"]}
        created: list[str] = []
        updated: list[str] = []
        conflicts: list[dict[str, Any]] = []
        appended: list[dict[str, Any]] = []

        for observation in items:
            specs = derive_assets(observation)
            observation_source = (
                source.strip() if isinstance(source, str) and source.strip() else "operator"
            )
            if isinstance(observation, Mapping):
                candidate = observation.get("source")
                if isinstance(candidate, str) and candidate.strip():
                    observation_source = candidate.strip()

            for spec in specs:
                asset = stored.get(spec.key)
                if asset is None:
                    asset = {
                        "asset_id": spec.key,
                        "type": spec.type,
                        "value": spec.value,
                        "parent_id": spec.parent_key,
                        "scope_target": spec.scope_target,
                        "attributes": dict(spec.attributes),
                        "sources": [observation_source],
                        "observation_count": 0,
                        "first_seen": timestamp,
                        "last_seen": timestamp,
                    }
                    self.document["assets"].append(asset)
                    stored[spec.key] = asset
                    created.append(spec.key)
                else:
                    if asset.get("parent_id") != spec.parent_key:
                        conflicts.append(
                            {
                                "asset_id": spec.key,
                                "kept_parent_id": asset.get("parent_id"),
                                "rejected_parent_id": spec.parent_key,
                            }
                        )
                    attributes = asset.setdefault("attributes", {})
                    for key, item in spec.attributes.items():
                        attributes.setdefault(key, item)
                    sources = asset.setdefault("sources", [])
                    if observation_source not in sources:
                        sources.append(observation_source)
                    asset["last_seen"] = timestamp
                    updated.append(spec.key)
                asset["observation_count"] = int(asset.get("observation_count", 0)) + 1

            value, hint, _ = _observation_parts(observation)
            appended.append(
                {
                    "value": value,
                    "type": hint,
                    "source": observation_source,
                    "observed_at": timestamp,
                    "asset_ids": [spec.key for spec in specs],
                }
            )

        self.document["observations"].extend(appended)
        self.document["updated_at"] = timestamp
        self.save()
        return {
            "observations": len(appended),
            "created": sorted(set(created)),
            "updated": sorted(set(updated) - set(created)),
            "conflicts": conflicts,
            "asset_count": len(self.document["assets"]),
        }

    def _asset(self, asset_id: str) -> dict[str, Any]:
        for asset in self.document["assets"]:
            if str(asset.get("asset_id")) == asset_id:
                return asset
        raise AssetError(f"asset not found: {asset_id}")

    def has_asset(self, asset_id: str) -> bool:
        """Report whether ``asset_id`` exists in this graph."""

        if not isinstance(asset_id, str) or not asset_id.strip():
            return False
        candidate = asset_id.strip()
        return any(
            str(asset.get("asset_id")) == candidate for asset in self.document["assets"]
        )

    def _record_anchors(self) -> list[dict[str, Any]]:
        anchors: list[dict[str, Any]] = []
        for record in _read_records(
            self.project_path / EVIDENCE_INDEX_RELATIVE_PATH, "records"
        ):
            asset_id = record.get("asset_id")
            if isinstance(asset_id, str) and asset_id.strip():
                anchors.append(
                    {
                        "asset_id": asset_id.strip(),
                        "record_type": "evidence",
                        "record_id": str(record.get("evidence_id", "")),
                        "source": "evidence-record",
                    }
                )
        for finding in _read_records(
            self.project_path / FINDING_REGISTRY_RELATIVE_PATH, "findings"
        ):
            asset_id = finding.get("asset_id")
            if isinstance(asset_id, str) and asset_id.strip():
                anchors.append(
                    {
                        "asset_id": asset_id.strip(),
                        "record_type": "finding",
                        "record_id": str(finding.get("finding_id", "")),
                        "source": "finding-record",
                    }
                )
        return anchors

    def anchors(self) -> list[dict[str, Any]]:
        """Return every anchor from the graph log and from record-level fields."""
        collected: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str]] = set()
        for anchor in list(self.document["anchors"]) + self._record_anchors():
            if not isinstance(anchor, dict):
                continue
            asset_id = str(anchor.get("asset_id", "")).strip()
            record_type = str(anchor.get("record_type", "")).strip()
            record_id = str(anchor.get("record_id", "")).strip()
            if not asset_id or not record_type or not record_id:
                continue
            identity = (asset_id, record_type, record_id)
            if identity in seen:
                continue
            seen.add(identity)
            collected.append(dict(anchor, asset_id=asset_id, record_type=record_type, record_id=record_id))
        return collected

    def view(self) -> list[dict[str, Any]]:
        """Return stored assets enriched with computed scope and anchor state."""
        anchors = self.anchors()
        by_asset: dict[str, list[dict[str, Any]]] = {}
        for anchor in anchors:
            by_asset.setdefault(str(anchor["asset_id"]), []).append(anchor)
        result: list[dict[str, Any]] = []
        for asset in self.document["assets"]:
            item = dict(asset)
            scope_target = str(asset.get("scope_target", ""))
            item["in_scope"] = bool(scope_target) and is_target_in_scope(
                scope_target, self.scope_entries
            )
            item["anchors"] = by_asset.get(str(asset.get("asset_id")), [])
            result.append(item)
        return result

    def anchor(
        self,
        *,
        asset_id: str,
        record_type: str,
        record_id: str,
        note: str | None = None,
    ) -> dict[str, Any]:
        """Bind one existing evidence or finding record to one existing asset."""
        if record_type not in ANCHOR_RECORD_TYPES:
            raise AssetError(f"anchor record type must be one of: {', '.join(ANCHOR_RECORD_TYPES)}")
        asset_id = asset_id.strip()
        record_id = record_id.strip()
        if not asset_id or not record_id:
            raise AssetError("asset_id and record_id are required")
        self._asset(asset_id)

        if record_type == "evidence":
            records = _read_records(self.project_path / EVIDENCE_INDEX_RELATIVE_PATH, "records")
            identifier = "evidence_id"
        else:
            records = _read_records(self.project_path / FINDING_REGISTRY_RELATIVE_PATH, "findings")
            identifier = "finding_id"
        if not records:
            raise AssetError(f"no {record_type} records exist in this project")
        if not any(str(record.get(identifier)) == record_id for record in records):
            raise AssetError(f"{record_type} record not found: {record_id}")

        for existing in self.document["anchors"]:
            if (
                str(existing.get("asset_id")) == asset_id
                and str(existing.get("record_type")) == record_type
                and str(existing.get("record_id")) == record_id
            ):
                return {"anchor": existing, "created": False}

        entry = {
            "asset_id": asset_id,
            "record_type": record_type,
            "record_id": record_id,
            "source": "asset-anchor",
            "anchored_at": utc_now(),
            "note": note.strip() if isinstance(note, str) and note.strip() else None,
        }
        self.document["anchors"].append(entry)
        self.document["updated_at"] = entry["anchored_at"]
        self.save()
        return {"anchor": entry, "created": True}

    def counts_by_type(self, assets: Iterable[Mapping[str, Any]] | None = None) -> dict[str, int]:
        items = list(assets) if assets is not None else self.view()
        counts = {asset_type: 0 for asset_type in ASSET_TYPES}
        for item in items:
            counts[str(item.get("type"))] = counts.get(str(item.get("type")), 0) + 1
        return counts

    def coverage(self) -> dict[str, Any]:
        """Return tested/in-scope endpoint coverage and the untested list."""
        assets = self.view()
        anchors = self.anchors()
        anchored_ids = {str(anchor["asset_id"]) for anchor in anchors}
        known = {str(item.get("asset_id")) for item in assets}
        in_scope_by_id = {str(item.get("asset_id")): bool(item.get("in_scope")) for item in assets}

        endpoints = [item for item in assets if item.get("type") == "endpoint"]
        in_scope_endpoints = [item for item in endpoints if item.get("in_scope")]
        tested = [item for item in in_scope_endpoints if str(item.get("asset_id")) in anchored_ids]
        untested = sorted(
            (item for item in in_scope_endpoints if str(item.get("asset_id")) not in anchored_ids),
            key=lambda item: str(item.get("asset_id")),
        )
        denominator = len(in_scope_endpoints)
        numerator = len(tested)
        percentage = round(numerator / denominator * 100, 1) if denominator else None

        evidence_records = _read_records(
            self.project_path / EVIDENCE_INDEX_RELATIVE_PATH, "records"
        )
        findings = _read_records(
            self.project_path / FINDING_REGISTRY_RELATIVE_PATH, "findings"
        )
        return {
            "schema_version": SCHEMA_VERSION,
            "project_id": self.project["project_id"],
            "generated_at": utc_now(),
            "scope_entries": self.scope_entries,
            "numerator": numerator,
            "denominator": denominator,
            "coverage_percent": percentage,
            "tested_endpoints": sorted(str(item.get("asset_id")) for item in tested),
            "untested_endpoints": [
                {"asset_id": str(item.get("asset_id")), "value": str(item.get("value"))}
                for item in untested
            ],
            "asset_count": len(assets),
            "counts_by_type": self.counts_by_type(assets),
            "out_of_scope_assets": sum(1 for item in assets if not item.get("in_scope")),
            "out_of_scope_endpoints": len(endpoints) - denominator,
            "anchor_count": len(anchors),
            "dangling_anchor_asset_ids": sorted(
                {str(anchor["asset_id"]) for anchor in anchors if str(anchor["asset_id"]) not in known}
            ),
            "anchored_out_of_scope_asset_ids": sorted(
                {
                    str(anchor["asset_id"])
                    for anchor in anchors
                    if str(anchor["asset_id"]) in known and not in_scope_by_id[str(anchor["asset_id"])]
                }
            ),
            "evidence_records": len(evidence_records),
            "findings": len(findings),
        }

    def graph_document(self) -> dict[str, Any]:
        assets = self.view()
        known = {str(item.get("asset_id")) for item in assets}
        children: dict[str, list[str]] = {}
        for item in assets:
            parent = item.get("parent_id")
            if parent is not None and str(parent) in known:
                children.setdefault(str(parent), []).append(str(item.get("asset_id")))
        enriched = []
        for item in assets:
            entry = dict(item)
            entry["child_ids"] = sorted(children.get(str(item.get("asset_id")), []))
            enriched.append(entry)
        return {
            "schema_version": SCHEMA_VERSION,
            "project_id": self.project["project_id"],
            "generated_at": utc_now(),
            "scope_entries": self.scope_entries,
            "counts_by_type": self.counts_by_type(assets),
            "assets": enriched,
            "anchors": self.anchors(),
            "observations": list(self.document["observations"]),
        }


def coverage_for_project(project_path: str | Path) -> dict[str, Any] | None:
    """Return coverage for a project, or None when no asset graph was recorded."""
    path = Path(project_path).expanduser()
    if not (path / GRAPH_RELATIVE_PATH).is_file():
        return None
    return AssetGraph(path).coverage()
