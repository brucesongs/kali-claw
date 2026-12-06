"""Authorization scope matching for hosts, URLs, wildcards, and CIDRs."""

from __future__ import annotations

import ipaddress
from typing import Iterable
from urllib.parse import urlsplit


class ScopeError(ValueError):
    """Raised when an authorized scope entry is invalid."""


def _host(value: str) -> str:
    value = value.strip()
    if not value:
        raise ScopeError("scope target must not be empty")
    if "://" in value:
        parsed = urlsplit(value)
        if not parsed.hostname:
            raise ScopeError(f"URL scope entry has no hostname: {value}")
        return parsed.hostname.lower()
    return value.lower()


def _entry_kind(entry: str) -> str:
    if entry.startswith("!"):
        return "exclude"
    if "/" in entry:
        try:
            ipaddress.ip_network(entry, strict=False)
        except ValueError as exc:
            raise ScopeError(f"invalid CIDR scope entry: {entry}") from exc
        return "cidr"
    if entry.startswith("*."):
        suffix = entry[2:].lower()
        if not suffix or "*" in suffix:
            raise ScopeError(f"invalid wildcard scope entry: {entry}")
        return "wildcard"
    return "exact"


def validate_scope_entries(entries: Iterable[str]) -> list[str]:
    """Validate and return a de-duplicated scope list."""
    result = list(dict.fromkeys(entry.strip() for entry in entries if entry.strip()))
    if not result:
        raise ScopeError("at least one authorized scope entry is required")
    for entry in result:
        if entry.startswith("!"):
            _entry_kind(entry[1:])
        else:
            _entry_kind(entry)
    return result


def _matches_one(target: str, entry: str) -> bool:
    kind = _entry_kind(entry)
    target_host = _host(target)
    entry_host = _host(entry)

    if kind == "cidr":
        try:
            network = ipaddress.ip_network(entry, strict=False)
            address = ipaddress.ip_address(target_host)
        except ValueError:
            return False
        return address in network

    if kind == "wildcard":
        suffix = entry_host[2:]
        return target_host.endswith(f".{suffix}") and target_host != suffix

    return target_host == entry_host


def is_target_in_scope(target: str, scope_entries: Iterable[str]) -> bool:
    """Return whether a target is covered by include entries and not excluded."""
    entries = list(scope_entries)
    includes = [entry for entry in entries if not entry.startswith("!")]
    excludes = [entry[1:] for entry in entries if entry.startswith("!")]
    if not includes:
        return False

    if not any(_matches_one(target, entry) for entry in includes):
        return False
    return not any(_matches_one(target, entry) for entry in excludes)
