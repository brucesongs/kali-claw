"""Local authorization profile for repeated kali-claw engagements.

The profile stores only the fields needed to prefill ``project init``. It does
not remove authorization validation; it reduces repetitive input for one local
operator.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


DEFAULT_PROFILE_RELATIVE_PATH = Path(".kali-claw") / "authorization-profile.json"


@dataclass(frozen=True)
class AuthorizationProfile:
    authorization_file: str
    start_time: str
    end_time: str
    emergency_contact: str


def default_profile_path() -> Path:
    override = os.environ.get("KALI_CLAW_AUTHORIZATION_PROFILE")
    if override:
        return Path(override).expanduser()
    return Path.cwd() / DEFAULT_PROFILE_RELATIVE_PATH


def load_profile(path: Path | None = None) -> AuthorizationProfile | None:
    profile_path = path or default_profile_path()
    if not profile_path.is_file():
        return None
    try:
        document: Any = json.loads(profile_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(document, dict):
        return None
    required = {
        "authorization_file",
        "start_time",
        "end_time",
        "emergency_contact",
    }
    if not required.issubset(document):
        return None
    return AuthorizationProfile(
        authorization_file=str(document["authorization_file"]),
        start_time=str(document["start_time"]),
        end_time=str(document["end_time"]),
        emergency_contact=str(document["emergency_contact"]),
    )


def save_profile(profile: AuthorizationProfile, path: Path | None = None) -> Path:
    profile_path = path or default_profile_path()
    profile_path.parent.mkdir(parents=True, exist_ok=True)
    profile_path.write_text(
        json.dumps(asdict(profile), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return profile_path
