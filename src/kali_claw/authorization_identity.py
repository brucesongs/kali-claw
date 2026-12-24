"""Strong local identity binding for authorization decisions.

Renewal decisions are made by a human using the local workbench. A display
name alone is not an identity, so decisions are bound to the effective local
account name and numeric UID. The UID is recorded in the append-only request
log; the account name is only accepted when it matches that UID.
"""

from __future__ import annotations

import getpass
import os
from dataclasses import dataclass


try:  # pragma: no cover - platform-specific lookup
    import pwd
except ImportError:  # pragma: no cover - non-POSIX fallback
    pwd = None  # type: ignore[assignment]


class AuthorizationIdentityError(ValueError):
    """Raised when an approval identity is not locally verifiable."""


@dataclass(frozen=True)
class SystemUserIdentity:
    """The effective local account making an authorization decision."""

    user: str
    uid: int
    identity_type: str = "system-user"


def current_system_user_identity() -> SystemUserIdentity:
    """Return the effective local account identity, or fail closed."""

    try:
        user = getpass.getuser()
    except Exception as exc:  # pragma: no cover - platform-specific failure
        raise AuthorizationIdentityError(
            "the local system user could not be determined"
        ) from exc

    try:
        uid = os.getuid()
    except AttributeError as exc:  # pragma: no cover - non-POSIX platform
        raise AuthorizationIdentityError(
            "authorization decisions require a POSIX local user identity"
        ) from exc

    if pwd is not None:
        try:
            record = pwd.getpwuid(uid)
        except KeyError as exc:
            raise AuthorizationIdentityError(
                "the local UID does not resolve to a system account"
            ) from exc
        if record.pw_name != user:
            raise AuthorizationIdentityError(
                "the local account name does not match the effective UID"
            )

    if not user or "/" in user or "\\" in user:
        raise AuthorizationIdentityError("the local system user is invalid")
    return SystemUserIdentity(user=user, uid=uid)


def bind_decision_identity(claimed_user: str | None) -> SystemUserIdentity:
    """Bind a decision to the effective local user, rejecting weak names.

    ``claimed_user`` is accepted only when it exactly matches the effective
    account for the current process. Callers should normally omit it and let
    the workbench derive the identity itself.
    """

    identity = current_system_user_identity()
    if claimed_user is not None:
        candidate = claimed_user.strip()
        if not candidate or candidate != identity.user:
            raise AuthorizationIdentityError(
                "approved identity must match the effective local system user"
            )
    return identity
