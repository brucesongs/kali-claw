from __future__ import annotations

from datetime import datetime, timedelta, timezone


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def iso(value: datetime) -> str:
    return value.isoformat()


def active_authorization_window(
    now: datetime | None = None,
    *,
    duration: timedelta = timedelta(hours=24),
    margin: timedelta = timedelta(minutes=5),
) -> tuple[str, str]:
    current = now or now_utc()
    return iso(current - margin), iso(current + duration)


def not_started_authorization_window(
    now: datetime | None = None,
    *,
    duration: timedelta = timedelta(hours=24),
    margin: timedelta = timedelta(minutes=5),
) -> tuple[str, str]:
    current = now or now_utc()
    start = current + margin
    return iso(start), iso(start + duration)


def expired_authorization_window(
    now: datetime | None = None,
    *,
    duration: timedelta = timedelta(hours=24),
    margin: timedelta = timedelta(minutes=5),
) -> tuple[str, str]:
    current = now or now_utc()
    return iso(current - duration - margin), iso(current - margin)
