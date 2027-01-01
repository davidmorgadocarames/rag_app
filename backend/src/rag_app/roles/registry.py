"""The `role_heartbeats` table (migration 0028): each running role instance periodically
records `{role, version, model(s), declared hardware}` here -- see migration 0028's own
docstring for the full design rationale (one row per process, staleness decided only by
`last_seen_at`).

Feeds later, still-dormant admin/observability features -- this module itself has no HTTP
route and no dormant/launched state of its own, it is a plain data-access helper called by
whatever process starts a role.
"""

from __future__ import annotations

import datetime as dt
import json
import uuid
from dataclasses import dataclass
from typing import Any, Final

from sqlalchemy import text
from sqlalchemy.orm import Session

from rag_app.settings.roles import Role

# DA-16b-2: `hardware` is a free-form jsonb column read later by admin/observability
# features; without a fixed allow-list a caller could put a hostname, IP, env var or path
# in there. Matches the existing `rag_app.eval.latency.machine_info()` hardware-fact shape
# (cpu/cpu_count/ram_gib/gpu) plus the `ram_gb`/`gpu_vram_gb` spelling already used by the
# model catalogue -- no network-identifying or secret-shaped key is on this list.
_ALLOWED_HARDWARE_KEYS: Final[frozenset[str]] = frozenset(
    {"cpu", "cpu_count", "ram_gib", "ram_gb", "gpu", "gpu_vram_gb"}
)


class DisallowedHardwareKeyError(ValueError):
    """Raised when ``hardware`` carries a key outside the fixed allow-list (DA-16b-2) --
    guards against a hostname, IP, env var, path or secret ever reaching this table, which
    `secrag_backup` can read."""


class InvalidModelEntryError(ValueError):
    """Raised when ``models`` contains anything other than a non-empty string -- the column
    stores model identifiers (e.g. ``"qwen2.5:7b"``), never arbitrary objects."""


def _validate_hardware(hardware: dict[str, Any]) -> None:
    unknown = set(hardware) - _ALLOWED_HARDWARE_KEYS
    if unknown:
        raise DisallowedHardwareKeyError(
            f"hardware key(s) not allow-listed: {sorted(unknown)};"
            f" allowed: {sorted(_ALLOWED_HARDWARE_KEYS)}"
        )


def _validate_models(models: list[str]) -> None:
    for entry in models:
        if not isinstance(entry, str) or not entry.strip():
            raise InvalidModelEntryError(f"models must be non-empty strings, got {entry!r}")


@dataclass(frozen=True)
class RoleHeartbeat:
    instance_id: uuid.UUID
    role: Role
    version: str
    models: list[str]
    hardware: dict[str, Any]
    started_at: dt.datetime
    last_seen_at: dt.datetime


def _row_to_heartbeat(row: Any) -> RoleHeartbeat:
    instance_id, role, version, models, hardware, started_at, last_seen_at = row
    return RoleHeartbeat(
        instance_id=instance_id,
        role=role,
        version=version,
        models=list(models) if isinstance(models, list) else json.loads(models),
        hardware=dict(hardware) if isinstance(hardware, dict) else json.loads(hardware),
        started_at=started_at,
        last_seen_at=last_seen_at,
    )


def record_heartbeat(
    session: Session,
    instance_id: uuid.UUID,
    role: Role,
    version: str,
    models: list[str],
    hardware: dict[str, Any],
) -> None:
    """Upserts this instance's row: a fresh ``INSERT`` the first time this ``instance_id``
    heartbeats (a new process start -- see this module's docstring: an ``instance_id`` is
    never reused across a restart), then an ``UPDATE`` of the volatile columns
    (``models``/``hardware`` can legitimately change across the process's own lifetime,
    e.g. a model reload) and ``last_seen_at`` on every later tick. One statement, so two
    concurrent heartbeats for two DIFFERENT instances never race each other; the same
    instance only ever heartbeats from its own single process, so no lock is needed either.

    Validates ``hardware``'s keys against a fixed allow-list and that every ``models``
    entry is a non-empty string BEFORE issuing any SQL (DA-16b-2) -- a caller never pays
    for a half-written row on a rejected payload.

    Does **not** commit (DA-16b-4): the caller owns the transaction boundary, same as every
    other plain data-access helper in this module (``active_roles`` never commits either);
    a periodic-tick caller decides for itself when to commit its own session."""
    _validate_hardware(hardware)
    _validate_models(models)
    session.execute(
        text(
            """
            INSERT INTO role_heartbeats
                (instance_id, role, version, models, hardware, started_at, last_seen_at)
            VALUES (:instance_id, :role, :version, :models, :hardware, now(), now())
            ON CONFLICT (instance_id) DO UPDATE SET
                role = EXCLUDED.role,
                version = EXCLUDED.version,
                models = EXCLUDED.models,
                hardware = EXCLUDED.hardware,
                last_seen_at = now()
            """
        ),
        {
            "instance_id": instance_id,
            "role": role,
            "version": version,
            "models": json.dumps(models),
            "hardware": json.dumps(hardware),
        },
    )


def active_roles(session: Session, stale_after: dt.timedelta) -> list[RoleHeartbeat]:
    """Every instance whose ``last_seen_at`` is within ``stale_after`` of now -- a process
    that stopped heartbeating (crashed, or was scaled down) simply ages out of this list on
    its own; nothing deletes its row (see migration 0028's docstring).

    ``stale_after`` must be positive: zero or a negative window would silently return an
    empty list (or rows from the future), hiding a caller bug as "no instances running"."""
    if stale_after <= dt.timedelta(0):
        raise ValueError(f"stale_after must be positive, got {stale_after!r}")
    rows = session.execute(
        text(
            """
            SELECT instance_id, role, version, models, hardware, started_at, last_seen_at
            FROM role_heartbeats
            WHERE last_seen_at > now() - make_interval(secs => :stale_after_seconds)
            ORDER BY role, started_at
            """
        ),
        {"stale_after_seconds": stale_after.total_seconds()},
    ).all()
    return [_row_to_heartbeat(row) for row in rows]
