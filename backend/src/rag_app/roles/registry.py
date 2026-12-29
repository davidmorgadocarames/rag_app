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
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from rag_app.settings.roles import Role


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
    instance only ever heartbeats from its own single process, so no lock is needed either."""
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
    session.commit()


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
