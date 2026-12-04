"""The :class:`EventStore` contract (T15.13.1) + its Postgres implementation (0015).

**Why a Protocol, now, for one implementation.** 16b-valkey-events (DEC-085, X12) ships a
Valkey-backed store against this SAME contract -- the whole point of writing the interface
now, with only one real implementation, is that the LATER one is checked by the SAME
contract test (:func:`run_event_store_contract_tests` in
``backend/tests/test_stream_events.py``) instead of inventing its own notion of "correct".
Postgres is used on every target today (no paid Redis/Valkey dependency, DEC-085's own
"Postgres on Azure" note); Valkey (local/k8b only, X12) will be an additive second adapter
later, not a replacement.

**Durable task.** A :class:`StreamTaskRecord` is resumable and idempotent: a crashed
worker's lease (`lease_owner`/`lease_expires_at`) simply expires, and :meth:`EventStore.
try_acquire_lease` lets a different worker claim the SAME task again -- the task's own
``next_seq``/events are untouched by a lease change, so a resumed worker can always replay
``events_since`` to see exactly how far the previous attempt got before deciding what (if
anything) still needs to run. This block does not yet NEED cross-process resumption (the
dormant MVP runs the worker on the same process that accepted the request, same as
``api.conversations``'s existing pattern) -- the lease exists so a LATER block (17-D1's own
job queue, DEC-085) can build real cross-worker resumption on top without a second,
competing mechanism.

**Format version (16b-0, req F).** Every :class:`EventEnvelope` and :class:`StreamTaskRecord`
carries ``v`` (:data:`ENVELOPE_VERSION`) from day one -- a future breaking change to either
shape ships an N/N-1 decoder in the client (checking ``v``), never a silent rename.
"""

from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from sqlalchemy import CursorResult, Result, text
from sqlalchemy.orm import Session

from rag_app.db.models import StreamEvent, StreamTask

ENVELOPE_VERSION = 1

# A task never stays "running" forever without anyone holding its lease: see
# EventStore.try_acquire_lease's own docstring for how a stale lease is detected.
TERMINAL_STATUSES = frozenset({"done", "stopped", "error"})


class StreamTaskNotFound(LookupError):
    """Raised by :meth:`EventStore.append_event` when ``task_id`` names no task -- a
    programming error in the caller (the task is created before anything is ever appended
    to it), never a user-facing condition."""


@dataclass(frozen=True)
class EventEnvelope:
    """One SSE event of a task, replayable by ``seq`` (monotonic, unique per task -- see
    ``stream_events``'s ``UNIQUE (task_id, seq)`` constraint, 0015). ``id`` is the literal
    text an SSE ``id:`` line carries (the client echoes it back as ``Last-Event-ID`` on
    reconnect) -- just the ``seq`` as a string: the task id is already scoped by the URL the
    client reconnects to, so the SSE id itself only needs to be unique and ordered WITHIN one
    task, not globally."""

    id: str
    task_id: uuid.UUID
    seq: int
    v: int
    type: str
    data: dict[str, object]
    created_at: dt.datetime


@dataclass(frozen=True)
class StreamTaskRecord:
    id: uuid.UUID
    conversation_id: uuid.UUID
    kind: str
    status: str
    cancel_requested: bool
    lease_owner: str | None
    lease_expires_at: dt.datetime | None
    v: int
    created_at: dt.datetime
    updated_at: dt.datetime

    @property
    def is_terminal(self) -> bool:
        return self.status in TERMINAL_STATUSES


class EventStore(Protocol):
    """The contract both the Postgres (this module) and the future Valkey (16b-valkey-events)
    implementations must satisfy -- see ``backend/tests/test_stream_events.py``'s
    ``run_event_store_contract_tests`` for the ONE test function both are checked against."""

    def create_task(self, *, conversation_id: uuid.UUID, kind: str) -> StreamTaskRecord:
        """A new task, ``status="running"``, no lease held yet."""

    def get_task(self, task_id: uuid.UUID) -> StreamTaskRecord | None:
        """``None`` when ``task_id`` names no task (never raises -- callers 404)."""

    def append_event(
        self, task_id: uuid.UUID, event_type: str, data: dict[str, object]
    ) -> EventEnvelope:
        """Atomically allocates the next ``seq`` for ``task_id`` and stores the event.
        Raises :class:`StreamTaskNotFound` if the task does not exist."""

    def events_since(self, task_id: uuid.UUID, since_seq: int) -> list[EventEnvelope]:
        """Every event with ``seq > since_seq``, in order -- the Last-Event-ID replay
        primitive. ``since_seq=0`` (no ``Last-Event-ID`` header yet) replays everything."""

    def request_cancel(self, task_id: uuid.UUID) -> None:
        """Sets ``cancel_requested`` -- a no-op if the task does not exist (the stop
        endpoint already 404s on an unowned/unknown task before calling this)."""

    def set_status(self, task_id: uuid.UUID, status: str) -> None:
        """Moves the task to a (usually terminal) status."""

    def try_acquire_lease(self, task_id: uuid.UUID, owner: str, ttl_seconds: float) -> bool:
        """``True`` iff ``owner`` now holds the lease -- granted when nobody holds it, the
        previous holder's lease already expired, or ``owner`` already held it (idempotent
        re-acquisition, e.g. a renewal). ``False`` means a DIFFERENT owner's lease is still
        live: the caller must not run the task. Staleness is ALWAYS decided by the row's own
        ``lease_expires_at``, never by what the caller requests: ``ttl_seconds`` only sizes
        the NEW lease if one is granted, and is never a way for the caller to declare the
        EXISTING lease stale (DA-15-stream-be-fix-1 -- a prior version of this method had a
        branch that granted a non-positive ``ttl_seconds`` request unconditionally, which let
        any caller dispossess a different owner's genuinely live lease). Raises
        :class:`ValueError` if ``ttl_seconds <= 0``."""

    def renew_lease(self, task_id: uuid.UUID, owner: str, ttl_seconds: float) -> bool:
        """``True`` iff ``owner`` still held the lease and it was extended. Raises
        :class:`ValueError` if ``ttl_seconds <= 0``."""


def _rowcount(result: Result[Any]) -> int:
    """Same helper/reasoning as ``rag_app.erasure._rowcount``: a plain ``text()`` UPDATE's
    ``Result`` is typed generically by SQLAlchemy; only a real ``CursorResult`` actually has
    a meaningful ``rowcount`` (always true for the psycopg driver this project uses, never
    for e.g. a DDL statement)."""
    return result.rowcount if isinstance(result, CursorResult) else 0


def _row_to_task(row: StreamTask) -> StreamTaskRecord:
    return StreamTaskRecord(
        id=row.id,
        conversation_id=row.conversation_id,
        kind=row.kind,
        status=row.status,
        cancel_requested=row.cancel_requested,
        lease_owner=row.lease_owner,
        lease_expires_at=row.lease_expires_at,
        v=row.v,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


class PostgresEventStore:
    """The Postgres implementation of :class:`EventStore` (0015's ``stream_tasks``/
    ``stream_events`` tables) -- see this module's own docstring for why a Protocol exists
    at all with only one real implementation today."""

    def __init__(
        self, session: Session, *, now_fn: Callable[[], dt.datetime] | None = None
    ) -> None:
        self._session = session
        # Injectable clock (test-only use): the contract test uses this to make a lease
        # GENUINELY expire by advancing a fake clock, instead of smuggling staleness through
        # ttl_seconds (DA-15-stream-be-fix-1). Production code never passes ``now_fn``.
        self._now = now_fn or (lambda: dt.datetime.now(dt.UTC))

    def create_task(self, *, conversation_id: uuid.UUID, kind: str) -> StreamTaskRecord:
        task = StreamTask(conversation_id=conversation_id, kind=kind, v=ENVELOPE_VERSION)
        self._session.add(task)
        self._session.commit()
        self._session.refresh(task)
        return _row_to_task(task)

    def get_task(self, task_id: uuid.UUID) -> StreamTaskRecord | None:
        task = self._session.get(StreamTask, task_id)
        return _row_to_task(task) if task is not None else None

    def append_event(
        self, task_id: uuid.UUID, event_type: str, data: dict[str, object]
    ) -> EventEnvelope:
        now = dt.datetime.now(dt.UTC)
        # X10 atomic allocation (same "UPDATE ... RETURNING" shape as usage_daily/
        # daily_token_budget): the row lock on `stream_tasks` makes two concurrent
        # appenders for the SAME task impossible to collide on `seq`, never a SELECT
        # followed by a separate UPDATE.
        row = self._session.execute(
            text(
                "UPDATE stream_tasks SET next_seq = next_seq + 1, updated_at = :now"
                " WHERE id = :tid RETURNING next_seq - 1, v"
            ),
            {"tid": task_id, "now": now},
        ).first()
        if row is None:
            raise StreamTaskNotFound(str(task_id))
        seq, v = row
        event = StreamEvent(
            task_id=task_id, seq=seq, v=v, event_type=event_type, data=data, created_at=now
        )
        self._session.add(event)
        self._session.commit()
        return EventEnvelope(
            id=str(seq), task_id=task_id, seq=seq, v=v, type=event_type, data=data, created_at=now
        )

    def events_since(self, task_id: uuid.UUID, since_seq: int) -> list[EventEnvelope]:
        rows = self._session.execute(
            text(
                "SELECT seq, v, event_type, data, created_at FROM stream_events"
                " WHERE task_id = :tid AND seq > :since ORDER BY seq"
            ),
            {"tid": task_id, "since": since_seq},
        ).all()
        return [
            EventEnvelope(
                id=str(seq),
                task_id=task_id,
                seq=seq,
                v=v,
                type=event_type,
                data=data,
                created_at=created_at,
            )
            for seq, v, event_type, data, created_at in rows
        ]

    def request_cancel(self, task_id: uuid.UUID) -> None:
        self._session.execute(
            text(
                "UPDATE stream_tasks SET cancel_requested = true, updated_at = :now"
                " WHERE id = :tid"
            ),
            {"tid": task_id, "now": dt.datetime.now(dt.UTC)},
        )
        self._session.commit()

    def set_status(self, task_id: uuid.UUID, status: str) -> None:
        self._session.execute(
            text("UPDATE stream_tasks SET status = :status, updated_at = :now WHERE id = :tid"),
            {"tid": task_id, "status": status, "now": dt.datetime.now(dt.UTC)},
        )
        self._session.commit()

    def try_acquire_lease(self, task_id: uuid.UUID, owner: str, ttl_seconds: float) -> bool:
        if ttl_seconds <= 0:
            raise ValueError(f"ttl_seconds must be positive, got {ttl_seconds!r}")
        now = self._now()
        expires = now + dt.timedelta(seconds=ttl_seconds)
        # Exclusivity is decided ONLY by the row's own lease_expires_at (DA-15-stream-be-fix-1):
        # granted when nobody holds the lease, the EXISTING lease already expired, or ``owner``
        # already held it (idempotent re-acquire/renew). The caller's own ``ttl_seconds`` never
        # feeds into this WHERE clause -- it only sizes the lease being written, if granted.
        result = self._session.execute(
            text(
                "UPDATE stream_tasks SET lease_owner = :owner, lease_expires_at = :expires,"
                " updated_at = :now WHERE id = :tid AND (lease_owner IS NULL"
                " OR lease_expires_at < :now OR lease_owner = :owner)"
            ),
            {"tid": task_id, "owner": owner, "expires": expires, "now": now},
        )
        self._session.commit()
        return _rowcount(result) == 1

    def renew_lease(self, task_id: uuid.UUID, owner: str, ttl_seconds: float) -> bool:
        if ttl_seconds <= 0:
            raise ValueError(f"ttl_seconds must be positive, got {ttl_seconds!r}")
        now = self._now()
        expires = now + dt.timedelta(seconds=ttl_seconds)
        result = self._session.execute(
            text(
                "UPDATE stream_tasks SET lease_expires_at = :expires, updated_at = :now"
                " WHERE id = :tid AND lease_owner = :owner"
            ),
            {"tid": task_id, "owner": owner, "expires": expires, "now": now},
        )
        self._session.commit()
        return _rowcount(result) == 1
