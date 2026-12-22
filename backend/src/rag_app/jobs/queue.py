"""The `jobs` table (0024, T17.2.1): a generic, cross-process job queue -- `FOR UPDATE SKIP
LOCKED` claim, `pg_notify` wake-up, a lease with the SAME "staleness decided only by the
row's own `lease_expires_at`" contract `rag_app.streaming.events.PostgresEventStore` already
uses (DA-15-stream-be-fix-1), Fernet-encrypted payload. See migration 0024's own docstring
for the full design rationale (status machine, back-off, the `revision`/SSE contract).

One shared mechanism (DEC-085): every later producer (16b-roles-be's `chat_generation`, a
future doc-gen/tex-sandbox job...) enqueues through :func:`enqueue` and a worker process
(`rag_app.jobs.worker`) claims it through :func:`claim_next` -- nobody builds a second queue.
"""

from __future__ import annotations

import datetime as dt
import json
import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import CursorResult, Result, text
from sqlalchemy.orm import Session

from rag_app.crypto import decrypt, encrypt, unwrap_key
from rag_app.db.models import User

PAYLOAD_VERSION = 1

# A job never stays claimed forever without anyone holding its lease: `claim_next`'s own
# WHERE clause is what reclaims a `starting`/`running` row whose lease already expired.
TERMINAL_STATUSES = frozenset({"done", "failed", "cancelled"})
CLAIMED_STATUSES = frozenset({"starting", "running"})

# `pg_notify` channel a worker LISTENs on to wake up immediately on `enqueue` instead of
# only polling (`rag_app.jobs.worker`) -- a missed notification is never fatal, the worker's
# own bounded poll is the fallback.
QUEUE_CHANNEL = "jobs_queue"


class JobNotFound(LookupError):
    """Raised by an operation that names a job id which does not exist."""


class UserHasNoDataKey(LookupError):
    """Raised by :func:`enqueue`/:func:`load_payload` when the owning user has no
    (unwrappable) data key -- a job's payload is never stored, or returned, unencrypted."""


@dataclass(frozen=True)
class JobRecord:
    id: uuid.UUID
    user_id: uuid.UUID
    kind: str
    status: str
    cancel_requested: bool
    lease_owner: str | None
    lease_expires_at: dt.datetime | None
    attempts: int
    next_run_at: dt.datetime | None
    progress: int
    revision: int
    error: str | None
    v: int
    created_at: dt.datetime
    updated_at: dt.datetime

    @property
    def is_terminal(self) -> bool:
        return self.status in TERMINAL_STATUSES


def _rowcount(result: Result[Any]) -> int:
    """Same helper/reasoning as `rag_app.erasure._rowcount`/`rag_app.streaming.events.
    _rowcount`: a plain `text()` UPDATE's `Result` is typed generically by SQLAlchemy; only a
    real `CursorResult` actually has a meaningful `rowcount` (always true for the psycopg
    driver this project uses, never for e.g. a DDL statement)."""
    return result.rowcount if isinstance(result, CursorResult) else 0


_COLUMNS = (
    "id, user_id, kind, status, cancel_requested, lease_owner, lease_expires_at,"
    " attempts, next_run_at, progress, revision, error, v, created_at, updated_at"
)


def _row_to_job(row: Any) -> JobRecord:
    (
        id_,
        user_id,
        kind,
        status,
        cancel_requested,
        lease_owner,
        lease_expires_at,
        attempts,
        next_run_at,
        progress,
        revision,
        error,
        v,
        created_at,
        updated_at,
    ) = row
    return JobRecord(
        id=id_,
        user_id=user_id,
        kind=kind,
        status=status,
        cancel_requested=cancel_requested,
        lease_owner=lease_owner,
        lease_expires_at=lease_expires_at,
        attempts=attempts,
        next_run_at=next_run_at,
        progress=progress,
        revision=revision,
        error=error,
        v=v,
        created_at=created_at,
        updated_at=updated_at,
    )


def _user_key(session: Session, user_id: uuid.UUID) -> bytes:
    user = session.get(User, user_id)
    if user is None or user.key is None:
        raise UserHasNoDataKey(str(user_id))
    return unwrap_key(user.key.wrapped_key)


def enqueue(
    session: Session, *, user_id: uuid.UUID, kind: str, payload: dict[str, Any]
) -> JobRecord:
    """Creates a new `queued` job for `user_id`. `payload` is Fernet-encrypted with the
    owning user's per-user data key (same scheme as `messages.content_encrypted`) before it
    is ever written -- raises :class:`UserHasNoDataKey` rather than storing it in the clear.
    Wakes an idle worker via `pg_notify`; a missed notification is never fatal (see the
    module docstring)."""
    key = _user_key(session, user_id)
    encrypted = encrypt(key, json.dumps(payload))
    job_id = uuid.uuid4()
    now = dt.datetime.now(dt.UTC)
    row = session.execute(
        text(
            "INSERT INTO jobs (id, user_id, kind, payload, v, created_at, updated_at)"
            f" VALUES (:id, :uid, :kind, :payload, :v, :now, :now) RETURNING {_COLUMNS}"
        ),
        {
            "id": job_id,
            "uid": user_id,
            "kind": kind,
            "payload": encrypted,
            "v": PAYLOAD_VERSION,
            "now": now,
        },
    ).first()
    session.execute(
        text("SELECT pg_notify(:channel, :payload)"),
        {"channel": QUEUE_CHANNEL, "payload": str(job_id)},
    )
    session.commit()
    assert row is not None
    return _row_to_job(row)


def get_job(session: Session, job_id: uuid.UUID) -> JobRecord | None:
    """`None` when `job_id` names no job (never raises -- callers 404)."""
    row = session.execute(
        text(f"SELECT {_COLUMNS} FROM jobs WHERE id = :id"), {"id": job_id}
    ).first()
    return _row_to_job(row) if row is not None else None


def load_payload(session: Session, job: JobRecord) -> dict[str, Any]:
    """Decrypts a job's payload with its owning user's data key -- the worker calls this once
    it has claimed the job (see `rag_app.jobs.worker`)."""
    key = _user_key(session, job.user_id)
    row = session.execute(text("SELECT payload FROM jobs WHERE id = :id"), {"id": job.id}).first()
    if row is None:
        raise JobNotFound(str(job.id))
    decoded: dict[str, Any] = json.loads(decrypt(key, row[0]))
    return decoded


def claim_next(session: Session, *, owner: str, lease_seconds: float) -> JobRecord | None:
    """Atomically claims the OLDEST eligible job: a fresh `queued` row (not cancelled, and
    whose `next_run_at` back-off delay, if any, has elapsed) OR a `starting`/`running` row
    whose lease already expired (a crashed worker's job, reclaimed -- never a second,
    concurrent claim of a lease that is still live: staleness is decided ONLY by the row's
    own `lease_expires_at`, same contract as `rag_app.streaming.events.PostgresEventStore.
    try_acquire_lease`). `FOR UPDATE SKIP LOCKED` means two workers polling at the same
    instant can never claim the same row. Returns `None` when nothing is eligible right now.
    Raises :class:`ValueError` if `lease_seconds <= 0`."""
    if lease_seconds <= 0:
        raise ValueError(f"lease_seconds must be positive, got {lease_seconds!r}")
    now = dt.datetime.now(dt.UTC)
    expires = now + dt.timedelta(seconds=lease_seconds)
    row = session.execute(
        text(
            "UPDATE jobs SET status = 'starting', lease_owner = :owner,"
            " lease_expires_at = :expires, attempts = attempts + 1, revision = revision + 1,"
            " updated_at = :now"
            " WHERE id = ("
            "   SELECT id FROM jobs"
            "   WHERE (status = 'queued' AND NOT cancel_requested"
            "          AND (next_run_at IS NULL OR next_run_at <= :now))"
            "      OR (status IN ('starting', 'running') AND lease_expires_at < :now)"
            "   ORDER BY created_at"
            "   FOR UPDATE SKIP LOCKED"
            "   LIMIT 1"
            f" ) RETURNING {_COLUMNS}"
        ),
        {"owner": owner, "expires": expires, "now": now},
    ).first()
    session.commit()
    return _row_to_job(row) if row is not None else None


def mark_running(session: Session, job_id: uuid.UUID, owner: str) -> bool:
    """`starting -> running`, only while `owner` still holds a live lease -- the worker calls
    this right before invoking the kind's handler. `True` iff applied."""
    now = dt.datetime.now(dt.UTC)
    result = session.execute(
        text(
            "UPDATE jobs SET status = 'running', revision = revision + 1, updated_at = :now"
            " WHERE id = :id AND status = 'starting' AND lease_owner = :owner"
            " AND lease_expires_at > :now"
        ),
        {"id": job_id, "owner": owner, "now": now},
    )
    session.commit()
    return _rowcount(result) == 1


def set_progress(session: Session, job_id: uuid.UUID, owner: str, progress: int) -> bool:
    """Updates `progress` (0-100), only while `owner` still holds a live lease and the job is
    `running` -- `False` means the caller's lease was lost (e.g. expired and reclaimed by
    another worker), a signal the caller must stop working and never write more progress or
    call :func:`finish`. Raises :class:`ValueError` outside 0-100 (same CHECK the migration
    enforces, checked here too so a bad caller fails fast with a clear message)."""
    if not 0 <= progress <= 100:
        raise ValueError(f"progress must be within 0..100, got {progress!r}")
    now = dt.datetime.now(dt.UTC)
    result = session.execute(
        text(
            "UPDATE jobs SET progress = :progress, revision = revision + 1, updated_at = :now"
            " WHERE id = :id AND status = 'running' AND lease_owner = :owner"
            " AND lease_expires_at > :now"
        ),
        {"id": job_id, "owner": owner, "progress": progress, "now": now},
    )
    session.commit()
    return _rowcount(result) == 1


def renew_lease(session: Session, job_id: uuid.UUID, owner: str, lease_seconds: float) -> bool:
    """`True` iff `owner` still held the lease and it was extended (heartbeat during a long
    job). Raises :class:`ValueError` if `lease_seconds <= 0`."""
    if lease_seconds <= 0:
        raise ValueError(f"lease_seconds must be positive, got {lease_seconds!r}")
    now = dt.datetime.now(dt.UTC)
    expires = now + dt.timedelta(seconds=lease_seconds)
    result = session.execute(
        text(
            "UPDATE jobs SET lease_expires_at = :expires, updated_at = :now"
            " WHERE id = :id AND lease_owner = :owner AND status IN ('starting', 'running')"
        ),
        {"id": job_id, "owner": owner, "expires": expires, "now": now},
    )
    session.commit()
    return _rowcount(result) == 1


def finish(
    session: Session,
    job_id: uuid.UUID,
    owner: str,
    *,
    status: str,
    error: str | None = None,
) -> bool:
    """Moves a claimed job to a terminal status (`done`, `failed` or `cancelled`), only while
    `owner` still holds a live lease. `True` iff applied (`False` means the lease was already
    lost -- the caller must not assume its result was recorded)."""
    if status not in TERMINAL_STATUSES:
        raise ValueError(f"status must be terminal, got {status!r}")
    now = dt.datetime.now(dt.UTC)
    result = session.execute(
        text(
            "UPDATE jobs SET status = :status, error = :error, revision = revision + 1,"
            " updated_at = :now"
            " WHERE id = :id AND lease_owner = :owner AND status IN ('starting', 'running')"
        ),
        {"id": job_id, "owner": owner, "status": status, "error": error, "now": now},
    )
    session.commit()
    return _rowcount(result) == 1


def requeue_with_backoff(
    session: Session,
    job_id: uuid.UUID,
    owner: str,
    *,
    delay_seconds: float,
    error: str | None = None,
) -> bool:
    """A failed job becomes eligible for a RETRY: back to `queued`, lease released,
    `next_run_at` set `delay_seconds` in the future (`attempts` is already incremented, by
    `claim_next`).

    **Refuses to requeue a job whose `cancel_requested` flag is already set (DA-17-D1-1,
    fix round 1)** -- in the SAME atomic UPDATE, such a row is finished `cancelled` instead
    (lease released, `next_run_at` left untouched), regardless of how many retry attempts
    remain. Without this, a handler that raises a plain, unrelated exception WHILE
    `cancel_requested` is true (set by a separate :func:`request_cancel` call mid-run, never
    itself observed by the handler via `JobContext.is_cancelled`) would put the row back to
    `status='queued'` with `cancel_requested` still true -- a row `claim_next`'s own WHERE
    clause (`status = 'queued' AND NOT cancel_requested`) can then never match again, and it
    is also no longer `starting`/`running` for the lease-reclaim branch to match either:
    stuck forever, unclaimable, never terminal. Enforced here (not in the caller) so every
    current and future caller of this function is safe by construction.

    `True` iff applied (whichever outcome)."""
    now = dt.datetime.now(dt.UTC)
    next_run_at = now + dt.timedelta(seconds=max(delay_seconds, 0.0))
    result = session.execute(
        text(
            "UPDATE jobs SET"
            "   status = CASE WHEN cancel_requested THEN 'cancelled' ELSE 'queued' END,"
            "   lease_owner = NULL, lease_expires_at = NULL,"
            "   next_run_at = CASE WHEN cancel_requested THEN next_run_at ELSE :next_run_at END,"
            "   error = :error, revision = revision + 1, updated_at = :now"
            " WHERE id = :id AND lease_owner = :owner AND status IN ('starting', 'running')"
        ),
        {"id": job_id, "owner": owner, "next_run_at": next_run_at, "error": error, "now": now},
    )
    session.commit()
    return _rowcount(result) == 1


def request_cancel(session: Session, job_id: uuid.UUID) -> str | None:
    """Cancels `job_id`: a still-`queued` row (no worker holds it yet) is cancelled for free,
    right now. A claimed (`starting`/`running`) row instead gets `cancel_requested = true`,
    read by the running worker BETWEEN steps (same granularity `stream_tasks.cancel_
    requested` already uses) -- it transitions to `cancelled` itself via :func:`finish`. A
    terminal job is left alone. Returns the job's status right after this call, or `None` if
    `job_id` does not exist (callers 404 on `None`, never on a terminal status)."""
    now = dt.datetime.now(dt.UTC)
    row = session.execute(
        text(
            "UPDATE jobs SET"
            "   status = CASE WHEN status = 'queued' THEN 'cancelled' ELSE status END,"
            "   cancel_requested = CASE WHEN status = 'queued' THEN cancel_requested ELSE true END,"
            "   revision = revision + 1, updated_at = :now"
            " WHERE id = :id AND status NOT IN ('done', 'failed', 'cancelled')"
            " RETURNING status"
        ),
        {"id": job_id, "now": now},
    ).first()
    if row is not None:
        session.commit()
        return str(row[0])
    existing = session.execute(
        text("SELECT status FROM jobs WHERE id = :id"), {"id": job_id}
    ).first()
    session.commit()
    return str(existing[0]) if existing is not None else None
