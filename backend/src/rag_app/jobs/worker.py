"""The worker process (T17.2.2, block 17-D1): same image as the API, a DIFFERENT command
(`python -m rag_app.jobs.worker`) -- this module never imports `fastapi` (the harness itself
has no HTTP surface; see `rag_app.api.features.jobs` for that half, same split as
`rag_app.job_features`'s own docstring already uses for the unrelated periodic-purge jobs).

:func:`run_worker_loop` claims one job at a time (`rag_app.jobs.queue.claim_next`), dispatches
it to the handler registered for its `kind` (:data:`KIND_HANDLERS` / :func:`register_kind`),
and decides the outcome:

- the handler returns normally -> `done`;
- the handler raises -> `requeue_with_backoff` (exponential, capped) while `attempts <
  MAX_ATTEMPTS`, otherwise `failed` -- never silently dropped, never duplicated (the lease
  that let this worker claim the job in the first place is the same lease `finish`/`requeue_
  with_backoff` require to still be held before they write anything). **Unless
  `cancel_requested` is set at that moment, regardless of the handler's own exception and
  of remaining attempts** -- `requeue_with_backoff` itself then finishes the job `cancelled`
  instead of requeuing it (DA-17-D1-1, fix round 1; enforced atomically in `queue.py`, not by
  a check here, so this loop never has to remember to ask);
- `cancel_requested` becomes true while the handler runs -> the handler sees it through
  :class:`JobContext.is_cancelled` (polled between the handler's OWN steps, same granularity
  `rag_app.streaming.runner` already uses for `stream_tasks.cancel_requested`) and the loop
  finishes the job `cancelled`, never `done`/`failed`.

An unknown `kind` (no handler registered -- a deploy mismatch, never a user-facing condition)
fails immediately, no retry: retrying would never make the kind exist.

**Idempotent steps.** A job's handler is RE-INVOKED from the top if a previous attempt's
worker crashed mid-run (lease expired, `claim_next` reclaims it, `attempts` increments) --
the harness guarantees "retried or marked failed, never duplicated", but a handler that
itself has externally-visible side effects (e.g. an LLM call charged once per attempt) must
be idempotent on its OWN terms; `JobContext.attempt` tells it which attempt this is.
"""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from rag_app.jobs import queue

logger = logging.getLogger("rag_app.jobs.worker")

MAX_ATTEMPTS = 5
LEASE_SECONDS = 30.0
POLL_SECONDS = 1.0
# Exponential back-off before a failed job is reclaimed, capped so a flapping job never
# waits longer than a minute between retries.
BACKOFF_CAP_SECONDS = 60.0


def backoff_seconds(attempts: int) -> float:
    return min(float(2**attempts), BACKOFF_CAP_SECONDS)


class JobFailed(Exception):
    """A handler raises this (or anything else -- both are treated the same, see
    `run_worker_loop`) to report a failure with a short, user-safe `error` message. Plain
    exceptions are also accepted so a handler never has to import this module just to fail;
    `JobFailed` exists for a handler that wants to control the stored `error` text precisely
    (never the raw exception message, which may carry internal detail)."""

    def __init__(self, error: str) -> None:
        super().__init__(error)
        self.error = error


class JobCancelled(Exception):
    """A handler may raise this itself, as soon as `JobContext.is_cancelled()` says so, to
    unwind its own work immediately -- `run_worker_loop` treats it exactly like a clean
    return followed by `cancel_requested`, never a failure."""


@dataclass
class JobContext:
    """Passed to a kind's handler -- the ONLY way a handler touches the queue, so it can
    never finish/retry a job itself (the loop decides that from the handler's return/raise)."""

    session: Session
    job_id: uuid.UUID
    owner: str
    attempt: int
    payload: dict[str, Any]

    def is_cancelled(self) -> bool:
        """Re-reads `cancel_requested` from the database -- a handler calls this BETWEEN its
        own steps (never mid-step) and raises :class:`JobCancelled` or simply returns."""
        job = queue.get_job(self.session, self.job_id)
        return job is not None and job.cancel_requested

    def set_progress(self, progress: int) -> bool:
        """`True` iff this worker still holds the lease -- `False` means it was reclaimed by
        another worker (the handler must stop immediately, its work no longer counts)."""
        return queue.set_progress(self.session, self.job_id, self.owner, progress)

    def renew_lease(self, lease_seconds: float = LEASE_SECONDS) -> bool:
        """Heartbeat for a long-running handler: extends the lease so a slow (but alive)
        job is never reclaimed out from under it."""
        return queue.renew_lease(self.session, self.job_id, self.owner, lease_seconds)


Handler = Callable[[JobContext], None]

KIND_HANDLERS: dict[str, Handler] = {}


def register_kind(kind: str, handler: Handler) -> None:
    """Registers `handler` for `kind` -- a module that defines a job kind calls this once at
    import time (same self-registration shape as `rag_app.purger.register_job_step`).
    Re-registering the SAME kind with a DIFFERENT handler is a programming error (two
    features colliding on one kind), raised loudly rather than silently overwritten."""
    existing = KIND_HANDLERS.get(kind)
    if existing is not None and existing is not handler:
        raise ValueError(f"job kind {kind!r} already registered with a different handler")
    KIND_HANDLERS[kind] = handler


def _run_one(
    session: Session, job: queue.JobRecord, owner: str, handlers: dict[str, Handler]
) -> None:
    handler = handlers.get(job.kind)
    if handler is None:
        error = f"unknown job kind {job.kind!r}"
        queue.finish(session, job.id, owner, status="failed", error=error)
        return

    if job.cancel_requested:
        queue.finish(session, job.id, owner, status="cancelled")
        return

    if not queue.mark_running(session, job.id, owner):
        return  # lease lost between claim and here -- another worker now owns it

    payload = queue.load_payload(session, job)
    ctx = JobContext(
        session=session, job_id=job.id, owner=owner, attempt=job.attempts, payload=payload
    )
    try:
        handler(ctx)
    except JobCancelled:
        queue.finish(session, job.id, owner, status="cancelled")
        return
    except Exception as exc:  # noqa: BLE001 - any handler failure is routed the same way
        error = exc.error if isinstance(exc, JobFailed) else str(exc) or type(exc).__name__
        logger.exception("job %s (kind=%s) failed on attempt %s", job.id, job.kind, job.attempts)
        if job.attempts < MAX_ATTEMPTS:
            queue.requeue_with_backoff(
                session, job.id, owner, delay_seconds=backoff_seconds(job.attempts), error=error
            )
        else:
            queue.finish(session, job.id, owner, status="failed", error=error)
        return

    if ctx.is_cancelled():
        queue.finish(session, job.id, owner, status="cancelled")
    else:
        queue.finish(session, job.id, owner, status="done")


def run_worker_loop(
    session_factory: sessionmaker[Session],
    *,
    owner: str | None = None,
    handlers: dict[str, Handler] | None = None,
    lease_seconds: float = LEASE_SECONDS,
    poll_seconds: float = POLL_SECONDS,
    iterations: int | None = None,
    wait_for_wakeup: Callable[[float], None] | None = None,
) -> int:
    """Claims and runs jobs until `iterations` claimed jobs have been processed (tests pass a
    small number; the real worker process passes `None` and runs forever). Returns the number
    of jobs actually claimed and run.

    `wait_for_wakeup(poll_seconds)`, if given, is called whenever a poll finds nothing to
    claim -- `rag_app.jobs.worker_main` passes a real `LISTEN jobs_queue` wait
    (:func:`listen_for_wakeup`); tests pass nothing (a no-op, same effect as a worker that
    simply tries again after `poll_seconds` -- a missed/absent notification is never fatal,
    see the module docstring)."""
    owner = owner or f"worker-{uuid.uuid4().hex[:12]}"
    handlers = handlers if handlers is not None else KIND_HANDLERS
    processed = 0
    while iterations is None or processed < iterations:
        with session_factory() as session:
            job = queue.claim_next(session, owner=owner, lease_seconds=lease_seconds)
            if job is None:
                if iterations is not None:
                    return processed
                if wait_for_wakeup is not None:
                    wait_for_wakeup(poll_seconds)
                else:
                    time.sleep(poll_seconds)
                continue
            _run_one(session, job, owner, handlers)
            processed += 1
    return processed


def listen_for_wakeup(engine: Engine, timeout: float) -> None:
    """Blocks up to `timeout` seconds for a `pg_notify('jobs_queue', ...)` (`rag_app.jobs.
    queue.enqueue`) on a dedicated connection, or returns as soon as one arrives -- the
    LISTEN/NOTIFY half of T17.2.1 ("LISTEN/NOTIFY where a worker runs"). Opens and closes a
    fresh connection every call (never held across a claim/run cycle): simple and correct --
    a NOTIFY sent in the short window between calls is simply caught by the NEXT `claim_next`
    poll anyway, never lost."""
    raw = engine.raw_connection()
    try:
        cursor = raw.cursor()
        cursor.execute(f"LISTEN {queue.QUEUE_CHANNEL}")
        raw.commit()
        dbapi_conn = raw.dbapi_connection
        for _ in dbapi_conn.notifies(timeout=timeout, stop_after=1):  # type: ignore[union-attr]
            return
    finally:
        raw.close()
