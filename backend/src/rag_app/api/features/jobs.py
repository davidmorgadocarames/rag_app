"""Jobs HTTP surface (T17.2.1-3, block 17-D1): dormant (X13) -- no producer enqueues a real
job yet (16b-roles-be's `chat_generation` is the first, later). Four routes:

- ``POST /jobs`` -- enqueues a job (``rag_app.jobs.queue.enqueue``), returns its id.
- ``GET /jobs/{job_id}`` -- status polling fallback (T17.2.3).
- ``GET /jobs/{job_id}/events`` -- SSE progress, `Last-Event-ID` = the job's own `revision`
  (coarser than `stream_v2`'s full per-seq replay -- see migration 0024's docstring for why).
- ``POST /jobs/{job_id}/cancel`` -- the cancel button's backend
  (``rag_app.jobs.queue.request_cancel``).

Lives under ``rag_app.api.features`` (self-registered via ``rag_app.api.registry``,
T15.10.1) so mounting it needs no edit to ``rag_app.api.app``. ``stage="dormant"``: in the
normal (prod) shape none of these routes exist (a plain 404); ``create_app(preview_all=True)``
mounts them for the walkers/tests.

Ownership (BOLA/API-1): every ``{job_id}`` route 404s (never 403 -- no existence leak)
unless the job's own ``user_id`` is the caller -- ``_owned_job`` below, declared via
``declare_owned_route`` for the generated ownership-coverage walker (T15.1.1). ``POST
/jobs`` needs no such check -- it always creates a job owned by the caller.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from collections.abc import AsyncIterator, Generator
from typing import Any

import anyio
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse
from pydantic import Field
from sqlalchemy.orm import Session, sessionmaker
from starlette.concurrency import iterate_in_threadpool
from starlette.types import Receive, Scope, Send

from rag_app.api import registry
from rag_app.api.auth import CurrentUserDep
from rag_app.api.deps import SessionDep, rate_limit_account
from rag_app.api.schemas import StrictModel
from rag_app.authz import declare_owned_route, require_permission
from rag_app.csrf import require_csrf
from rag_app.db.session import make_session_factory
from rag_app.jobs import queue

FEATURE_ID = "jobs"
JOBS_PATH = "/jobs"
JOB_PATH = "/jobs/{job_id}"
EVENTS_PATH = "/jobs/{job_id}/events"
CANCEL_PATH = "/jobs/{job_id}/cancel"

router = APIRouter()

# Same "SSE follower polls the database" shape as `api.features.stream_v2` -- a bounded wait,
# never an unbounded SSE connection.
POLL_SECONDS = 0.2
MAX_FOLLOW_SECONDS = 180.0

# A dormant feature's own SSE generator outlives the request-scoped session (same reasoning
# as `api.features.stream_v2._session_factory`) -- one engine/factory per process.
_sessions: sessionmaker[Session] | None = None
_sessions_lock = threading.Lock()


def _session_factory() -> sessionmaker[Session]:
    global _sessions
    factory = _sessions
    if factory is None:
        with _sessions_lock:
            factory = _sessions
            if factory is None:
                factory = _sessions = make_session_factory()
    return factory


class CreateJobRequest(StrictModel):
    kind: str = Field(min_length=1, max_length=100)
    payload: dict[str, Any] = Field(default_factory=dict)


def _job_out(job: queue.JobRecord) -> dict[str, Any]:
    return {
        "id": str(job.id),
        "kind": job.kind,
        "status": job.status,
        "progress": job.progress,
        "error": job.error,
        "created_at": job.created_at.isoformat(),
        "updated_at": job.updated_at.isoformat(),
    }


def _owned_job(session: Session, user_id: uuid.UUID, job_id: str) -> queue.JobRecord:
    try:
        jid = uuid.UUID(job_id)
    except ValueError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "job not found") from exc
    job = queue.get_job(session, jid)
    if job is None or job.user_id != user_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "job not found")
    return job


@router.post(
    JOBS_PATH,
    tags=[FEATURE_ID],
    dependencies=[
        Depends(require_permission("user:base", route=("POST", JOBS_PATH), matrix=False)),
        Depends(rate_limit_account("jobs_create")),
        Depends(require_csrf),
    ],
)
def create_job(
    request: CreateJobRequest, session: SessionDep, user: CurrentUserDep
) -> dict[str, Any]:
    job = queue.enqueue(session, user_id=user.id, kind=request.kind, payload=request.payload)
    return _job_out(job)


@router.get(
    JOB_PATH,
    tags=[FEATURE_ID],
    dependencies=[
        Depends(require_permission("user:base", route=("GET", JOB_PATH), matrix=False)),
        Depends(rate_limit_account("jobs_get")),
    ],
)
def get_job(job_id: str, session: SessionDep, user: CurrentUserDep) -> dict[str, Any]:
    return _job_out(_owned_job(session, user.id, job_id))


declare_owned_route("GET", JOB_PATH, "job_id")


def _sse_event(revision: int, job: queue.JobRecord) -> str:
    data = {
        "status": job.status,
        "progress": job.progress,
        "error": job.error,
    }
    return f"id: {revision}\nevent: {job.status}\ndata: {json.dumps(data)}\n\n"


def _follow(job_id: uuid.UUID, since_revision: int) -> Generator[str, None, None]:
    """Emits the CURRENT state once if it is newer than `since_revision` (the `Last-Event-ID`
    the client sent), then polls for further changes until the job reaches a terminal status
    or `MAX_FOLLOW_SECONDS` elapses. Coarser than `stream_v2`'s full replay log on purpose --
    see migration 0024's own docstring.

    **Fresh-connection exception (DA-17-D1 low, fix round 1).** A client that opens this
    stream right after `POST /jobs`, with no `Last-Event-ID` header (`since_revision == 0`),
    on a job that is ALSO still at `revision == 0` (the migration default -- not yet
    claimed) would otherwise see nothing at all until the first claim bumps `revision` to 1:
    `job.revision > last_revision` is `0 > 0`, false. On the very first poll only, and only
    when no `Last-Event-ID` was given, emit the current ("queued, received") state
    regardless -- a genuine reconnect with a real `Last-Event-ID` (`since_revision > 0`)
    keeps the strict `>` comparison, never replaying a state the client already has."""
    last_revision = since_revision
    deadline = time.monotonic() + MAX_FOLLOW_SECONDS
    first_poll = True
    with _session_factory()() as session:
        while True:
            job = queue.get_job(session, job_id)
            if job is None:
                return
            is_newer = job.revision > last_revision
            is_initial_state = first_poll and since_revision == 0
            if is_newer or is_initial_state:
                last_revision = job.revision
                yield _sse_event(job.revision, job)
            first_poll = False
            if job.is_terminal:
                return
            if time.monotonic() > deadline:
                return
            time.sleep(POLL_SECONDS)


async def _closing_body(events: Generator[str, None, None]) -> AsyncIterator[str]:
    """Same "always close the body iterator" discipline as `api.features.stream_v2.
    _closing_body` -- a client disconnect must not leave the generator's own DB session open
    until garbage collection."""
    try:
        async for chunk in iterate_in_threadpool(events):
            yield chunk
    finally:
        with anyio.CancelScope(shield=True):
            await anyio.to_thread.run_sync(events.close)


class _ClosingStreamingResponse(StreamingResponse):
    """Same shape as `api.features.stream_v2._ClosingStreamingResponse`."""

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            aclose = getattr(self.body_iterator, "aclose", None)
            if aclose is not None:
                with anyio.CancelScope(shield=True):
                    await aclose()


@router.get(
    EVENTS_PATH,
    tags=[FEATURE_ID],
    dependencies=[
        Depends(require_permission("user:base", route=("GET", EVENTS_PATH), matrix=False)),
        Depends(rate_limit_account("jobs_events")),
    ],
)
def job_events(
    job_id: str, request: Request, session: SessionDep, user: CurrentUserDep
) -> StreamingResponse:
    job = _owned_job(session, user.id, job_id)
    last_event_id = request.headers.get("Last-Event-ID", "0")
    try:
        since_revision = int(last_event_id)
    except ValueError:
        since_revision = 0
    return _ClosingStreamingResponse(
        _closing_body(_follow(job.id, since_revision)),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )


declare_owned_route("GET", EVENTS_PATH, "job_id")


@router.post(
    CANCEL_PATH,
    tags=[FEATURE_ID],
    dependencies=[
        Depends(require_permission("user:base", route=("POST", CANCEL_PATH), matrix=False)),
        Depends(rate_limit_account("jobs_cancel")),
        Depends(require_csrf),
    ],
)
def cancel_job(job_id: str, session: SessionDep, user: CurrentUserDep) -> dict[str, Any]:
    job = _owned_job(session, user.id, job_id)
    new_status = queue.request_cancel(session, job.id)
    return {"id": str(job.id), "status": new_status}


declare_owned_route("POST", CANCEL_PATH, "job_id")


registry.register_router(FEATURE_ID, router, stage="dormant")
