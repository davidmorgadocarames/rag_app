"""Streaming v2 HTTP surface (T15.13.1, block 15-stream-be): a dormant (X13), additive
sibling of the existing ``POST /chat/stream`` (``rag_app.api.conversations``, T11.2.16,
UNCHANGED by this block) -- three routes:

- ``POST /stream/v2/chat`` -- starts a durable task for one chat turn, returns its id.
- ``GET /stream/v2/{task_id}`` -- the SSE stream: replays stored events from
  ``Last-Event-ID`` (or from the start) by ``seq``, then follows new ones until the task
  reaches a terminal status.
- ``POST /stream/v2/{task_id}/stop`` -- sets the task's ``cancel_requested`` flag, read by
  the running worker between pipeline events (``rag_app.streaming.runner``).

Lives under ``rag_app.api.features`` (self-registered via ``rag_app.api.registry``,
T15.10.1) so mounting it needs no edit to ``rag_app.api.app`` -- consistent with the
15-modular convention this block depends on. ``stage="dormant"``: in the normal (prod)
shape none of these three routes exist at all (a plain 404); ``create_app(preview_all=True)``
mounts them for the walkers/tests (``docs/DORMANT_FEATURES.md``'s "two test shapes").

Ownership (BOLA/API-1): every task is reached only through its OWNING conversation --
``_owned_task`` loads the task, then the conversation it belongs to, and 404s (never 403 --
no existence leak) unless ``conversation.user_id`` is the caller. The two ``{task_id}``
routes are declared via ``declare_owned_route`` for the generated ownership-coverage walker
(T15.1.1); ``POST /stream/v2/chat`` takes its (optional) ``conversation_id`` in the BODY, not
the path, so it is outside that walker's scope by construction -- it still runs the SAME
ownership check by hand before ever creating a task.

Per-user encryption at rest (block asvs-crypto): every event ``rag_app.streaming.runner``
writes is encrypted with the owning user's per-user data key (see that module's own
docstring); ``_decrypted`` below is this file's read-side mirror, called before any event
ever reaches ``_sse_event`` -- the client always sees plaintext, the database never does.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from collections.abc import AsyncIterator, Generator

import anyio
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session, sessionmaker
from starlette.concurrency import iterate_in_threadpool
from starlette.types import Receive, Scope, Send

from rag_app.api import registry
from rag_app.api.auth import CurrentUserDep
from rag_app.api.conversations import ERROR_MESSAGES, _reserve_stream_answer
from rag_app.api.deps import (
    SessionDep,
    rate_limit_account,
    rate_limit_chat,
    require_chat_not_paused,
)
from rag_app.api.schemas import ChatStreamRequest
from rag_app.authz import declare_owned_route, record_authz_denied, require_permission
from rag_app.crypto import decrypt, unwrap_key
from rag_app.csrf import require_csrf
from rag_app.db.models import Conversation, User
from rag_app.db.session import make_session_factory
from rag_app.streaming.events import EventStore, PostgresEventStore, StreamTaskRecord
from rag_app.streaming.runner import run_stream_chat_task
from rag_app.token_budget import DAILY_TOKEN_BUDGET_CODE
from rag_app.usage_cap import DAILY_CAP_CODE

FEATURE_ID = "streaming-v2"
CHAT_PATH = "/stream/v2/chat"
EVENTS_PATH = "/stream/v2/{task_id}"
STOP_PATH = "/stream/v2/{task_id}/stop"

logger = logging.getLogger("rag_app.api.features.stream_v2")
router = APIRouter()

# DEBT-098 (gaps-sec): the two refusal codes `_reserve_stream_answer` can return that are a
# cost control, not an infra failure -- a 429 (try later), never a 503.
_BUDGET_CODES = frozenset({DAILY_CAP_CODE, DAILY_TOKEN_BUDGET_CODE})

# A dormant feature's own worker threads/SSE generators outlive the request-scoped session
# (same reasoning as `api.conversations._stream_session_factory`) -- one engine/factory per
# process, built lazily under a lock so two concurrent first requests never build two.
_sessions: sessionmaker[Session] | None = None
_sessions_lock = threading.Lock()

# Last-Event-ID replay/follow polling cadence -- matches the ~50 ms batching interval
# (TokenBatcher), so a follower never waits meaningfully longer than one batch would anyway.
POLL_SECONDS = 0.05
MAX_FOLLOW_SECONDS = 180.0


def _session_factory() -> sessionmaker[Session]:
    global _sessions
    factory = _sessions
    if factory is None:
        with _sessions_lock:
            factory = _sessions
            if factory is None:
                factory = _sessions = make_session_factory()
    return factory


def _owned_conversation(session: Session, user_id: uuid.UUID, conversation_id: str) -> Conversation:
    """Loads a conversation the caller owns, or 404 (no existence leak) -- same shape as
    ``api.conversations._get_owned_conversation``, duplicated rather than imported (that
    helper is private to its own module; this file is deliberately self-contained).

    T15.24.5 (V16.3.2): same audit-on-ownership-404 behaviour as the conversations.py
    original -- "security controls are never dormant" (X13) applies here too, even though
    this feature's routes are not mounted in the prod shape."""
    try:
        cid = uuid.UUID(conversation_id)
    except ValueError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "conversation not found") from exc
    conv = session.get(Conversation, cid)
    if conv is None or conv.user_id != user_id:
        record_authz_denied(
            session, user_id=user_id, target="conversation_id", result="ownership_404"
        )
        raise HTTPException(status.HTTP_404_NOT_FOUND, "conversation not found")
    return conv


def _owned_task(session: Session, user_id: uuid.UUID, task_id: str) -> StreamTaskRecord:
    """Loads a stream task whose OWNING conversation belongs to the caller, or 404 (see
    ``_owned_conversation``'s docstring for the T15.24.5 audit note)."""
    try:
        tid = uuid.UUID(task_id)
    except ValueError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "task not found") from exc
    store: EventStore = PostgresEventStore(session)
    task = store.get_task(tid)
    if task is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "task not found")
    conv = session.get(Conversation, task.conversation_id)
    if conv is None or conv.user_id != user_id:
        record_authz_denied(session, user_id=user_id, target="task_id", result="ownership_404")
        raise HTTPException(status.HTTP_404_NOT_FOUND, "task not found")
    return task


# --- per-user encryption at rest (block asvs-crypto) -------------------------------------


_UNREADABLE_EVENT: dict[str, object] = {"text": "[this event cannot be decrypted]"}


def _user_key(user: User) -> bytes:
    """Same shape as ``api.conversations._user_key`` -- duplicated, not imported (that
    helper is private to its own module; this file is deliberately self-contained). Only
    ever called on the WRITE path (starting a task): a user with no data key cannot start
    one, same fail-fast rule the existing chat endpoint already applies to a NEW message."""
    if user.key is None:  # pragma: no cover - a normal user always has a key
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "user has no data key")
    return unwrap_key(user.key.wrapped_key)


def _user_key_or_none(user: User) -> bytes | None:
    """Same shape as ``api.conversations._user_key_or_none`` -- the READ path degrades to
    "unreadable" instead of a 500 (wrong master key, damaged row)."""
    if user.key is None:
        return None
    try:
        return unwrap_key(user.key.wrapped_key)
    except Exception as exc:  # noqa: BLE001 - any unwrap failure means "unreadable"
        logger.warning("stream v2: data key cannot be unwrapped (%s)", type(exc).__name__)
        return None


def _decrypted(user_key: bytes | None, data: dict[str, object]) -> dict[str, object]:
    """Reverses ``rag_app.streaming.runner``'s ``_encrypted`` -- every event this route
    reads was written in that shape (``{"ciphertext": ...}``). Degrades to
    ``_UNREADABLE_EVENT`` rather than raising: a client mid-stream must get SOME terminal-
    looking payload, never a 500 that tears down the whole SSE connection."""
    ciphertext = data.get("ciphertext")
    if user_key is None or not isinstance(ciphertext, str):
        return _UNREADABLE_EVENT
    try:
        decoded = json.loads(decrypt(user_key, ciphertext.encode()))
    except Exception as exc:  # noqa: BLE001 - any decrypt/parse failure means "unreadable"
        logger.warning("stream v2: event data cannot be decrypted (%s)", type(exc).__name__)
        return _UNREADABLE_EVENT
    return decoded if isinstance(decoded, dict) else _UNREADABLE_EVENT


@router.post(
    CHAT_PATH,
    tags=[FEATURE_ID],
    dependencies=[
        Depends(require_permission("user:base", route=("POST", CHAT_PATH), matrix=False)),
        # T15.14.1 (15-switches-wire): same Chat emergency-switch enforcement as the real
        # `POST /chat/stream` (`rag_app.api.conversations`) -- this dormant twin starts a
        # durable task that would otherwise reach the same pipeline unchecked. Dormant
        # (`stage="dormant"`): only reachable at all in the preview-all test shape; the
        # dependency is here so a future `stage="launched"` promotion never ships this route
        # without it.
        Depends(require_chat_not_paused),
        Depends(rate_limit_chat),
        Depends(require_csrf),
    ],
)
def start_chat_task(
    request: ChatStreamRequest, session: SessionDep, user: CurrentUserDep
) -> dict[str, str]:
    """Creates a conversation (if ``conversation_id`` is absent) and a new durable task for
    this turn; the actual pipeline run happens on a worker thread with its OWN session (see
    ``_session_factory`` above) -- this request returns as soon as the task row exists, the
    client then opens the SSE stream (``GET /stream/v2/{task_id}``) to watch it run.

    **DEBT-098 fix (gaps-sec).** Before a task is created, this reuses the SAME per-user
    daily token budget + global answer reservation `POST /chat/stream` checks at request
    start (`api.conversations._reserve_stream_answer`, which itself wraps
    `token_budget.within_daily_token_budget` and `usage_cap.reserve_answer`) -- never
    duplicated here. `/chat/stream` reports a refusal as an SSE `error` event because it has
    already opened the stream by the time it knows; this route has not started anything yet,
    so it refuses with a plain HTTP error instead, before any worker thread -- and therefore
    any LLM call -- exists. Dormant (X13): unreachable outside the preview-all test shape
    until this feature launches, but the Denial-of-Wallet hole DEBT-098 named would otherwise
    exist the instant it does."""
    if request.conversation_id is not None:
        conv = _owned_conversation(session, user.id, request.conversation_id)
    else:
        conv = Conversation(user_id=user.id)
        session.add(conv)
        session.commit()

    blocked, _counted = _reserve_stream_answer(session, user.id, request.question)
    if blocked is not None:
        code = (
            status.HTTP_429_TOO_MANY_REQUESTS
            if blocked in _BUDGET_CODES
            else status.HTTP_503_SERVICE_UNAVAILABLE
        )
        raise HTTPException(code, ERROR_MESSAGES[blocked])

    # Unwrapped once, on THIS request's own session, before handing off to the worker
    # thread -- block asvs-crypto: every event the worker writes is encrypted with it.
    user_key = _user_key(user)

    store: EventStore = PostgresEventStore(session)
    task = store.create_task(conversation_id=conv.id, kind="chat")

    def _work() -> None:
        with _session_factory()() as worker_session:
            store = PostgresEventStore(worker_session)
            run_stream_chat_task(
                store,
                worker_session,
                task.id,
                request.question,
                version=request.version,
                user_key=user_key,
            )

    threading.Thread(target=_work, name="stream-v2-task", daemon=True).start()
    return {"task_id": str(task.id), "conversation_id": str(conv.id)}


def _sse_event(seq: int, event_type: str, data: dict[str, object]) -> str:
    return f"id: {seq}\nevent: {event_type}\ndata: {json.dumps(data)}\n\n"


_TERMINAL_EVENT_TYPES = frozenset({"done", "stopped", "error"})


def _replay_and_follow(
    task_id: uuid.UUID, since_seq: int, user_key: bytes | None
) -> Generator[str, None, None]:
    """Replays every stored event with ``seq > since_seq`` (duplicate-free: ``stream_events``
    enforces ``UNIQUE (task_id, seq)``), then polls for new ones until the task reaches a
    terminal status or ``MAX_FOLLOW_SECONDS`` elapses (a bounded wait -- never an unbounded
    SSE connection). Opens its OWN session (outlives the request-scoped one). ``user_key``
    (resolved by the caller, which still has the request's own session) decrypts each event
    before it is ever formatted as SSE -- see ``_decrypted``."""
    last_seq = since_seq
    deadline = time.monotonic() + MAX_FOLLOW_SECONDS
    with _session_factory()() as session:
        store: EventStore = PostgresEventStore(session)
        while True:
            for event in store.events_since(task_id, last_seq):
                last_seq = event.seq
                yield _sse_event(event.seq, event.type, _decrypted(user_key, event.data))
                if event.type in _TERMINAL_EVENT_TYPES:
                    return
            task = store.get_task(task_id)
            if task is None or task.is_terminal:
                return
            if time.monotonic() > deadline:
                return
            time.sleep(POLL_SECONDS)


async def _closing_body(events: Generator[str, None, None]) -> AsyncIterator[str]:
    """Same "always close the body iterator" discipline as ``api.conversations.
    _closing_body`` -- a client disconnect must not leave the generator's own DB session
    open until garbage collection."""
    try:
        async for chunk in iterate_in_threadpool(events):
            yield chunk
    finally:
        with anyio.CancelScope(shield=True):
            await anyio.to_thread.run_sync(events.close)


class _ClosingStreamingResponse(StreamingResponse):
    """Same shape as ``api.conversations._ClosingStreamingResponse``: closes the body
    iterator even when the client disconnects while a chunk is being sent (Starlette leaves
    it suspended then, same DB-session-leak risk ``_closing_body`` above already closes for
    the "finished normally" / "disconnected between chunks" cases)."""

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
        Depends(rate_limit_account("stream_v2_events")),
    ],
)
def stream_task_events(
    task_id: str, request: Request, session: SessionDep, user: CurrentUserDep
) -> StreamingResponse:
    task = _owned_task(session, user.id, task_id)
    user_key = _user_key_or_none(user)
    last_event_id = request.headers.get("Last-Event-ID", "0")
    try:
        since_seq = int(last_event_id)
    except ValueError:
        since_seq = 0
    return _ClosingStreamingResponse(
        _closing_body(_replay_and_follow(task.id, since_seq, user_key)),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )


declare_owned_route("GET", EVENTS_PATH, "task_id")


@router.post(
    STOP_PATH,
    tags=[FEATURE_ID],
    dependencies=[
        Depends(require_permission("user:base", route=("POST", STOP_PATH), matrix=False)),
        Depends(rate_limit_account("stream_v2_stop")),
        Depends(require_csrf),
    ],
)
def stop_task(task_id: str, session: SessionDep, user: CurrentUserDep) -> dict[str, str]:
    task = _owned_task(session, user.id, task_id)
    store: EventStore = PostgresEventStore(session)
    store.request_cancel(task.id)
    return {"task_id": str(task.id), "detail": "stop requested"}


declare_owned_route("POST", STOP_PATH, "task_id")


registry.register_router(FEATURE_ID, router, stage="dormant")
