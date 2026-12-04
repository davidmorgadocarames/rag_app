"""EventStore contract test (T15.13.1) + the Postgres implementation against it.

``run_event_store_contract_tests`` is written to be imported and re-run by the future
``16b-valkey-events`` test file against a ``ValkeyEventStore`` -- the whole point of the
:class:`rag_app.streaming.events.EventStore` Protocol existing before a second
implementation does (X12): "is this a correct EventStore" is defined ONCE, here.
"""

from __future__ import annotations

import datetime as dt
import time
import uuid
from collections.abc import Callable

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from rag_app.streaming.events import (
    EventStore,
    PostgresEventStore,
    StreamTaskNotFound,
)

pytestmark = pytest.mark.db


class _FakeClock:
    """A controllable clock injected into :class:`PostgresEventStore` so the contract test
    can make a lease GENUINELY expire (by advancing time), instead of smuggling staleness
    through the caller's own ``ttl_seconds`` -- the exact bug this fix-block corrects
    (DA-15-stream-be-fix-1)."""

    def __init__(self) -> None:
        self._now = dt.datetime.now(dt.UTC)

    def __call__(self) -> dt.datetime:
        return self._now

    def advance(self, seconds: float) -> None:
        self._now += dt.timedelta(seconds=seconds)


def _make_conversation(engine: Engine) -> uuid.UUID:
    from rag_app.db.models import Conversation, User
    from rag_app.security import hash_password

    with Session(engine) as session:
        user = User(
            email=f"stream-{uuid.uuid4().hex[:10]}@example.test",
            password_hash=hash_password("correct horse battery"),
        )
        session.add(user)
        session.flush()
        conv = Conversation(user_id=user.id)
        session.add(conv)
        session.commit()
        return conv.id


def run_event_store_contract_tests(
    make_store: Callable[[], EventStore],
    conversation_id: uuid.UUID,
    *,
    advance_clock: Callable[[float], None] | None = None,
) -> None:
    """Exercises the full :class:`EventStore` contract against a FRESH store each call
    (``make_store``) -- a caller passes a zero-arg factory rather than one shared instance so
    this can be re-run for several scenarios without state leaking between them.

    ``advance_clock``, if given, advances the store's OWN injected clock by N seconds so a
    lease can be made to genuinely expire without a real wait (the Postgres test passes
    ``_FakeClock.advance``). A future implementation without clock injection (e.g.
    ``ValkeyEventStore``) may omit it -- the contract test then falls back to a short real
    ``time.sleep``."""
    store = make_store()

    # --- create_task / get_task ---
    task = store.create_task(conversation_id=conversation_id, kind="chat")
    assert task.status == "running"
    assert task.cancel_requested is False
    assert task.conversation_id == conversation_id
    fetched = store.get_task(task.id)
    assert fetched is not None
    assert fetched.id == task.id

    assert store.get_task(uuid.uuid4()) is None

    # --- append_event / events_since: monotonic seq, no duplicates on replay ---
    e1 = store.append_event(task.id, "stage", {"stage": "retrieving"})
    e2 = store.append_event(task.id, "token", {"text": "hello "})
    e3 = store.append_event(task.id, "token", {"text": "world"})
    assert [e1.seq, e2.seq, e3.seq] == [1, 2, 3]
    assert e1.id == "1" and e2.id == "2" and e3.id == "3"

    everything = store.events_since(task.id, 0)
    assert [e.seq for e in everything] == [1, 2, 3]
    assert everything[1].data == {"text": "hello "}

    # Reconnect with Last-Event-ID=2: only events AFTER seq 2, no duplicates of 1/2.
    replay = store.events_since(task.id, 2)
    assert [e.seq for e in replay] == [3]

    replay_from_end = store.events_since(task.id, 3)
    assert replay_from_end == []

    with pytest.raises(StreamTaskNotFound):
        store.append_event(uuid.uuid4(), "token", {"text": "x"})

    # --- cancel flag ---
    assert store.get_task(task.id).cancel_requested is False
    store.request_cancel(task.id)
    assert store.get_task(task.id).cancel_requested is True

    # --- status ---
    store.set_status(task.id, "done")
    assert store.get_task(task.id).status == "done"
    assert store.get_task(task.id).is_terminal is True

    # --- lease: resumable, idempotent, mutual exclusion ---
    second_task = store.create_task(conversation_id=conversation_id, kind="chat")
    assert store.try_acquire_lease(second_task.id, "worker-a", ttl_seconds=30) is True
    # A second owner cannot steal a LIVE lease -- whatever ttl_seconds IT requests; ttl is
    # never a way to declare someone else's lease stale (DA-15-stream-be-fix-1).
    assert store.try_acquire_lease(second_task.id, "worker-b", ttl_seconds=30) is False
    assert store.try_acquire_lease(second_task.id, "worker-b", ttl_seconds=0.001) is False
    # The SAME owner may re-acquire (idempotent) and renew.
    assert store.try_acquire_lease(second_task.id, "worker-a", ttl_seconds=30) is True
    assert store.renew_lease(second_task.id, "worker-a", ttl_seconds=0.2) is True
    # A non-owner cannot renew.
    assert store.renew_lease(second_task.id, "worker-b", ttl_seconds=30) is False
    # Mutual exclusion, re-confirmed right before the lease is about to expire: worker-c is
    # STILL denied while worker-a's (short) lease is live.
    assert store.try_acquire_lease(second_task.id, "worker-c", ttl_seconds=30) is False
    # A non-positive ttl_seconds is rejected outright -- never treated as "already expired".
    with pytest.raises(ValueError):
        store.try_acquire_lease(second_task.id, "worker-c", ttl_seconds=0)
    with pytest.raises(ValueError):
        store.try_acquire_lease(second_task.id, "worker-c", ttl_seconds=-1)
    with pytest.raises(ValueError):
        store.renew_lease(second_task.id, "worker-a", ttl_seconds=-1)
    # Let worker-a's lease genuinely expire (fake clock if available, else a short real wait)
    # -- NEVER by smuggling staleness through ttl_seconds.
    if advance_clock is not None:
        advance_clock(0.3)
    else:
        time.sleep(0.3)
    # NOW worker-c can take over the genuinely-expired lease.
    assert store.try_acquire_lease(second_task.id, "worker-c", ttl_seconds=30) is True
    # And worker-c's own new (live) lease is itself protected the same way.
    assert store.try_acquire_lease(second_task.id, "worker-b", ttl_seconds=30) is False


def test_postgres_event_store_satisfies_the_contract(db_engine: Engine) -> None:
    conversation_id = _make_conversation(db_engine)
    clock = _FakeClock()
    run_event_store_contract_tests(
        lambda: PostgresEventStore(Session(db_engine), now_fn=clock),
        conversation_id,
        advance_clock=clock.advance,
    )


def test_a_second_task_never_collides_with_the_firsts_sequence(db_engine: Engine) -> None:
    """Non-vacuous floor: `next_seq` is PER TASK, not a shared global counter -- two tasks
    created back to back both start their own events at seq 1."""
    conversation_id = _make_conversation(db_engine)
    store = PostgresEventStore(Session(db_engine))
    task_a = store.create_task(conversation_id=conversation_id, kind="chat")
    task_b = store.create_task(conversation_id=conversation_id, kind="chat")
    ev_a = store.append_event(task_a.id, "token", {"text": "a"})
    ev_b = store.append_event(task_b.id, "token", {"text": "b"})
    assert ev_a.seq == 1
    assert ev_b.seq == 1
    assert store.events_since(task_a.id, 0) != store.events_since(task_b.id, 0)
