"""EventStore contract test (T15.13.1) + the Postgres implementation against it.

``run_event_store_contract_tests`` is written to be imported and re-run by the future
``16b-valkey-events`` test file against a ``ValkeyEventStore`` -- the whole point of the
:class:`rag_app.streaming.events.EventStore` Protocol existing before a second
implementation does (X12): "is this a correct EventStore" is defined ONCE, here.
"""

from __future__ import annotations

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
    make_store: Callable[[], EventStore], conversation_id: uuid.UUID
) -> None:
    """Exercises the full :class:`EventStore` contract against a FRESH store each call
    (``make_store``) -- a caller passes a zero-arg factory rather than one shared instance so
    this can be re-run for several scenarios without state leaking between them."""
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

    # --- lease: resumable, idempotent ---
    second_task = store.create_task(conversation_id=conversation_id, kind="chat")
    assert store.try_acquire_lease(second_task.id, "worker-a", ttl_seconds=30) is True
    # A second owner cannot steal a live lease.
    assert store.try_acquire_lease(second_task.id, "worker-b", ttl_seconds=30) is False
    # The SAME owner may re-acquire (idempotent) and renew.
    assert store.try_acquire_lease(second_task.id, "worker-a", ttl_seconds=30) is True
    assert store.renew_lease(second_task.id, "worker-a", ttl_seconds=30) is True
    # A non-owner cannot renew.
    assert store.renew_lease(second_task.id, "worker-b", ttl_seconds=30) is False
    # An expired lease (ttl<=0 -- already in the past) can be taken over by anyone.
    assert store.try_acquire_lease(second_task.id, "worker-c", ttl_seconds=-1) is True
    assert store.try_acquire_lease(second_task.id, "worker-b", ttl_seconds=30) is True


def test_postgres_event_store_satisfies_the_contract(db_engine: Engine) -> None:
    conversation_id = _make_conversation(db_engine)
    run_event_store_contract_tests(lambda: PostgresEventStore(Session(db_engine)), conversation_id)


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
