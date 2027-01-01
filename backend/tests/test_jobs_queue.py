"""The `jobs` queue (0027, T17.2.1, block 17-D1): claim/lease/cancel primitives against a
real Postgres database (`FOR UPDATE SKIP LOCKED`, `pg_notify`, Fernet-encrypted payload)."""

from __future__ import annotations

import time
import uuid

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from rag_app.jobs import queue

pytestmark = pytest.mark.db


@pytest.fixture(autouse=True)
def _data_master_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every test in this file enqueues a job (Fernet-encrypted payload) or wraps a user's
    data key, both of which need a real, valid Fernet key. CI never has a `backend/.env`
    (the setting is deliberately unset there), so this must be set explicitly per test
    rather than relying on a developer's own local `.env` -- same convention already used by
    the sibling `test_jobs_api.py`'s own `env` fixture."""
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())


@pytest.fixture(autouse=True)
def _empty_jobs_table(db_engine: Engine) -> None:
    """``db_url`` (``conftest.py``) is session-scoped -- one real database for every `db`
    test in the run, this file's own tests included. Several tests here assert a GLOBAL
    property of the queue (e.g. "nothing is queued"/"claim sees nothing"), which only holds
    if no earlier test (this file or test_jobs_worker.py/test_jobs_api.py, same table, same
    session when the whole suite runs together) left a row behind -- same "clear the shared
    table before each test" precedent as test_stream_v2_api.py's own `client` fixture."""
    with db_engine.begin() as conn:
        conn.execute(text("DELETE FROM jobs"))


def _make_user(engine: Engine, *, with_key: bool = True) -> uuid.UUID:
    from rag_app.crypto import generate_user_key, wrap_key
    from rag_app.db.models import User, UserKey
    from rag_app.security import hash_password

    with Session(engine) as session:
        user = User(
            email=f"jobs-{uuid.uuid4().hex[:10]}@example.test",
            password_hash=hash_password("correct horse battery"),
        )
        session.add(user)
        session.flush()
        if with_key:
            session.add(UserKey(user_id=user.id, wrapped_key=wrap_key(generate_user_key())))
        session.commit()
        return user.id


# --- enqueue / load_payload --------------------------------------------------------------


def test_enqueue_encrypts_the_payload_and_load_payload_decodes_it(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="demo", payload={"question": "hi there"})
        assert job.status == "queued"
        assert job.cancel_requested is False
        assert job.v == queue.PAYLOAD_VERSION

        # the raw column never holds the plaintext
        raw = session.execute(
            text("SELECT payload FROM jobs WHERE id = :id"), {"id": job.id}
        ).scalar_one()
        assert b"hi there" not in raw

        assert queue.load_payload(session, job) == {"question": "hi there"}


def test_enqueue_without_a_data_key_raises(db_engine: Engine) -> None:
    user_id = _make_user(db_engine, with_key=False)
    with Session(db_engine) as session, pytest.raises(queue.UserHasNoDataKey):
        queue.enqueue(session, user_id=user_id, kind="demo", payload={})


def test_get_job_returns_none_for_an_unknown_id(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        assert queue.get_job(session, uuid.uuid4()) is None


# --- claim_next: SKIP LOCKED exclusivity, lease, back-off ----------------------------------


def test_claim_next_returns_none_when_nothing_is_queued(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        assert queue.claim_next(session, owner="w1", lease_seconds=5) is None


def test_claim_next_is_exclusive_a_second_sequential_claim_sees_nothing_left(
    db_engine: Engine,
) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="demo", payload={})
        claimed = queue.claim_next(session, owner="w1", lease_seconds=30)
        assert claimed is not None and claimed.id == job.id
        assert claimed.status == "starting" and claimed.lease_owner == "w1"
        assert claimed.attempts == 1
        # the SAME row is no longer eligible -- a second worker gets nothing.
        assert queue.claim_next(session, owner="w2", lease_seconds=30) is None


def test_claim_next_skip_locked_never_claims_a_row_locked_by_another_transaction(
    db_engine: Engine,
) -> None:
    """Proves the underlying Postgres mechanism `claim_next`'s subquery relies on: a row row-
    locked (uncommitted) by one connection is invisible to `FOR UPDATE SKIP LOCKED` on a
    second connection -- the real guarantee behind "two workers never claim the same job"."""
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="demo", payload={})

    conn1 = db_engine.connect()
    conn2 = db_engine.connect()
    try:
        trans1 = conn1.begin()
        held = conn1.execute(
            text("SELECT id FROM jobs WHERE id = :id FOR UPDATE SKIP LOCKED"), {"id": job.id}
        ).first()
        assert held is not None  # conn1 now holds the row lock, uncommitted

        skipped = conn2.execute(
            text("SELECT id FROM jobs WHERE id = :id FOR UPDATE SKIP LOCKED"), {"id": job.id}
        ).first()
        assert skipped is None  # conn2 skips the locked row entirely
        trans1.rollback()
    finally:
        conn1.close()
        conn2.close()


def test_claim_next_excludes_a_job_cancelled_before_any_worker_claimed_it(
    db_engine: Engine,
) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="demo", payload={})
        assert queue.request_cancel(session, job.id) == "cancelled"
        assert queue.claim_next(session, owner="w1", lease_seconds=30) is None


def test_claim_next_reclaims_a_job_whose_lease_expired(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="demo", payload={})
        first = queue.claim_next(session, owner="w1", lease_seconds=0.05)
        assert first is not None
        time.sleep(0.2)
        # w1's lease is now stale -- a different worker reclaims the SAME job, never a
        # duplicate: attempts increments, proving the retry is visible/counted.
        second = queue.claim_next(session, owner="w2", lease_seconds=30)
        assert second is not None
        assert second.id == job.id
        assert second.lease_owner == "w2"
        assert second.attempts == 2


def test_claim_next_rejects_a_non_positive_lease(db_engine: Engine) -> None:
    with Session(db_engine) as session, pytest.raises(ValueError):
        queue.claim_next(session, owner="w1", lease_seconds=0)


# --- mark_running / set_progress / renew_lease / finish / requeue_with_backoff ------------


def test_mark_running_requires_the_current_lease_owner(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="demo", payload={})
        queue.claim_next(session, owner="w1", lease_seconds=30)
        assert queue.mark_running(session, job.id, "someone-else") is False
        assert queue.mark_running(session, job.id, "w1") is True
        fetched = queue.get_job(session, job.id)
        assert fetched is not None and fetched.status == "running"


def test_set_progress_rejects_out_of_range_values(db_engine: Engine) -> None:
    with Session(db_engine) as session, pytest.raises(ValueError):
        queue.set_progress(session, uuid.uuid4(), "w1", 101)


def test_set_progress_requires_running_status_and_the_lease_owner(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="demo", payload={})
        # still queued -- no lease held yet.
        assert queue.set_progress(session, job.id, "w1", 50) is False
        queue.claim_next(session, owner="w1", lease_seconds=30)
        queue.mark_running(session, job.id, "w1")
        assert queue.set_progress(session, job.id, "someone-else", 50) is False
        assert queue.set_progress(session, job.id, "w1", 50) is True
        fetched = queue.get_job(session, job.id)
        assert fetched is not None and fetched.progress == 50


def test_renew_lease_extends_only_for_the_current_owner(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="demo", payload={})
        queue.claim_next(session, owner="w1", lease_seconds=5)
        assert queue.renew_lease(session, job.id, "someone-else", 30) is False
        assert queue.renew_lease(session, job.id, "w1", 30) is True


def test_finish_requires_the_lease_owner_and_a_terminal_status(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="demo", payload={})
        with pytest.raises(ValueError):
            queue.finish(session, job.id, "w1", status="queued")
        queue.claim_next(session, owner="w1", lease_seconds=30)
        assert queue.finish(session, job.id, "someone-else", status="done") is False
        assert queue.finish(session, job.id, "w1", status="done") is True
        fetched = queue.get_job(session, job.id)
        assert fetched is not None and fetched.status == "done" and fetched.is_terminal
        # already terminal -- a second finish call is a no-op.
        assert queue.finish(session, job.id, "w1", status="failed") is False


def test_requeue_with_backoff_releases_the_lease_and_sets_next_run_at(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="demo", payload={})
        queue.claim_next(session, owner="w1", lease_seconds=30)
        assert queue.requeue_with_backoff(session, job.id, "w1", delay_seconds=0.05, error="boom")
        fetched = queue.get_job(session, job.id)
        assert fetched is not None
        assert fetched.status == "queued"
        assert fetched.lease_owner is None
        assert fetched.error == "boom"
        # not eligible until next_run_at elapses.
        assert queue.claim_next(session, owner="w2", lease_seconds=30) is None
        time.sleep(0.2)
        reclaimed = queue.claim_next(session, owner="w2", lease_seconds=30)
        assert reclaimed is not None and reclaimed.id == job.id and reclaimed.attempts == 2


def test_requeue_with_backoff_on_a_cancelled_claimed_job_finishes_it_cancelled_not_queued(
    db_engine: Engine,
) -> None:
    """DA-17-D1-1 (blocker, fix round 1): a CLAIMED job that got `cancel_requested=true`
    (a separate `request_cancel` call, e.g. the cancel button) must never go back to
    `queued` with the flag still set -- `claim_next`'s own WHERE clause would then never
    match it again (not `queued AND NOT cancel_requested`, not `starting`/`running` either),
    stuck forever. `requeue_with_backoff` must refuse and finish it `cancelled` instead, in
    the same atomic UPDATE, regardless of remaining retry attempts."""
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="demo", payload={})
        queue.claim_next(session, owner="w1", lease_seconds=30)
        # cancel fires WHILE the job is claimed -- same as a separate request handling the
        # cancel button; the worker's handler has not itself observed it yet.
        assert queue.request_cancel(session, job.id) == "starting"
        # the handler then raises a plain, unrelated exception -- the worker's own
        # `except Exception` branch calls this exact function, with attempts still under
        # the cap (a retry would normally still be eligible).
        applied = queue.requeue_with_backoff(
            session, job.id, "w1", delay_seconds=30.0, error="transient timeout"
        )
        assert applied is True
        fetched = queue.get_job(session, job.id)
        assert fetched is not None
        assert fetched.status == "cancelled"
        assert fetched.is_terminal
        assert fetched.lease_owner is None
        # never stuck: a terminal job is simply never eligible for claim_next again, by
        # the TERMINAL_STATUSES check -- not because it is wrongly excluded like the bug.
        assert queue.claim_next(session, owner="w2", lease_seconds=30) is None


def test_requeue_with_backoff_without_cancel_is_unaffected_by_the_fix(
    db_engine: Engine,
) -> None:
    """Same call, no cancellation in play -- the ordinary retry path (already proved above)
    must be byte-for-byte unchanged: back to `queued`, `next_run_at` actually set."""
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="demo", payload={})
        queue.claim_next(session, owner="w1", lease_seconds=30)
        assert queue.requeue_with_backoff(session, job.id, "w1", delay_seconds=0.05, error="boom")
        fetched = queue.get_job(session, job.id)
        assert fetched is not None and fetched.status == "queued" and not fetched.is_terminal


# --- request_cancel ------------------------------------------------------------------------


def test_request_cancel_on_a_queued_job_is_immediate(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="demo", payload={})
        assert queue.request_cancel(session, job.id) == "cancelled"
        fetched = queue.get_job(session, job.id)
        assert fetched is not None and fetched.status == "cancelled" and fetched.is_terminal


def test_request_cancel_on_a_claimed_job_sets_the_flag_for_the_worker_to_observe(
    db_engine: Engine,
) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="demo", payload={})
        queue.claim_next(session, owner="w1", lease_seconds=30)
        assert queue.request_cancel(session, job.id) == "starting"
        fetched = queue.get_job(session, job.id)
        assert fetched is not None
        assert fetched.status == "starting" and fetched.cancel_requested is True


def test_request_cancel_on_a_terminal_job_is_a_noop(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="demo", payload={})
        queue.request_cancel(session, job.id)
        assert queue.request_cancel(session, job.id) == "cancelled"


def test_request_cancel_on_a_missing_job_returns_none(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        assert queue.request_cancel(session, uuid.uuid4()) is None


def test_enqueue_wakes_up_a_listener_via_pg_notify(db_engine: Engine) -> None:
    """The `pg_notify` half of T17.2.1 ("LISTEN/NOTIFY where a worker runs") -- a dedicated
    connection that LISTENs before `enqueue` commits sees the notification."""
    conn = db_engine.raw_connection()
    try:
        cur = conn.cursor()
        cur.execute(f"LISTEN {queue.QUEUE_CHANNEL}")
        conn.commit()
        user_id = _make_user(db_engine)
        with Session(db_engine) as session:
            job = queue.enqueue(session, user_id=user_id, kind="demo", payload={})
        dbapi_conn = conn.dbapi_connection
        notifies = list(dbapi_conn.notifies(timeout=5, stop_after=1))
        assert len(notifies) == 1
        assert notifies[0].payload == str(job.id)
    finally:
        conn.close()
