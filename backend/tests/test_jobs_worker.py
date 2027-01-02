"""The worker harness (T17.2.2, block 17-D1): back-off, idempotent claim/retry, cancellation
-- against a real Postgres database."""

from __future__ import annotations

import threading
import time
import uuid

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session, sessionmaker

from rag_app.jobs import queue, worker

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
    """Same "clear the shared table before each test" precedent as test_jobs_queue.py's own
    fixture of the same name -- ``run_worker_loop(iterations=1)`` claims whatever is OLDEST
    eligible in the table, so a row left by an earlier test (this file, or test_jobs_queue.py/
    test_jobs_api.py sharing the same session-scoped database when the whole suite runs
    together) would be claimed instead of the one each test here just enqueued."""
    with db_engine.begin() as conn:
        conn.execute(text("DELETE FROM jobs"))


def _make_user(engine: Engine) -> uuid.UUID:
    from rag_app.crypto import generate_user_key, wrap_key
    from rag_app.db.models import User, UserKey
    from rag_app.security import hash_password

    with Session(engine) as session:
        user = User(
            email=f"jobs-worker-{uuid.uuid4().hex[:10]}@example.test",
            password_hash=hash_password("correct horse battery"),
        )
        session.add(user)
        session.flush()
        session.add(UserKey(user_id=user.id, wrapped_key=wrap_key(generate_user_key())))
        session.commit()
        return user.id


@pytest.fixture()
def session_factory(db_engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=db_engine, expire_on_commit=False)


def test_run_worker_loop_processes_a_queued_job_to_done(
    db_engine: Engine, session_factory: sessionmaker[Session]
) -> None:
    seen: list[dict[str, object]] = []

    def handler(ctx: worker.JobContext) -> None:
        seen.append(ctx.payload)
        ctx.set_progress(100)

    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="echo", payload={"n": 1})

    processed = worker.run_worker_loop(session_factory, handlers={"echo": handler}, iterations=1)
    assert processed == 1
    assert seen == [{"n": 1}]
    with Session(db_engine) as session:
        fetched = queue.get_job(session, job.id)
        assert fetched is not None
        assert fetched.status == "done"
        assert fetched.progress == 100


def test_an_unknown_kind_fails_immediately_without_retrying(
    db_engine: Engine, session_factory: sessionmaker[Session]
) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="no-such-kind", payload={})

    processed = worker.run_worker_loop(session_factory, handlers={}, iterations=1)
    assert processed == 1
    with Session(db_engine) as session:
        fetched = queue.get_job(session, job.id)
        assert fetched is not None
        assert fetched.status == "failed"
        assert fetched.attempts == 1
        assert "no-such-kind" in (fetched.error or "")


def test_a_failing_handler_is_retried_with_backoff_until_max_attempts(
    db_engine: Engine,
    session_factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # zero back-off and a small attempt cap -- otherwise this test would need to sleep for
    # the real exponential delay between every attempt.
    monkeypatch.setattr(worker, "MAX_ATTEMPTS", 3)
    monkeypatch.setattr(worker, "backoff_seconds", lambda attempts: 0.0)

    calls = 0

    def handler(ctx: worker.JobContext) -> None:
        nonlocal calls
        calls += 1
        raise RuntimeError("boom")

    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="flaky", payload={})

    for _ in range(3):
        worker.run_worker_loop(session_factory, handlers={"flaky": handler}, iterations=1)

    assert calls == 3
    with Session(db_engine) as session:
        fetched = queue.get_job(session, job.id)
        assert fetched is not None
        assert fetched.status == "failed"
        assert fetched.attempts == 3
        assert fetched.error == "boom"


def test_cancel_requested_while_running_finishes_the_job_cancelled_not_done(
    db_engine: Engine, session_factory: sessionmaker[Session]
) -> None:
    """Simulates the cancel button firing WHILE the worker is running the handler (a separate
    session, same as the real cancel route would use) -- the handler observes it through
    `JobContext.is_cancelled` and the loop finishes the job `cancelled`, never `done`."""

    def handler(ctx: worker.JobContext) -> None:
        with Session(db_engine) as other_session:
            queue.request_cancel(other_session, ctx.job_id)
        assert ctx.is_cancelled() is True

    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="cancellable", payload={})

    worker.run_worker_loop(session_factory, handlers={"cancellable": handler}, iterations=1)
    with Session(db_engine) as session:
        fetched = queue.get_job(session, job.id)
        assert fetched is not None
        assert fetched.status == "cancelled"


def test_cancel_requested_then_an_unrelated_plain_exception_still_ends_cancelled(
    db_engine: Engine, session_factory: sessionmaker[Session]
) -> None:
    """DA-17-D1-1 (blocker, fix round 1): the handler never calls `is_cancelled()` itself and
    raises a PLAIN exception for an unrelated reason (e.g. a transient timeout) while
    `cancel_requested` is already true and `attempts` is still well under `MAX_ATTEMPTS` (a
    retry would normally still be eligible) -- the job must end `cancelled`, never go back to
    `queued` stuck with `cancel_requested=true` forever (RED on the old `queue.py`: the old
    `requeue_with_backoff` always set `status='queued'` unconditionally, and `claim_next`'s
    WHERE clause never matches a `queued AND cancel_requested` row again)."""

    def handler(ctx: worker.JobContext) -> None:
        with Session(db_engine) as other_session:
            queue.request_cancel(other_session, ctx.job_id)
        # deliberately never calls ctx.is_cancelled() -- an unrelated failure, not a
        # cooperative cancellation check.
        raise RuntimeError("transient timeout")

    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="cancel-then-fail", payload={})

    worker.run_worker_loop(session_factory, handlers={"cancel-then-fail": handler}, iterations=1)
    with Session(db_engine) as session:
        fetched = queue.get_job(session, job.id)
        assert fetched is not None
        assert fetched.status == "cancelled"
        assert fetched.is_terminal
        # never stuck unclaimable: a second worker finds nothing (terminal, not a dangling
        # queued+cancel_requested row).
        assert queue.claim_next(session, owner="w2", lease_seconds=30) is None


def test_a_handler_that_raises_jobcancelled_finishes_the_job_cancelled(
    db_engine: Engine, session_factory: sessionmaker[Session]
) -> None:
    def handler(ctx: worker.JobContext) -> None:
        raise worker.JobCancelled()

    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="cancel-raise", payload={})

    worker.run_worker_loop(session_factory, handlers={"cancel-raise": handler}, iterations=1)
    with Session(db_engine) as session:
        fetched = queue.get_job(session, job.id)
        assert fetched is not None and fetched.status == "cancelled"


def test_a_crashed_worker_lease_expires_and_a_retry_runs_exactly_once_more(
    db_engine: Engine, session_factory: sessionmaker[Session]
) -> None:
    """ "a worker killed mid-answer -> lease expires -> the task is retried or marked failed,
    never duplicated" (T16.8.1a's own done-when, reused here): claims with a tiny lease and
    never finishes (simulating a crash); a second loop run, after the lease expires, reclaims
    and completes the SAME job exactly once -- never two `done` rows, never silently lost."""
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        job = queue.enqueue(session, user_id=user_id, kind="echo", payload={})
        crashed = queue.claim_next(session, owner="crashed-worker", lease_seconds=0.05)
        assert crashed is not None  # claimed, then the "process" disappears -- never finished

    time.sleep(0.2)
    seen = []

    def handler(ctx: worker.JobContext) -> None:
        seen.append(ctx.attempt)

    processed = worker.run_worker_loop(session_factory, handlers={"echo": handler}, iterations=1)
    assert processed == 1
    assert seen == [2]  # attempts: 1 (crashed), 2 (this run)
    with Session(db_engine) as session:
        fetched = queue.get_job(session, job.id)
        assert fetched is not None and fetched.status == "done"


def test_register_kind_rejects_a_conflicting_re_registration() -> None:
    def handler_a(ctx: worker.JobContext) -> None:  # pragma: no cover - never called
        pass

    def handler_b(ctx: worker.JobContext) -> None:  # pragma: no cover - never called
        pass

    kind = f"test-kind-{uuid.uuid4().hex[:8]}"
    try:
        worker.register_kind(kind, handler_a)
        worker.register_kind(kind, handler_a)  # idempotent re-registration: fine
        with pytest.raises(ValueError):
            worker.register_kind(kind, handler_b)
    finally:
        worker.KIND_HANDLERS.pop(kind, None)


def test_listen_for_wakeup_returns_promptly_on_a_real_notify(db_engine: Engine) -> None:
    """The LISTEN/NOTIFY half of T17.2.1 end to end: a worker blocked in
    `listen_for_wakeup` wakes up almost immediately when another session enqueues a job,
    rather than waiting out the full timeout."""
    user_id = _make_user(db_engine)
    woke_at: list[float] = []
    started = threading.Event()

    def _listen() -> None:
        started.set()
        t0 = time.monotonic()
        worker.listen_for_wakeup(db_engine, timeout=10.0)
        woke_at.append(time.monotonic() - t0)

    thread = threading.Thread(target=_listen, daemon=True)
    thread.start()
    started.wait(timeout=2)
    time.sleep(0.2)  # let the LISTEN actually register before the NOTIFY fires
    with Session(db_engine) as session:
        queue.enqueue(session, user_id=user_id, kind="echo", payload={})
    thread.join(timeout=5)
    assert not thread.is_alive()
    assert woke_at and woke_at[0] < 5.0
