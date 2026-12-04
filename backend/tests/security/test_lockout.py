"""Login lockout (0007 "part 2", T12.4.2): X10 no-TOCTOU atomic counter, exponential
back-off, and the erasure interaction (the row is deleted while the email is still known).

Same REC-04 pattern (docs/security/THREAT_MODEL.md "X10"): a genuine thread-concurrency
test PLUS a deterministic structural companion, because a race condition in a counter is
often only probabilistically reproduced by a threaded test alone.
"""

from __future__ import annotations

import datetime as dt
import inspect
import threading
import uuid
from collections.abc import Iterator
from email.message import EmailMessage

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from rag_app import metrics
from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.db.models import User
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.erasure import request_erasure
from rag_app.lockout import (
    _RECORD_FAILURE_SQL,
    LOCKOUT_MAX_SECONDS,
    LOCKOUT_RESET_AFTER_SECONDS,
    LOCKOUT_THRESHOLD,
    clear_lockout,
    locked_until,
    lockout_key,
    purge_expired_lockouts,
    record_failed_login,
)
from rag_app.risk import SignupTracker

pytestmark = [pytest.mark.db, pytest.mark.security]

SECRET = "lockout-test-secret-" + "s" * 20


@pytest.fixture(autouse=True)
def _clean_security_alerts_after_every_test(db_engine: Engine) -> Iterator[None]:
    """T15.11.2-fix (DA-15-H-alerts-3): ``record_failed_login`` now ALSO writes into the
    GLOBAL, shared ``security_alerts`` row keyed by the literal ``dedup_key="account_lockout"``
    (see ``rag_app.lockout``'s own docstring) whenever a call sets ``locked_until`` -- which
    several tests in THIS file do deliberately (``test_back_off_is_capped`` alone drives it
    dozens of times). Without cleanup, those occurrences would accumulate across tests and
    be swept into the NEXT test (in this file or any other sharing the same gate database)
    that calls ``process_pending_alerts`` -- exactly the class of bug this fix block's own
    ``test_alerts_events.py``/``test_alerts_service.py`` fixtures already guard against
    (15-C-fix5's established shape, reused here). Clean AFTER every test, same as
    ``test_client_ip.py``'s own ``_clear_audit_events_after_every_test``."""
    yield
    with db_engine.begin() as conn:
        conn.execute(text("DELETE FROM security_alerts"))
        conn.execute(text("DELETE FROM security_alert_daily"))


def _email() -> str:
    return f"lockout-{uuid.uuid4().hex[:10]}@example.test"


# --- X10: atomic counter under genuine concurrency ------------------------------------------


def test_concurrent_failed_logins_against_the_same_key_lose_no_updates(db_engine: Engine) -> None:
    """X10: ``record_failed_login`` is one atomic ``INSERT ... ON CONFLICT DO UPDATE``, so N
    threads failing the SAME login at once are ALL counted -- a SELECT-then-UPDATE shape
    would instead let two concurrent readers both see the same ``failed_count`` and both
    write ``+1``, losing updates (the final count would be < N)."""
    email = _email()
    thread_count = 8
    barrier = threading.Barrier(thread_count)

    def fail() -> None:
        barrier.wait()
        with Session(db_engine) as session:
            record_failed_login(session, SECRET, email)
            session.commit()

    threads = [threading.Thread(target=fail) for _ in range(thread_count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)

    with Session(db_engine) as session:
        count = session.execute(
            text("SELECT failed_count FROM login_lockouts WHERE email_hmac = :k"),
            {"k": lockout_key(SECRET, email)},
        ).scalar_one()
    assert count == thread_count, "lost update: the atomic upsert regressed to SELECT-then-UPDATE"


def test_record_failed_login_is_a_single_atomic_statement() -> None:
    """Deterministic companion to the threaded race test above (same reasoning as
    ``test_claim_recovery_code_is_a_single_atomic_statement``, REC-04): the function itself
    must issue exactly one ``session.execute`` call, and the SQL it runs must be an upsert
    (``INSERT ... ON CONFLICT ... DO UPDATE``), never a SELECT to read the counter followed
    by a separate UPDATE."""
    source = inspect.getsource(record_failed_login)
    assert source.count("session.execute(") == 1, (
        "record_failed_login must issue exactly one DB statement (a single atomic upsert), "
        "not a SELECT followed by a separate UPDATE"
    )
    assert "select(" not in source and "session.query(" not in source
    sql = _RECORD_FAILURE_SQL
    assert "INSERT INTO login_lockouts" in sql
    assert "ON CONFLICT" in sql and "DO UPDATE SET" in sql


# --- exponential back-off ------------------------------------------------------------------


def test_the_first_free_attempts_never_lock(db_engine: Engine) -> None:
    email = _email()
    with Session(db_engine) as session:
        for _ in range(LOCKOUT_THRESHOLD):
            state = record_failed_login(session, SECRET, email)
            session.commit()
            assert state.locked_until is None
        assert locked_until(session, SECRET, email) is None


def test_the_next_failure_past_the_threshold_locks_and_back_off_grows(db_engine: Engine) -> None:
    email = _email()
    with Session(db_engine) as session:
        for _ in range(LOCKOUT_THRESHOLD):
            record_failed_login(session, SECRET, email)
            session.commit()
        first_lock = record_failed_login(session, SECRET, email)
        session.commit()
        assert first_lock.locked_until is not None
        second_lock = record_failed_login(session, SECRET, email)
        session.commit()
        assert second_lock.locked_until is not None
        # Exponential: the second lock (one failure further past the threshold) must end
        # strictly later than the first -- 2x the base, not a flat/fixed duration.
        assert second_lock.locked_until > first_lock.locked_until


# --- secrag_lockout_hits_total: driven through the real route, not called directly --------


def test_login_lockout_increments_the_metric_through_the_real_route(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DA-13-A-3: ``secrag_lockout_hits_total`` is wired at its real call site
    (``rag_app.api.auth.login``) but, before this test, was only ever exercised by calling
    the metric directly (``test_metrics.py``), not through ``/auth/login`` with a real
    account against a real DB. Note the counter only increments on the request that finds
    an ALREADY-locked account at the START of ``login()`` -- the request that itself tips
    the account past ``LOCKOUT_THRESHOLD`` still returns 401 (the lock state is read before
    ``record_failed_login`` runs), so this drives the threshold attempts first and then one
    more."""
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", SECRET)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")

    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    client = TestClient(app, base_url="https://testserver")

    email = _email()
    register = client.post(
        "/auth/register",
        json={"email": email, "password": "correct horse battery staple " + uuid.uuid4().hex[:6]},
    )
    assert register.status_code == 202, register.text

    wrong = {"email": email, "password": "definitely-the-wrong-password"}
    # LOCKOUT_THRESHOLD free failures, plus one more that SETS the lock -- all still 401,
    # the lock is only checked at the start of the NEXT request.
    for _ in range(LOCKOUT_THRESHOLD + 1):
        attempt = client.post("/auth/login", json=wrong)
        assert attempt.status_code == 401, attempt.text

    before = metrics.LOCKOUT_HITS_TOTAL._value.get()
    locked_attempt = client.post("/auth/login", json=wrong)
    assert locked_attempt.status_code == 429
    after = metrics.LOCKOUT_HITS_TOTAL._value.get()
    assert after == before + 1


def test_an_alerts_failure_never_changes_the_login_outcome(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DA-15-H-alerts-fix-1: ``record_failed_login`` calls ``record_security_event_safe``
    in the SAME session as the lockout-counter upsert it just performed above, BEFORE
    ``rag_app.api.auth.login`` writes its own ``EVENT_LOGIN_FAILURE`` audit row and commits.
    Forcing the underlying ``record_security_event`` to raise must NOT turn the routine 401
    into an unhandled 500, must NOT roll back the lockout counter's own increment, and must
    NOT roll back the audit row -- the SAVEPOINT isolates the alert write alone."""
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", SECRET)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")
    monkeypatch.setattr(
        "rag_app.alerts.events.record_security_event",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom: simulated alerts failure")),
    )

    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    client = TestClient(app, base_url="https://testserver")

    email = _email()
    register = client.post(
        "/auth/register",
        json={"email": email, "password": "correct horse battery staple " + uuid.uuid4().hex[:6]},
    )
    assert register.status_code == 202, register.text

    wrong = {"email": email, "password": "definitely-the-wrong-password"}
    # The LOCKOUT_THRESHOLD'th failure past the free attempts is the one that SETS
    # locked_until -- the one that reaches record_security_event_safe (and, here, the
    # forced raise) -- yet must still return 401, exactly like the un-patched run.
    for _ in range(LOCKOUT_THRESHOLD):
        attempt = client.post("/auth/login", json=wrong)
        assert attempt.status_code == 401, attempt.text

    with db_engine.connect() as conn:
        before_audit = conn.execute(
            text("SELECT count(*) FROM audit_events WHERE event_type = 'login_failure'")
        ).scalar_one()

    locking_attempt = client.post("/auth/login", json=wrong)
    # Outcome unchanged: still a routine 401, never an unhandled 500.
    assert locking_attempt.status_code == 401, locking_attempt.text

    with db_engine.connect() as conn:
        failed_count, locked_until_value = conn.execute(
            text("SELECT failed_count, locked_until FROM login_lockouts WHERE email_hmac = :k"),
            {"k": lockout_key(SECRET, email)},
        ).one()
        after_audit = conn.execute(
            text("SELECT count(*) FROM audit_events WHERE event_type = 'login_failure'")
        ).scalar_one()

    # The lockout counter's own upsert (BEFORE the failing alert call, same session) still
    # committed: the lock was set despite the alerts failure.
    assert failed_count == LOCKOUT_THRESHOLD + 1
    assert locked_until_value is not None
    # The audit row (written AFTER the failing alert call, same session) still committed too.
    assert after_audit - before_audit == 1

    # The NEXT attempt sees the real lock (429), proving the counter/lock were not silently
    # dropped by the alerts failure.
    the_next_attempt = client.post("/auth/login", json=wrong)
    assert the_next_attempt.status_code == 429, the_next_attempt.text


# --- DA-15-H-alerts-3: a REAL lockout storm sends one deduped mail (end to end) ------------


class _FakeSMTP:
    """Duplicated from ``test_alerts_service.py`` rather than imported -- that module is not
    a shared fixture library (same convention as ``_clear_audit_events``/``test_admin_api.py``
    above)."""

    sent: list[EmailMessage] = []

    def __init__(self, host: str, port: int) -> None:
        self.host, self.port = host, port

    def __enter__(self) -> _FakeSMTP:
        return self

    def __exit__(self, *exc_info: object) -> bool:
        return False

    def starttls(self) -> None:
        pass

    def login(self, user: str, password: str) -> None:
        pass

    def send_message(self, message: EmailMessage) -> None:
        type(self).sent.append(message)


def test_a_lockout_storm_across_several_accounts_sends_exactly_one_deduped_mail(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DA-15-H-alerts-3 (the actual blocker: ``record_security_event`` was never called
    from any REAL security code path -- only from this block's own unit tests). Proven here
    end to end through the REAL ``/auth/login`` route, with a fake SMTP sink: locking out
    SEVERAL DIFFERENT accounts in the same window (the realistic "lockout storm", not one
    account failing repeatedly) collapses into exactly ONE deduped alert e-mail, keyed by
    the literal, storm-wide ``dedup_key="account_lockout"`` (never per-account -- no PII in
    the alert table)."""
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", SECRET)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "fake-smtp.test")
    monkeypatch.setenv("SMTP_USER", "")
    _FakeSMTP.sent = []
    monkeypatch.setattr("rag_app.emailer.smtplib.SMTP", _FakeSMTP)

    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    client = TestClient(app, base_url="https://testserver")

    # Scoped by a before/after DELTA, never an absolute count: the harness database is
    # shared across the whole module (same reasoning as
    # test_purge_expired_lockouts_removes_only_old_unlocked_rows's own "a bare 'every row'
    # query would also see other tests' still-live rows" comment above) -- an earlier test
    # in THIS file that also drives a real lock (e.g. test_back_off_is_capped, dozens of
    # times) writes into the SAME GLOBAL dedup_key="account_lockout" row. The autouse
    # cleanup fixture above already wipes it after every test, but the delta makes this
    # assertion correct even if that ordering assumption ever changes.
    with db_engine.connect() as conn:
        before_occurrences = (
            conn.execute(
                text(
                    "SELECT occurrence_count FROM security_alerts"
                    " WHERE dedup_key = 'account_lockout'"
                )
            ).scalar_one_or_none()
            or 0
        )

    account_count = 3
    for _ in range(account_count):
        email = _email()
        register = client.post(
            "/auth/register",
            json={
                "email": email,
                "password": "correct horse battery staple " + uuid.uuid4().hex[:6],
            },
        )
        assert register.status_code == 202, register.text
        wrong = {"email": email, "password": "definitely-the-wrong-password"}
        # LOCKOUT_THRESHOLD free failures, plus one more that SETS the lock for THIS account.
        for _ in range(LOCKOUT_THRESHOLD + 1):
            client.post("/auth/login", json=wrong)

    # Registration/verification mail (unrelated `kind`) already went through the same fake
    # sink above -- clear it so only the security-alert send is asserted on below.
    _FakeSMTP.sent = []

    with db_engine.connect() as conn:
        after_occurrences = conn.execute(
            text(
                "SELECT occurrence_count FROM security_alerts"
                " WHERE dedup_key = 'account_lockout'"
            )
        ).scalar_one()
    # One occurrence recorded per locked account -- never per-account dedup_keys.
    assert after_occurrences - before_occurrences == account_count

    monkeypatch.setenv("ALERT_RECIPIENT", "ops@example.test")
    from rag_app.alerts.service import process_pending_alerts

    sent = process_pending_alerts(db_engine, today=dt.date(2101, 3, 17))

    assert sent == 1
    assert len(_FakeSMTP.sent) == 1
    assert "account_lockout" in str(_FakeSMTP.sent[0]["Subject"])
    body = _FakeSMTP.sent[0].get_content()
    assert str(account_count) in body  # occurrence_count surfaced in the body

    with db_engine.begin() as conn:  # leave the shared global table clean for later tests
        conn.execute(text("DELETE FROM security_alerts"))
        conn.execute(text("DELETE FROM security_alert_daily"))


def test_back_off_is_capped(db_engine: Engine) -> None:
    import datetime as dt

    email = _email()
    with Session(db_engine) as session:
        state = None
        for _ in range(LOCKOUT_THRESHOLD + 40):  # comfortably enough failures to hit the cap
            state = record_failed_login(session, SECRET, email)
            session.commit()
        assert state is not None and state.locked_until is not None
        remaining = (state.locked_until - dt.datetime.now(dt.UTC)).total_seconds()
        assert remaining <= LOCKOUT_MAX_SECONDS + 2  # small clock-skew tolerance


def test_a_successful_login_clears_the_counter(db_engine: Engine) -> None:
    email = _email()
    with Session(db_engine) as session:
        record_failed_login(session, SECRET, email)
        session.commit()
        clear_lockout(session, SECRET, email)
        session.commit()
        row = session.execute(
            text("SELECT 1 FROM login_lockouts WHERE email_hmac = :k"),
            {"k": lockout_key(SECRET, email)},
        ).first()
        assert row is None
        # The next failure starts fresh at 1, not continuing an old count.
        state = record_failed_login(session, SECRET, email)
        session.commit()
        assert state.failed_count == 1


def test_a_long_gap_resets_the_counter_to_zero(db_engine: Engine) -> None:
    """A row older than LOCKOUT_RESET_AFTER_SECONDS (its own stale ``updated_at``, set
    directly here rather than waiting an hour) resets to a fresh failure, not a continued
    count."""
    email = _email()
    key = lockout_key(SECRET, email)
    with Session(db_engine) as session:
        session.execute(
            text(
                "INSERT INTO login_lockouts (email_hmac, failed_count, locked_until, updated_at)"
                " VALUES (:k, 20, NULL, now() - make_interval(secs => :gap))"
            ),
            {"k": key, "gap": LOCKOUT_RESET_AFTER_SECONDS + 10},
        )
        session.commit()
        state = record_failed_login(session, SECRET, email)
        session.commit()
        assert state.failed_count == 1


# --- erasure interaction (see also test_erasure.py) ----------------------------------------


def test_locked_until_and_clear_use_the_same_key(db_engine: Engine) -> None:
    email = _email()
    with Session(db_engine) as session:
        for _ in range(LOCKOUT_THRESHOLD + 1):
            record_failed_login(session, SECRET, email)
            session.commit()
        assert locked_until(session, SECRET, email) is not None
        clear_lockout(session, SECRET, email)
        session.commit()
        assert locked_until(session, SECRET, email) is None


def test_erasure_deletes_the_login_lockouts_row_while_the_email_is_still_known(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DA-12bB-2: ``erasure._short_step`` deletes the ``login_lockouts`` row for the live
    email BEFORE it is scrubbed (T12.4.2, X3_EXEMPTIONS). Unlike the key-reuse check above
    (which calls ``lockout`` functions directly), this goes through a REAL registered user
    and ``erasure.request_erasure`` end to end: fail a login (creating the row), erase the
    account, and check the row for that user's ``email_hmac`` is gone."""
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", SECRET)
    email = _email()
    with Session(db_engine) as session:
        user = User(email=email, password_hash="not-a-real-hash-" + uuid.uuid4().hex)
        session.add(user)
        session.commit()
        user_id = user.id

        record_failed_login(session, SECRET, email)
        session.commit()
        key = lockout_key(SECRET, email)
        row_before = session.execute(
            text("SELECT 1 FROM login_lockouts WHERE email_hmac = :k"), {"k": key}
        ).first()
        assert row_before is not None  # sanity: the row exists before erasure

        assert request_erasure(session, user_id) is True

        row_after = session.execute(
            text("SELECT 1 FROM login_lockouts WHERE email_hmac = :k"), {"k": key}
        ).first()
        assert row_after is None


# --- retention purge -------------------------------------------------------------------------


def test_purge_expired_lockouts_removes_only_old_unlocked_rows(db_engine: Engine) -> None:
    stale_unlocked = lockout_key(SECRET, _email())
    fresh_unlocked = lockout_key(SECRET, _email())
    stale_but_locked = lockout_key(SECRET, _email())
    with Session(db_engine) as session:
        session.execute(
            text(
                "INSERT INTO login_lockouts (email_hmac, failed_count, locked_until, updated_at)"
                " VALUES (:k, 3, NULL, now() - interval '31 days')"
            ),
            {"k": stale_unlocked},
        )
        session.execute(
            text(
                "INSERT INTO login_lockouts (email_hmac, failed_count, locked_until, updated_at)"
                " VALUES (:k, 1, NULL, now())"
            ),
            {"k": fresh_unlocked},
        )
        session.execute(
            text(
                "INSERT INTO login_lockouts (email_hmac, failed_count, locked_until, updated_at)"
                " VALUES (:k, 10, now() + interval '1 hour', now() - interval '31 days')"
            ),
            {"k": stale_but_locked},
        )
        session.commit()

    purge_expired_lockouts(db_engine, retention_days=30)

    # Scoped to THIS test's own three keys -- the harness database is shared across the
    # whole module (session-scoped fixture), so a bare "every row" query would also see
    # other tests' still-live rows.
    with Session(db_engine) as session:
        remaining = set(
            session.execute(
                text("SELECT email_hmac FROM login_lockouts WHERE email_hmac = ANY(:keys)"),
                {"keys": [stale_unlocked, fresh_unlocked, stale_but_locked]},
            ).scalars()
        )
    assert remaining == {fresh_unlocked, stale_but_locked}
