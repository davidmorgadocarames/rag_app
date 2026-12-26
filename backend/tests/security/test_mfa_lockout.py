"""Per-account MFA failure lockout + per-IP login/MFA spraying guard (T15.11.1, 12-attack
review req C1, block 15-H-mfa).

Same REC-04/REC-17 pattern (``docs/security/THREAT_MODEL.md`` "X10"): a genuine
thread-concurrency test PLUS a deterministic structural companion for the atomic counter,
plus end-to-end HTTP proofs for both the account-lockout and the spraying guard.
"""

from __future__ import annotations

import datetime as dt
import inspect
import threading
import uuid
from collections.abc import Iterator

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from rag_app import metrics
from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME
from rag_app.db.models import User
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.mfa import (
    _RECORD_MFA_FAILURE_SQL,
    MFA_LOCKOUT_MAX_SECONDS,
    MFA_LOCKOUT_RESET_AFTER_SECONDS,
    MFA_LOCKOUT_THRESHOLD,
    clear_mfa_lockout,
    mfa_locked_until,
    record_mfa_failure,
)
from rag_app.risk import SignupTracker
from rag_app.security import hash_password

pytestmark = [pytest.mark.db, pytest.mark.security]

BASE_URL = "https://testserver"


def _make_user_id(db_engine: Engine) -> uuid.UUID:
    """``mfa_lockouts.user_id`` is a real FK to ``users.id`` (``ON DELETE CASCADE``, unlike
    ``login_lockouts``' email-HMAC key, see ``rag_app.mfa``'s module docstring) -- every
    direct-DB test below needs a genuine row to point at, same pattern as
    ``test_mfa.py::test_claim_totp_step_lets_exactly_one_concurrent_attempt_through``."""
    with Session(db_engine) as session:
        user = User(
            email=f"mfalock-direct-{uuid.uuid4().hex[:10]}@example.test",
            password_hash=hash_password("correct horse battery staple"),
        )
        session.add(user)
        session.commit()
        return user.id


def _next_code(secret: str) -> str:
    """T15.2.12/DEBT-052 anti-replay: a code for the step AFTER confirm's own `.now()` one
    -- same helper as ``test_mfa.py``'s, needed whenever a test calls step-up with a
    GENUINELY correct code shortly after confirm (both calls would otherwise land in the
    SAME 30s step and claim_totp_step would refuse the second as already used)."""
    totp = pyotp.TOTP(secret)
    return str(totp.at(dt.datetime.now() + dt.timedelta(seconds=totp.interval)))


@pytest.fixture(autouse=True)
def _clean_security_alerts_after_every_test(db_engine: Engine) -> Iterator[None]:
    """Same reasoning as ``test_lockout.py``'s own fixture: ``record_mfa_failure`` writes
    into the GLOBAL, shared ``security_alerts`` row keyed by the literal
    ``dedup_key="mfa_lockout"`` whenever a call sets ``locked_until`` -- several tests here
    drive that deliberately. Clean AFTER every test so it never leaks into another test
    file sharing the same gate database."""
    yield
    with db_engine.begin() as conn:
        conn.execute(text("DELETE FROM security_alerts"))
        conn.execute(text("DELETE FROM security_alert_daily"))


def _client() -> TestClient:
    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def _csrf_header(response) -> dict[str, str]:  # noqa: ANN001
    token = response.cookies.get(CSRF_COOKIE_NAME)
    assert token
    return {CSRF_HEADER_NAME: token}


def _credentials() -> dict[str, str]:
    return {
        "email": f"mfalock-{uuid.uuid4().hex[:10]}@example.test",
        "password": "correct horse battery staple " + uuid.uuid4().hex[:6],
    }


def _register_and_login(client: TestClient):  # noqa: ANN201
    creds = _credentials()
    register = client.post("/auth/register", json=creds)
    assert register.status_code == 202, register.text
    login = client.post("/auth/login", json=creds)
    assert login.status_code == 200, login.text
    return login, creds


def _enrol_and_confirm_mfa(client: TestClient, register, password: str) -> str:  # noqa: ANN001
    """T15.24.2 (ASVS V7.5.1, require_fresh_reauth): ``password`` is the account's OWN
    current password (``_register_and_login``'s own ``creds["password"]``) -- now required
    on both calls below."""
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": password},
        headers=_csrf_header(register),
    )
    assert enroll.status_code == 200, enroll.text
    secret = enroll.json()["secret"]
    confirm = client.post(
        "/account/mfa/confirm",
        json={"code": pyotp.TOTP(secret).now(), "current_password": password},
        headers=_csrf_header(register),
    )
    assert confirm.status_code == 200, confirm.text
    return secret


@pytest.fixture()
def api_env(db_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Engine:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", "mfa-lockout-test-secret-" + "s" * 20)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")
    return db_engine


# --- X10: atomic counter under genuine concurrency ------------------------------------------


def test_concurrent_mfa_failures_against_the_same_account_lose_no_updates(
    db_engine: Engine,
) -> None:
    """X10: ``record_mfa_failure`` is one atomic ``INSERT ... ON CONFLICT DO UPDATE``, so N
    threads failing the SAME account's MFA at once are ALL counted -- a SELECT-then-UPDATE
    shape would instead let two concurrent readers both see the same ``failed_count`` and
    both write ``+1``, losing updates (the final count would be < N). This is the race test
    for T15.11.1's Done-when ("N bad codes lock atomically")."""
    user_id = _make_user_id(db_engine)
    thread_count = 8
    barrier = threading.Barrier(thread_count)

    def fail() -> None:
        barrier.wait()
        with Session(db_engine) as session:
            record_mfa_failure(session, user_id)
            session.commit()

    threads = [threading.Thread(target=fail) for _ in range(thread_count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)

    with Session(db_engine) as session:
        count = session.execute(
            text("SELECT failed_count FROM mfa_lockouts WHERE user_id = :u"), {"u": user_id}
        ).scalar_one()
    assert count == thread_count, "lost update: the atomic upsert regressed to SELECT-then-UPDATE"


def test_record_mfa_failure_is_a_single_atomic_statement() -> None:
    """Deterministic companion to the threaded race test above (same template as
    ``test_lockout.py::test_record_failed_login_is_a_single_atomic_statement``, REC-04):
    the function must issue exactly one ``session.execute`` call, and the SQL it runs must
    be an upsert, never a SELECT followed by a separate UPDATE."""
    source = inspect.getsource(record_mfa_failure)
    assert source.count("session.execute(") == 1, (
        "record_mfa_failure must issue exactly one DB statement (a single atomic upsert), "
        "not a SELECT followed by a separate UPDATE"
    )
    assert "select(" not in source and "session.query(" not in source
    sql = _RECORD_MFA_FAILURE_SQL
    assert "INSERT INTO mfa_lockouts" in sql
    assert "ON CONFLICT" in sql and "DO UPDATE SET" in sql


# --- exponential back-off (the "finite MFA request budget") --------------------------------


def test_the_first_free_attempts_never_lock(db_engine: Engine) -> None:
    user_id = _make_user_id(db_engine)
    with Session(db_engine) as session:
        for _ in range(MFA_LOCKOUT_THRESHOLD):
            state = record_mfa_failure(session, user_id)
            session.commit()
            assert state.locked_until is None
        assert mfa_locked_until(session, user_id) is None


def test_the_next_failure_past_the_threshold_locks_and_back_off_grows(db_engine: Engine) -> None:
    user_id = _make_user_id(db_engine)
    with Session(db_engine) as session:
        for _ in range(MFA_LOCKOUT_THRESHOLD):
            record_mfa_failure(session, user_id)
            session.commit()
        first_lock = record_mfa_failure(session, user_id)
        session.commit()
        assert first_lock.locked_until is not None
        second_lock = record_mfa_failure(session, user_id)
        session.commit()
        assert second_lock.locked_until is not None
        # Exponential: the second lock (one failure further past the threshold) must end
        # strictly later than the first -- 2x the base, not a flat/fixed duration.
        assert second_lock.locked_until > first_lock.locked_until


def test_clear_mfa_lockout_resets_the_counter_to_zero(db_engine: Engine) -> None:
    user_id = _make_user_id(db_engine)
    with Session(db_engine) as session:
        for _ in range(MFA_LOCKOUT_THRESHOLD + 1):
            record_mfa_failure(session, user_id)
        session.commit()
        assert mfa_locked_until(session, user_id) is not None
        clear_mfa_lockout(session, user_id)
        session.commit()
        assert mfa_locked_until(session, user_id) is None
        # The row is UPDATEd, not DELETEd (secrag_app has no DELETE grant on this table --
        # migration 0016 revokes it, least privilege): the next failure starts fresh at 1.
        state = record_mfa_failure(session, user_id)
        session.commit()
        assert state.failed_count == 1


def test_back_off_is_capped(db_engine: Engine) -> None:
    user_id = _make_user_id(db_engine)
    with Session(db_engine) as session:
        state = None
        # Enough failures to blow well past the cap -- the lock must never exceed it.
        for _ in range(MFA_LOCKOUT_THRESHOLD + 20):
            state = record_mfa_failure(session, user_id)
            session.commit()
        assert state is not None and state.locked_until is not None
        delta = (state.locked_until - dt.datetime.now(dt.UTC)).total_seconds()
        assert delta <= MFA_LOCKOUT_MAX_SECONDS + 5  # small slack for test wall-clock drift


def test_a_reset_gap_starts_the_counter_fresh(db_engine: Engine) -> None:
    """A failure recorded long after ``MFA_LOCKOUT_RESET_AFTER_SECONDS`` of silence starts
    counting from 1 again, same reset shape as ``rag_app.lockout``."""
    user_id = _make_user_id(db_engine)
    with Session(db_engine) as session:
        for _ in range(MFA_LOCKOUT_THRESHOLD):
            record_mfa_failure(session, user_id)
        session.commit()
        session.execute(
            text(
                "UPDATE mfa_lockouts SET updated_at = now() - make_interval(secs => :s)"
                " WHERE user_id = :u"
            ),
            {"s": MFA_LOCKOUT_RESET_AFTER_SECONDS + 60, "u": user_id},
        )
        session.commit()
        state = record_mfa_failure(session, user_id)
        session.commit()
        assert state.failed_count == 1
        assert state.locked_until is None


# --- end to end through the real route ------------------------------------------------------


def test_step_up_locks_after_the_threshold_and_a_correct_code_is_still_refused(
    api_env: Engine,
) -> None:
    """T15.11.1 Done-when: N bad codes lock atomically, proven through the real route --
    after the free budget is spent, even a bare retry (never mind a correct code) is
    refused with 429 BEFORE any code is even checked (fail-fast, same shape as
    ``rag_app.api.auth.login``'s own lockout check)."""
    client = _client()
    login, creds = _register_and_login(client)
    secret = _enrol_and_confirm_mfa(client, login, creds["password"])

    for _ in range(MFA_LOCKOUT_THRESHOLD + 1):
        attempt = client.post(
            "/account/mfa/step-up", json={"code": "000000"}, headers=_csrf_header(login)
        )
        assert attempt.status_code == 403, attempt.text

    before = metrics.MFA_LOCKOUT_HITS_TOTAL._value.get()
    locked = client.post(
        "/account/mfa/step-up",
        json={"code": pyotp.TOTP(secret).now()},  # a GENUINELY correct code
        headers=_csrf_header(login),
    )
    assert locked.status_code == 429, locked.text
    assert "Retry-After" in locked.headers
    after = metrics.MFA_LOCKOUT_HITS_TOTAL._value.get()
    assert after == before + 1


def test_step_up_success_clears_the_lockout_counter(api_env: Engine) -> None:
    client = _client()
    login, creds = _register_and_login(client)
    secret = _enrol_and_confirm_mfa(client, login, creds["password"])

    for _ in range(MFA_LOCKOUT_THRESHOLD - 1):  # stays below the threshold on purpose
        attempt = client.post(
            "/account/mfa/step-up", json={"code": "000000"}, headers=_csrf_header(login)
        )
        assert attempt.status_code == 403, attempt.text

    step_up = client.post(
        "/account/mfa/step-up",
        json={"code": _next_code(secret)},  # confirm already claimed .now()'s step
        headers=_csrf_header(login),
    )
    assert step_up.status_code == 200, step_up.text

    # The counter was cleared by the success above: another full threshold's worth of
    # fresh failures is needed before the NEXT lock -- it never carried over.
    for _ in range(MFA_LOCKOUT_THRESHOLD):
        attempt = client.post(
            "/account/mfa/step-up", json={"code": "000000"}, headers=_csrf_header(login)
        )
        assert attempt.status_code == 403, attempt.text


def test_a_different_accounts_mfa_failures_never_lock_this_one(api_env: Engine) -> None:
    """Keyed by ``user_id``, never shared: another account racking up MFA failures must
    never affect this one's own counter.

    TWO SEPARATE ``TestClient`` instances on purpose: one shared client's cookie jar is
    overwritten by whichever account logged in LAST (the attacker here), so a later
    request using the victim's own explicit CSRF header would still carry the attacker's
    session cookie from the jar and fail CSRF validation -- not the scenario this test
    means to drive."""
    client = _client()
    victim_login, victim_creds = _register_and_login(client)
    victim_secret = _enrol_and_confirm_mfa(client, victim_login, victim_creds["password"])

    attacker_client = _client()
    attacker_login, attacker_creds = _register_and_login(attacker_client)
    _enrol_and_confirm_mfa(attacker_client, attacker_login, attacker_creds["password"])
    for _ in range(MFA_LOCKOUT_THRESHOLD + 5):
        attacker_client.post(
            "/account/mfa/step-up", json={"code": "000000"}, headers=_csrf_header(attacker_login)
        )

    step_up = client.post(
        "/account/mfa/step-up",
        json={"code": _next_code(victim_secret)},  # confirm already claimed .now()'s step
        headers=_csrf_header(victim_login),
    )
    assert step_up.status_code == 200, step_up.text


# --- per-IP spraying guard -------------------------------------------------------------------


def test_login_spraying_across_many_accounts_from_one_ip_is_limited(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """T15.11.1 Done-when: spraying across accounts per IP is limited. A SMALL spray budget
    (monkeypatched so the test does not need 20+ round trips) is shared by every DIFFERENT
    account this one simulated IP (TestClient's fixed connection address) tries against
    ``/auth/login`` -- each account's OWN per-account/email lockout counter (T12.4.2) never
    reaches its own threshold (one failure each), yet the attempt still gets limited."""
    monkeypatch.setattr("rag_app.spray_guard.SPRAY_GUARD_CAPACITY", 3.0)
    monkeypatch.setattr("rag_app.spray_guard.SPRAY_GUARD_REFILL_PER_SECOND", 0.0)
    client = _client()

    statuses = []
    for _ in range(5):  # more than the 3-token budget, one DIFFERENT account each time
        creds = _credentials()
        client.post("/auth/register", json=creds)
        attempt = client.post(
            "/auth/login", json={"email": creds["email"], "password": "definitely-wrong"}
        )
        statuses.append(attempt.status_code)

    assert statuses[:3] == [401, 401, 401], statuses  # the free budget: ordinary 401s
    assert 429 in statuses[3:], statuses  # the spraying guard engages once it is spent


def test_mfa_spraying_across_many_accounts_from_one_ip_is_limited(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same guard, same shared per-IP budget, driven through the MFA step-up route instead
    of login -- proves the guard is not login-specific."""
    monkeypatch.setattr("rag_app.spray_guard.SPRAY_GUARD_CAPACITY", 3.0)
    monkeypatch.setattr("rag_app.spray_guard.SPRAY_GUARD_REFILL_PER_SECOND", 0.0)
    client = _client()

    statuses = []
    for _ in range(5):
        login, creds = _register_and_login(client)
        _enrol_and_confirm_mfa(client, login, creds["password"])
        attempt = client.post(
            "/account/mfa/step-up", json={"code": "000000"}, headers=_csrf_header(login)
        )
        statuses.append(attempt.status_code)

    assert statuses[:3] == [403, 403, 403], statuses
    assert 429 in statuses[3:], statuses
