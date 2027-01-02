"""Asynchronous erasure (11.2b, D-ER): purge-step registry + X3 scan (T11.2b.1), the request
path (T11.2b.2), deleted users locked out (T11.2b.3), the batched purger as ``secrag_purger``
(T11.2b.4), ``purge_orphaned``/``replay_deletions`` enqueue (T11.2b.5).

Unit tests (no database) for the registry and the 202 message; everything else runs on the
harness database (marker ``db``). The purger runs **as ``secrag_purger``** through ``SET ROLE``
on every connection (the role's privileges exactly — grants from 0005), so a missing grant
fails here. The scale test (100,000 messages, concurrent load) is the gate step
``erasure-scale`` (``rag_app.devtools.erasure_scale``).
"""

from __future__ import annotations

import datetime as dt
import json
import re
import time
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import Engine, create_engine, event, func, select, text, update
from sqlalchemy.engine import URL
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from rag_app import erasure
from rag_app.config import get_settings
from rag_app.retention import BACKUP_RETENTION_DAYS

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


# --- registry (no database) -------------------------------------------------------------


def test_erasure_and_purger_import_without_prometheus_client() -> None:
    """T13.0.6: the slim jobs image (`requirements-jobs.txt`) has no `prometheus_client` at
    all -- both this module and `rag_app.purger` (the purger CLI the jobs image runs) must
    stay importable regardless, with the metrics calls degrading to a no-op. Simulates the
    jobs image's missing dependency (``sys.modules["prometheus_client"] = None`` makes any
    ``import prometheus_client`` raise ``ImportError`` immediately — a standard trick, simpler
    and more reliable here than patching ``builtins.__import__``, which an already-imported
    package's cached submodules can bypass) rather than depending on a real docker build
    (CI's own "Jobs image" job already does that for real; this catches the same regression
    locally, in the fast gate, in seconds). This exact regression shipped once in 13-A and
    was only caught by the jobs-image CI job — this test exists so it fails locally next
    time."""
    import importlib
    import sys

    removed = {
        name: sys.modules.pop(name)
        for name in ("prometheus_client", "rag_app.metrics", "rag_app.erasure", "rag_app.purger")
        if name in sys.modules
    }
    # `from rag_app import metrics` first tries `getattr(sys.modules["rag_app"], "metrics")`
    # -- the submodule attribute the FIRST successful import already set on the parent
    # package persists there even after `sys.modules["rag_app.metrics"]` is removed above, so
    # it must be cleared too or this whole test would short-circuit on that stale reference.
    rag_app_pkg = sys.modules.get("rag_app")
    for attr in ("metrics", "erasure", "purger"):
        if rag_app_pkg is not None and hasattr(rag_app_pkg, attr):
            delattr(rag_app_pkg, attr)
    sys.modules["prometheus_client"] = None  # type: ignore[assignment]
    try:
        erasure_mod = importlib.import_module("rag_app.erasure")
        purger_mod = importlib.import_module("rag_app.purger")
        assert erasure_mod._metrics is None
        assert purger_mod._metrics is None
        # Both no-ops must not raise either.
        erasure_mod.refresh_erasure_gauges(
            create_engine(
                "postgresql+psycopg://x:x@127.0.0.1:1/x", connect_args={"connect_timeout": 1}
            )
        )
    finally:
        for name in ("prometheus_client", "rag_app.metrics", "rag_app.erasure", "rag_app.purger"):
            sys.modules.pop(name, None)
        sys.modules.update(removed)
        importlib.import_module("rag_app.erasure")
        importlib.import_module("rag_app.purger")


def test_the_registry_is_leaf_first_with_users_last() -> None:
    names = [step.name for step in erasure.PURGE_STEPS]
    assert names == [
        "messages",
        "conversations",
        "email_verification_tokens",
        "password_reset_tokens",
        "sessions",
        "mfa_recovery_codes",
        "user_mfa",
        # T15.11.1 (0016, block 15-H-mfa): the per-account MFA lockout counter, same
        # one-row-per-user shape as user_mfa above.
        "mfa_lockouts",
        "admin_actions",
        # T15.14.1 (0018, block 15-switches-be): admin_user_id's pseudonymisation step,
        # same shape as admin_actions above, before users.
        "switches",
        # T15.9.4 (0013, block 15-G2): created_by's pseudonymisation step, before users.
        "signup_invites",
        # T15.3.5 (0010): two new leaf-first steps, before users.
        "audit_events",
        # T15.15.1 (0021, block 15-reqpanel-be): user_id's pseudonymisation step, same shape
        # as audit_events above, before users.
        "request_log",
        "daily_token_budget",
        # T15.19.1 (0020, block dsar-export, dormant/X13): a real, direct FK to users.id,
        # same "still explicit" shape as sessions/user_mfa/mfa_lockouts above.
        "data_exports",
        # T17.3b.6 (0023, block docgen-bucket, dormant/X13): same "still explicit" shape as
        # data_exports/daily_token_budget above -- a pure usage counter (web/mcp token-bucket
        # state), before users.
        "doc_token_buckets",
        # T17.2.1 (0027, block 17-D1, dormant/X13): same "still explicit" shape as
        # doc_token_buckets above -- a job (queue state + encrypted payload), before users.
        "jobs",
        # T21.1.1 (0024, block 21-B): membership rows, same "still explicit" shape as
        # data_exports/doc_token_buckets above -- before users.
        "user_departments",
        # T21.1.3 (0024, block 21-B): the MEMBER side of a pending four-eyes request --
        # same shape as user_departments above. The requesting-admin side is cascade-only
        # (see the exempt set below).
        "department_grants_pending",
        "users",
    ]
    for step in erasure.PURGE_STEPS:
        assert "SKIP LOCKED" in step.delete_batch and ":uid" in step.delete_batch
        assert ":uid" in step.remaining_count
    exempt = {
        ("deletion_requests", "user_id"),
        ("user_keys", "user_id"),
        ("login_lockouts", "email_hmac"),
        # stream_tasks (0015, T15.13.1, block 15-stream-be): ON DELETE CASCADE from
        # conversations, not a batched PurgeStep -- see erasure.py's own comment.
        ("stream_tasks", "conversation_id"),
        # department_grants_pending.requested_by_admin_id (0024, block 21-B): ON DELETE
        # CASCADE from users, same shape as stream_tasks.conversation_id above.
        ("department_grants_pending", "requested_by_admin_id"),
    }
    assert set(erasure.X3_EXEMPTIONS) == exempt


def test_the_202_message_uses_the_retention_constant() -> None:
    from rag_app.retention import TOMBSTONE_EXPORT_RETENTION_DAYS

    message = erasure.ERASURE_ACCEPTED_MESSAGE
    assert f"within {BACKUP_RETENTION_DAYS} days" in message
    assert f"within {erasure.PURGE_DEADLINE_HOURS} h" in message
    # DA-G1-9 (i): "unreadable at once" only for the live service; the backups still hold
    # the wrapped key and the email. (ii): the kept record and its export retention.
    assert message.startswith("Account deleted. Your data in the live service is unreadable")
    assert "wrapped key" in message and "email address" in message
    assert "random id, dates and a status" in message
    assert f"kept for {TOMBSTONE_EXPORT_RETENTION_DAYS} days" in message


@pytest.mark.parametrize(
    "doc", ["docs/PRD.md", "docs/adr/adr_phase06_gdpr_erasure.md", "frontend/app/account/page.tsx"]
)
def test_the_privacy_texts_disclose_backups_and_the_kept_record(doc: str) -> None:
    body = " ".join((Path(__file__).resolve().parents[2] / doc).read_text().split())
    assert "live service" in body  # DA-G1-9 (i)
    assert "wrapped key" in body and "email address" in body
    assert "random id" in body and "30 days" in body  # DA-G1-9 (ii)


# --- fixtures ---------------------------------------------------------------------------


@pytest.fixture()
def master_key(monkeypatch: pytest.MonkeyPatch) -> str:
    """A THROWAWAY master key + JWT secret for the app code under test."""
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("DATA_MASTER_KEY", key)
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("ENV", "dev")
    return key


@pytest.fixture()
def purger_engine(db_url: URL) -> Iterator[Engine]:
    """Connections that run as secrag_purger (SET ROLE on connect)."""
    engine = create_engine(db_url, future=True)

    @event.listens_for(engine, "connect")
    def _as_purger(dbapi_conn, _record):  # type: ignore[no-untyped-def]
        with dbapi_conn.cursor() as cur:
            cur.execute("SET ROLE secrag_purger")
        dbapi_conn.commit()

    try:
        yield engine
    finally:
        engine.dispose()


def _make_user(
    engine: Engine, *, conversations: int = 2, messages: int = 5, token: bool = True
) -> tuple[uuid.UUID, str]:
    """A user with a wrapped key, conversations with encrypted messages and a verification
    token; returns (id, email)."""
    from rag_app.crypto import encrypt, generate_user_key, wrap_key
    from rag_app.db.models import (
        Conversation,
        EmailVerificationToken,
        Message,
        User,
        UserKey,
    )
    from rag_app.security import hash_password

    email = f"erasure-{uuid.uuid4().hex[:10]}@example.test"
    with Session(engine) as session:
        user = User(email=email, password_hash=hash_password("correct horse battery"))
        session.add(user)
        session.flush()
        data_key = generate_user_key()
        session.add(UserKey(user_id=user.id, wrapped_key=wrap_key(data_key)))
        for _ in range(conversations):
            conv = Conversation(user_id=user.id)
            session.add(conv)
            session.flush()
            for i in range(messages):
                session.add(
                    Message(
                        conversation_id=conv.id,
                        role="user",
                        content_encrypted=encrypt(data_key, json.dumps({"text": f"m{i}"})),
                    )
                )
        if token:
            session.add(
                EmailVerificationToken(
                    user_id=user.id,
                    token_hash=uuid.uuid4().hex,
                    expires_at=dt.datetime.now(dt.UTC) + dt.timedelta(hours=1),
                )
            )
        session.commit()
        return user.id, email


def _counts(engine: Engine, user_id: uuid.UUID) -> dict[str, object]:
    with engine.connect() as conn:
        row = conn.execute(
            text(
                "SELECT (SELECT count(*) FROM users WHERE id = :u),"
                " (SELECT count(*) FROM user_keys WHERE user_id = :u),"
                " (SELECT count(*) FROM conversations WHERE user_id = :u),"
                " (SELECT count(*) FROM messages m JOIN conversations c"
                "   ON c.id = m.conversation_id WHERE c.user_id = :u),"
                " (SELECT count(*) FROM email_verification_tokens WHERE user_id = :u),"
                " (SELECT status FROM deletion_requests WHERE user_id = :u),"
                " (SELECT id FROM deletion_requests WHERE user_id = :u)"
            ),
            {"u": user_id},
        ).one()
    keys = ("users", "keys", "conversations", "messages", "tokens", "tombstone", "request_id")
    return dict(zip(keys, row, strict=True))


def _request(engine: Engine, user_id: uuid.UUID) -> uuid.UUID:
    with Session(engine) as session:
        assert erasure.request_erasure(session, user_id)
    request_id = _counts(engine, user_id)["request_id"]
    assert isinstance(request_id, uuid.UUID)
    return request_id


def _no_sleep(_seconds: float) -> None:
    return None


# --- T11.2b.1: X3 schema scan -----------------------------------------------------------


@pytest.mark.db
def test_every_user_linked_column_has_a_purge_step_or_an_exemption(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        assert erasure.uncovered_user_columns(session) == []


@pytest.mark.db
def test_an_unregistered_user_linked_table_fails_the_scan(db_engine: Engine) -> None:
    with db_engine.begin() as conn:
        conn.execute(text("CREATE TABLE x3_probe (id int, owner_user_id uuid, email_hmac text)"))
    try:
        with Session(db_engine) as session:
            assert erasure.uncovered_user_columns(session) == [
                "x3_probe.email_hmac",
                "x3_probe.owner_user_id",
            ]
    finally:
        with db_engine.begin() as conn:
            conn.execute(text("DROP TABLE x3_probe"))


@pytest.mark.db
def test_a_foreign_key_to_users_with_a_non_standard_column_name_fails_the_scan(
    db_engine: Engine,
) -> None:
    """DEBT-017 / DA-G1-6 (13-B): the NAME-based scan above only ever catches a column that
    happens to be called ``user_id``/``admin_id``/``*_user_id``/``*_hmac`` -- a real foreign
    key to ``users`` with any OTHER column name (e.g. a future ``owner``) sailed straight
    through it before this fix (``uncovered_user_columns`` would have returned ``[]`` for
    this exact table). The FK-TARGET scan (``X3_FK_SCAN_SQL``) catches it regardless of the
    column's name."""
    with db_engine.begin() as conn:
        conn.execute(
            text("CREATE TABLE x3_fk_probe (id int PRIMARY KEY, owner uuid REFERENCES users(id))")
        )
    try:
        with Session(db_engine) as session:
            assert erasure.uncovered_user_columns(session) == ["x3_fk_probe.owner"]
    finally:
        with db_engine.begin() as conn:
            conn.execute(text("DROP TABLE x3_fk_probe"))


@pytest.mark.db
def test_x3_nonobvious_registry_is_enforced_not_just_declared(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DA-15-C-fix2-1: ``audit_events.target`` carries an email-derived HMAC for
    login_failure/lockout rows but is named ``target`` (not ``*_hmac``/``user_id``) and has
    no FK -- NEITHER ``X3_SCAN_SQL`` nor ``X3_FK_SCAN_SQL`` can ever find it; only the manual
    ``X3_NONOBVIOUS_USER_LINKED_COLUMNS`` registry does. Negative control: remove its
    covering entry and the scan must flag it again -- proving the registry is actually
    enforced by ``uncovered_user_columns``, not just a comment nobody checks."""
    monkeypatch.setattr(erasure, "X3_NONOBVIOUS_COVERED", {})
    with Session(db_engine) as session:
        assert erasure.uncovered_user_columns(session) == ["audit_events.target"]
    monkeypatch.undo()  # explicit: the normal, covered state stays clean again
    with Session(db_engine) as session:
        assert erasure.uncovered_user_columns(session) == []


# --- T11.2b.2 + T11.2b.3: request path via the API ----------------------------------------


@pytest.mark.db
def test_delete_account_is_a_short_step_then_202_and_the_session_dies(
    db_engine: Engine, master_key: str
) -> None:
    import pyotp
    from fastapi.testclient import TestClient

    from conftest import cookie_auth_headers, ensure_mfa_enrolled
    from rag_app.api.app import create_app

    user_id, email = _make_user(db_engine)
    with Session(db_engine) as session:
        secret = ensure_mfa_enrolled(session, user_id)
        session.commit()
    client = TestClient(create_app())  # no lifespan: the fingerprint is not under test here
    # T12.5.3: no Bearer -- a real session (see conftest.cookie_auth_headers).
    auth = cookie_auth_headers(db_engine, user_id)
    assert client.get("/auth/me", headers=auth).status_code == 200

    # Security review 2026-12-22 M1: DELETE /account now needs the current password plus a
    # one-time TOTP/recovery code.
    res = client.request(
        "DELETE",
        "/account",
        headers=auth,
        json={"current_password": "correct horse battery", "code": pyotp.TOTP(secret).now()},
    )
    assert res.status_code == 202
    assert res.json() == {"detail": erasure.ERASURE_ACCEPTED_MESSAGE}
    assert f"{BACKUP_RETENTION_DAYS} days" in res.json()["detail"]

    after = _counts(db_engine, user_id)
    # key gone (content undecryptable), rows still there for the purger, tombstone pending
    assert after["keys"] == 0 and after["tombstone"] == "pending"
    assert after["users"] == 1 and after["messages"] == 10 and after["conversations"] == 2
    with db_engine.connect() as conn:
        email_now, hash_now, deleted_at = conn.execute(
            text("SELECT email, password_hash, deleted_at FROM users WHERE id = :u"),
            {"u": user_id},
        ).one()
    assert email_now is None and hash_now is None and deleted_at is not None

    # T11.2b.3: the session opened before the erasure → 401 right after; login fails
    assert client.get("/auth/me", headers=auth).status_code == 401
    assert client.get("/conversations", headers=auth).status_code == 401
    login = client.post("/auth/login", json={"email": email, "password": "correct horse battery"})
    assert login.status_code == 401
    # the email is free again at once
    with Session(db_engine) as session:
        assert erasure.request_erasure(session, uuid.uuid4()) is False  # unknown user: no-op


@pytest.mark.db
def test_the_request_path_never_waits_long_for_a_lock(db_engine: Engine, master_key: str) -> None:
    user_id, _ = _make_user(db_engine, conversations=0, token=False)
    with db_engine.connect() as holder:
        holder.begin()
        holder.execute(text("SELECT 1 FROM users WHERE id = :u FOR UPDATE"), {"u": user_id})
        started = dt.datetime.now(dt.UTC)
        with Session(db_engine) as session, pytest.raises(OperationalError) as err:
            erasure.request_erasure(session, user_id)
        waited = (dt.datetime.now(dt.UTC) - started).total_seconds()
        holder.rollback()
    assert "lock timeout" in str(err.value).lower() and waited < 4
    assert _counts(db_engine, user_id)["keys"] == 1  # rolled back: nothing half-done


@pytest.mark.db
def test_request_erasure_refreshes_the_pending_and_oldest_age_gauges(
    db_engine: Engine, master_key: str
) -> None:
    """T13.0.6 (D-ER): a successful ``request_erasure`` call publishes the two gauges in
    THIS process right away (``rag_app.erasure.refresh_erasure_gauges``), from the same
    ``deletion_requests`` state the next `--full`-time scrape would also compute."""
    from rag_app import metrics

    user_id, _ = _make_user(db_engine, conversations=0, token=False)
    with db_engine.begin() as conn:  # a clean slate: no other open tombstone in this run
        conn.execute(text("DELETE FROM deletion_requests"))
    with Session(db_engine) as session:
        assert erasure.request_erasure(session, user_id) is True
    assert metrics.ERASURE_PENDING._value.get() == 1
    assert metrics.ERASURE_OLDEST_AGE_SECONDS._value.get() >= 0.0


def test_refresh_erasure_gauges_never_raises_when_the_database_is_unreachable() -> None:
    """Best-effort (T13.0.6): a transient failure while refreshing must never turn an
    otherwise-successful erasure request into an error."""
    unreachable = create_engine(
        "postgresql+psycopg://nobody:nobody@127.0.0.1:1/nope",
        connect_args={"connect_timeout": 1},
    )
    erasure.refresh_erasure_gauges(unreachable)  # must not raise
    unreachable.dispose()


@pytest.mark.db
def test_a_lock_timeout_on_delete_account_is_a_retryable_503(
    db_engine: Engine, master_key: str
) -> None:
    """DA-G1-4: the API maps the request path's lock timeout to 503 + Retry-After (not a
    generic 500); nothing changed, and the same request succeeds once the lock is gone.

    Security review 2026-12-22 M1 (Risks): the TOTP code's atomic claim shares the SAME
    transaction as the erasure short step -- a lock-timeout 503 rolls BOTH back, so the
    exact SAME one-time code (never claimed) still works on the retry below. If a future
    change split the claim into its own, earlier commit, this would start failing (403 on
    the retry, "code already used") instead of silently burning the user's code."""
    import pyotp
    from fastapi.testclient import TestClient

    from conftest import cookie_auth_headers, ensure_mfa_enrolled
    from rag_app.api.app import create_app

    user_id, _ = _make_user(db_engine, conversations=1, messages=1)
    with Session(db_engine) as session:
        secret = ensure_mfa_enrolled(session, user_id)
        session.commit()
    # T12.5.3: no Bearer -- a real session (see conftest.cookie_auth_headers).
    auth = cookie_auth_headers(db_engine, user_id)
    client = TestClient(create_app(), raise_server_exceptions=False)
    body = {"current_password": "correct horse battery", "code": pyotp.TOTP(secret).now()}
    with db_engine.connect() as holder:
        holder.begin()
        holder.execute(text("SELECT 1 FROM users WHERE id = :u FOR UPDATE"), {"u": user_id})
        busy = client.request("DELETE", "/account", headers=auth, json=body)
        holder.rollback()
    assert busy.status_code == 503, busy.text
    assert busy.headers["Retry-After"] == str(erasure.ERASURE_RETRY_AFTER_SECONDS)
    assert "try again" in busy.json()["detail"]
    state = _counts(db_engine, user_id)
    assert state["keys"] == 1 and state["tombstone"] is None  # nothing changed
    assert client.get("/auth/me", headers=auth).status_code == 200  # still signed in
    retry = client.request("DELETE", "/account", headers=auth, json=body)
    assert retry.status_code == 202, retry.text


# --- Security review 2026-12-22 M1: re-authentication before erasure ----------------------


def _delete(client, auth, password, code):  # noqa: ANN001, ANN201 - TestClient/dict, local helper
    return client.request(
        "DELETE", "/account", headers=auth, json={"current_password": password, "code": code}
    )


def _erasure_test_app_and_user(db_engine: Engine, **make_user_kwargs: object):  # noqa: ANN201
    """Common setup for the re-auth tests below: a user, MFA enrolled with a KNOWN secret,
    and a cookie-authenticated client -- returns ``(client, auth, secret)``."""
    from fastapi.testclient import TestClient

    from conftest import cookie_auth_headers, ensure_mfa_enrolled
    from rag_app.api.app import create_app

    user_id, _ = _make_user(db_engine, conversations=0, token=False, **make_user_kwargs)
    with Session(db_engine) as session:
        secret = ensure_mfa_enrolled(session, user_id)
        session.commit()
    auth = cookie_auth_headers(db_engine, user_id)
    return TestClient(create_app()), auth, secret, user_id


@pytest.mark.db
def test_delete_account_with_no_body_is_rejected_and_nothing_is_touched(
    db_engine: Engine, master_key: str
) -> None:
    """A missing body never even reaches the route handler -- pydantic's own
    ``StrictModel`` validation rejects it first (422, stricter than the uniform 403 every
    OTHER failure below shares), but the invariant that matters is identical: no erasure."""
    client, auth, _secret, user_id = _erasure_test_app_and_user(db_engine)
    res = client.request("DELETE", "/account", headers=auth)
    assert res.status_code == 422
    assert _counts(db_engine, user_id)["keys"] == 1


@pytest.mark.db
def test_delete_account_with_the_wrong_password_is_403_and_nothing_is_touched(
    db_engine: Engine, master_key: str
) -> None:
    import pyotp

    client, auth, secret, user_id = _erasure_test_app_and_user(db_engine)
    res = _delete(client, auth, "wrong password", pyotp.TOTP(secret).now())
    assert res.status_code == 403
    assert res.json()["detail"] == "re-authentication required"
    assert _counts(db_engine, user_id)["keys"] == 1
    assert client.get("/auth/me", headers=auth).status_code == 200  # still signed in


@pytest.mark.db
def test_delete_account_with_the_right_password_and_a_wrong_code_is_403(
    db_engine: Engine, master_key: str
) -> None:
    client, auth, _secret, user_id = _erasure_test_app_and_user(db_engine)
    res = _delete(client, auth, "correct horse battery", "000000")
    assert res.status_code == 403
    assert res.json()["detail"] == "re-authentication required"
    assert _counts(db_engine, user_id)["keys"] == 1


@pytest.mark.db
def test_delete_account_with_wrong_password_and_wrong_code_is_403(
    db_engine: Engine, master_key: str
) -> None:
    client, auth, _secret, user_id = _erasure_test_app_and_user(db_engine)
    res = _delete(client, auth, "wrong password", "000000")
    assert res.status_code == 403
    assert res.json()["detail"] == "re-authentication required"
    assert _counts(db_engine, user_id)["keys"] == 1


@pytest.mark.db
def test_delete_account_with_wrong_password_and_a_valid_code_does_not_consume_the_code(
    db_engine: Engine, master_key: str
) -> None:
    """A wrong password must never burn an otherwise-valid code -- the SAME code still
    works once the correct password is given afterwards."""
    import pyotp

    client, auth, secret, user_id = _erasure_test_app_and_user(db_engine)
    code = pyotp.TOTP(secret).now()
    wrong = _delete(client, auth, "wrong password", code)
    assert wrong.status_code == 403
    assert _counts(db_engine, user_id)["keys"] == 1

    right = _delete(client, auth, "correct horse battery", code)
    assert right.status_code == 202, right.text
    assert _counts(db_engine, user_id)["keys"] == 0


@pytest.mark.db
def test_delete_account_repeated_wrong_password_with_a_valid_code_locks_out_code_unburnt(
    db_engine: Engine, master_key: str
) -> None:
    """RED on the previous fix round: a wrong password with a STILL-VALID code never
    incremented the MFA lockout at all (only a wrong code did), so an attacker holding one
    valid code could brute-force the password indefinitely with no account-level lockout --
    the code is never consumed on a failure either way, so it never ran out. Fixed: every
    failed attempt counts toward the SAME lockout, whichever proof was wrong; proves the
    account locks out at the usual threshold AND the code still works once unlocked."""
    import pyotp

    from rag_app import mfa as mfa_service

    client, auth, secret, user_id = _erasure_test_app_and_user(db_engine)
    code = pyotp.TOTP(secret).now()
    for _ in range(mfa_service.MFA_LOCKOUT_THRESHOLD + 1):
        attempt = _delete(client, auth, "wrong password", code)
        assert attempt.status_code == 403
    locked = _delete(client, auth, "wrong password", code)
    assert locked.status_code == 429
    with Session(db_engine) as session:
        assert mfa_service.mfa_locked_until(session, user_id) is not None
    assert _counts(db_engine, user_id)["keys"] == 1

    # Simulate the lock expiring (same technique as test_mfa_lockout.py's own reset-gap
    # test) -- the SAME code, never consumed by any of the failures above, still works.
    with db_engine.begin() as conn:
        conn.execute(
            text(
                "UPDATE mfa_lockouts SET locked_until = now() - interval '1 second'"
                " WHERE user_id = :u"
            ),
            {"u": user_id},
        )
    unlocked = _delete(client, auth, "correct horse battery", code)
    assert unlocked.status_code == 202, unlocked.text
    assert _counts(db_engine, user_id)["keys"] == 0


@pytest.mark.db
def test_delete_account_lockout_counts_mixed_failure_kinds_together(
    db_engine: Engine, master_key: str
) -> None:
    """One uniform counter: a mix of wrong-password and wrong-code attempts accumulates
    toward the SAME threshold, proving the lockout is not split per failure kind."""
    import pyotp

    from rag_app import mfa as mfa_service

    client, auth, secret, user_id = _erasure_test_app_and_user(db_engine)
    code = pyotp.TOTP(secret).now()
    kinds = [
        ("wrong password", code),  # wrong password, right code
        ("correct horse battery", "000000"),  # right password, wrong code
        ("wrong password", "000000"),  # both wrong
    ]
    failures = 0
    while failures <= mfa_service.MFA_LOCKOUT_THRESHOLD:
        password, attempt_code = kinds[failures % len(kinds)]
        res = _delete(client, auth, password, attempt_code)
        assert res.status_code == 403
        failures += 1
    locked = _delete(client, auth, "correct horse battery", code)
    assert locked.status_code == 429
    assert _counts(db_engine, user_id)["keys"] == 1


@pytest.mark.db
def test_delete_account_a_successful_attempt_clears_the_lockout_counter(
    db_engine: Engine, master_key: str
) -> None:
    """Documents the reset rule: a genuine success clears the SAME counter the failures
    above increment, the same rule every other MFA route already follows."""
    from rag_app import mfa as mfa_service

    client, auth, secret, user_id = _erasure_test_app_and_user(db_engine)
    for _ in range(mfa_service.MFA_LOCKOUT_THRESHOLD - 1):
        _delete(client, auth, "wrong password", "000000")
    with db_engine.connect() as conn:
        failed_count_before = conn.execute(
            text("SELECT failed_count FROM mfa_lockouts WHERE user_id = :u"), {"u": user_id}
        ).scalar_one()
    assert failed_count_before == mfa_service.MFA_LOCKOUT_THRESHOLD - 1

    import pyotp

    code = pyotp.TOTP(secret).now()
    res = _delete(client, auth, "correct horse battery", code)
    assert res.status_code == 202, res.text

    with db_engine.connect() as conn:
        failed_count = conn.execute(
            text("SELECT failed_count FROM mfa_lockouts WHERE user_id = :u"), {"u": user_id}
        ).scalar_one()
    assert failed_count == 0


@pytest.mark.db
def test_delete_account_lockout_is_shared_with_account_mfa_step_up_no_bypass_by_alternating(
    db_engine: Engine, master_key: str
) -> None:
    """The lockout this route uses is the SAME per-account counter `/account/mfa/step-up`
    uses -- documented, not an accident: an attacker cannot reset or dodge the budget by
    alternating between the two endpoints. Driving it to the threshold via `DELETE /account`
    also locks out `/account/mfa/step-up` for the SAME account."""
    from rag_app import mfa as mfa_service

    client, auth, _secret, user_id = _erasure_test_app_and_user(db_engine)
    for _ in range(mfa_service.MFA_LOCKOUT_THRESHOLD + 1):
        _delete(client, auth, "correct horse battery", "000000")
    with Session(db_engine) as session:
        assert mfa_service.mfa_locked_until(session, user_id) is not None

    step_up = client.post("/account/mfa/step-up", headers=auth, json={"code": "000000"})
    assert step_up.status_code == 429
    assert _counts(db_engine, user_id)["keys"] == 1


@pytest.mark.db
def test_delete_account_while_mfa_locked_returns_429_regardless_of_the_password(
    db_engine: Engine, master_key: str
) -> None:
    """RED on the old short-circuiting code: a correct password during an active MFA
    lockout returned 429 while a wrong password short-circuited to 403 -- a status-code
    oracle letting a stolen-cookie attacker binary-search the real password without ever
    needing a valid code. Fixed: both return the SAME 429 body -- the lock is checked FIRST
    and answered identically whatever the password is."""
    from rag_app import mfa as mfa_service

    client, auth, _secret, user_id = _erasure_test_app_and_user(db_engine)
    for _ in range(mfa_service.MFA_LOCKOUT_THRESHOLD + 1):
        _delete(client, auth, "correct horse battery", "000000")
    with Session(db_engine) as session:
        assert mfa_service.mfa_locked_until(session, user_id) is not None

    with_right_password = _delete(client, auth, "correct horse battery", "000000")
    with_wrong_password = _delete(client, auth, "definitely not the password", "000000")
    assert with_right_password.status_code == 429
    assert with_wrong_password.status_code == 429
    assert with_right_password.json() == with_wrong_password.json()
    assert _counts(db_engine, user_id)["keys"] == 1


@pytest.mark.db
def test_delete_account_always_runs_both_verifiers_regardless_of_which_proof_is_wrong(
    db_engine: Engine, master_key: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A wrong password must never skip the code check (or vice versa) -- a timing oracle
    even before any lockout. Wall-clock timing parity is too flaky
    to assert directly in CI, so this spies on both verifiers to prove the WORK is constant:
    both run on every attempt, whichever proof is wrong."""
    import pyotp

    from rag_app import mfa as mfa_module
    from rag_app.api import auth as auth_module

    client, auth, secret, user_id = _erasure_test_app_and_user(db_engine)
    password_calls: list[int] = []
    code_calls: list[int] = []
    real_verify_password = auth_module.verify_password
    real_verify_totp = mfa_module.verify_totp_code_with_step

    def spy_password(*a: object, **k: object) -> bool:
        password_calls.append(1)
        return real_verify_password(*a, **k)  # type: ignore[arg-type]

    def spy_totp(*a: object, **k: object) -> int | None:
        code_calls.append(1)
        return real_verify_totp(*a, **k)  # type: ignore[arg-type]

    monkeypatch.setattr(auth_module, "verify_password", spy_password)
    monkeypatch.setattr(mfa_module, "verify_totp_code_with_step", spy_totp)

    _delete(client, auth, "wrong password", pyotp.TOTP(secret).now())
    assert len(password_calls) == 1 and len(code_calls) == 1

    _delete(client, auth, "correct horse battery", "000000")
    assert len(password_calls) == 2 and len(code_calls) == 2
    assert _counts(db_engine, user_id)["keys"] == 1


@pytest.mark.db
def test_delete_account_with_the_right_password_and_a_recovery_code_is_202(
    db_engine: Engine, master_key: str
) -> None:
    """The recovery-code path, never exercised by the TOTP-only happy-path test above."""
    from rag_app.db.models import MfaRecoveryCode
    from rag_app.mfa import hash_recovery_code

    client, auth, _secret, user_id = _erasure_test_app_and_user(db_engine)
    # mfa_recovery_codes.code_hash is UNIQUE across every account (not scoped per user) --
    # a fresh code per test, never a shared literal, avoids colliding with another test.
    code = f"{uuid.uuid4().hex[:4]}-{uuid.uuid4().hex[:4]}-{uuid.uuid4().hex[:4]}".upper()
    with Session(db_engine) as session:
        session.add(MfaRecoveryCode(user_id=user_id, code_hash=hash_recovery_code(code)))
        session.commit()
    res = _delete(client, auth, "correct horse battery", code)
    assert res.status_code == 202, res.text
    assert _counts(db_engine, user_id)["keys"] == 0


@pytest.mark.db
def test_delete_account_with_an_already_used_recovery_code_is_403_and_nothing_is_touched(
    db_engine: Engine, master_key: str
) -> None:
    from rag_app.db.models import MfaRecoveryCode
    from rag_app.mfa import hash_recovery_code

    client, auth, _secret, user_id = _erasure_test_app_and_user(db_engine)
    code = f"{uuid.uuid4().hex[:4]}-{uuid.uuid4().hex[:4]}-{uuid.uuid4().hex[:4]}".upper()
    with Session(db_engine) as session:
        session.add(
            MfaRecoveryCode(
                user_id=user_id, code_hash=hash_recovery_code(code), used_at=dt.datetime.now(dt.UTC)
            )
        )
        session.commit()
    res = _delete(client, auth, "correct horse battery", code)
    assert res.status_code == 403
    assert res.json()["detail"] == "re-authentication required"
    assert _counts(db_engine, user_id)["keys"] == 1


@pytest.mark.db
def test_delete_account_with_a_stale_out_of_window_totp_code_is_403(
    db_engine: Engine, master_key: str
) -> None:
    """ "Expired code" edge case: a code from well outside the +/-1 step tolerance
    (``verify_totp_code_with_step``'s own window) is rejected exactly like a wrong one --
    never a distinct signal (no oracle)."""
    import pyotp

    client, auth, secret, user_id = _erasure_test_app_and_user(db_engine)
    stale_time = dt.datetime.now(dt.UTC) - dt.timedelta(minutes=5)
    stale_code = pyotp.TOTP(secret).at(stale_time)
    res = _delete(client, auth, "correct horse battery", stale_code)
    assert res.status_code == 403
    assert res.json()["detail"] == "re-authentication required"
    assert _counts(db_engine, user_id)["keys"] == 1


@pytest.mark.db
def test_delete_account_with_a_replayed_totp_code_is_403_and_nothing_is_touched(
    db_engine: Engine, master_key: str
) -> None:
    """The SAME anti-replay claim as everywhere else (``claim_totp_step``) -- a code already
    claimed by an UNRELATED MFA action (here: directly, at the DB level, same precedent as
    ``test_mfa.py``'s own concurrency tests) cannot be claimed again by erasure."""
    import pyotp

    from rag_app.mfa import claim_totp_step, verify_totp_code_with_step

    client, auth, secret, user_id = _erasure_test_app_and_user(db_engine)
    code = pyotp.TOTP(secret).now()
    step = verify_totp_code_with_step(secret, code)
    assert step is not None
    with Session(db_engine) as session:
        assert claim_totp_step(session, user_id, step) is True
        session.commit()

    res = _delete(client, auth, "correct horse battery", code)
    assert res.status_code == 403
    assert res.json()["detail"] == "re-authentication required"
    assert _counts(db_engine, user_id)["keys"] == 1


@pytest.mark.db
def test_delete_account_with_repeated_wrong_codes_locks_out_like_any_other_mfa_check(
    db_engine: Engine, master_key: str
) -> None:
    """Rate limiting of attempts: the SAME per-account MFA lockout ``/auth/login/mfa`` and
    ``/account/mfa/step-up`` already enforce also counts a wrong erasure code -- the account
    is locked out of erasure guesses too, not just login, once the free-attempt budget
    (``MFA_LOCKOUT_THRESHOLD``) is spent."""
    from rag_app import mfa as mfa_service

    client, auth, _secret, user_id = _erasure_test_app_and_user(db_engine)
    # The lock engages once failed_count would exceed the threshold (mfa.py's own SQL:
    # `failed_count + 1 > threshold`) -- one MORE failure than the threshold itself.
    for _ in range(mfa_service.MFA_LOCKOUT_THRESHOLD + 1):
        attempt = _delete(client, auth, "correct horse battery", "000000")
        assert attempt.status_code == 403
    locked = _delete(client, auth, "correct horse battery", "000000")
    assert locked.status_code == 429
    assert "Retry-After" in locked.headers
    assert _counts(db_engine, user_id)["keys"] == 1


@pytest.mark.db
def test_delete_account_on_a_null_password_hash_account_is_403_never_500(
    db_engine: Engine, master_key: str
) -> None:
    """Defensive only -- a row with
    ``password_hash IS NULL`` (today: created by the set-password-link flow before the link
    is used, ``api/admin.py``'s invite path) cannot self-erase through this route either,
    the same as it cannot log in: the password check always fails (``user.password_hash is
    not None and ...``), even with a genuinely valid code. Proves the erasure route never
    turns that into an unhandled 500."""
    client, auth, secret, user_id = _erasure_test_app_and_user(db_engine)
    import pyotp

    with db_engine.begin() as conn:
        conn.execute(text("UPDATE users SET password_hash = NULL WHERE id = :u"), {"u": user_id})
    res = _delete(client, auth, "correct horse battery", pyotp.TOTP(secret).now())
    assert res.status_code == 403
    assert res.json()["detail"] == "re-authentication required"
    assert _counts(db_engine, user_id)["keys"] == 1


@pytest.mark.db
def test_concurrent_delete_account_calls_with_the_same_code_let_exactly_one_through(
    db_engine: Engine, master_key: str
) -> None:
    """Concurrent erasure requests (e.g. a doubled click -- the frontend's own `submitting`
    guard is client-side only): two simultaneous calls presenting the SAME one-time code must never
    both succeed -- ``claim_totp_step``'s atomic UPDATE (X10) lets exactly one through,
    whatever the database's scheduling, and the account ends up erased exactly once."""
    import threading

    import pyotp

    client, auth, secret, user_id = _erasure_test_app_and_user(db_engine)
    code = pyotp.TOTP(secret).now()
    barrier = threading.Barrier(2)
    results: list[int] = []
    lock = threading.Lock()

    def call() -> None:
        barrier.wait()
        res = _delete(client, auth, "correct horse battery", code)
        with lock:
            results.append(res.status_code)

    threads = [threading.Thread(target=call) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)

    assert sorted(results) == [202, 403]
    assert _counts(db_engine, user_id)["keys"] == 0  # erased exactly once, never twice


def _make_admin(engine: Engine) -> uuid.UUID:
    from rag_app.db.models import User
    from rag_app.security import hash_password

    with Session(engine) as session:
        user = User(
            email=f"admin-{uuid.uuid4().hex[:10]}@example.test",
            password_hash=hash_password("correct horse battery"),
            role="admin",
        )
        session.add(user)
        session.flush()
        session.commit()
        return user.id


def _retire_every_live_admin(engine: Engine) -> None:
    """Test-only clean slate for the last-admin-guard tests below -- same helper and same
    reasoning as ``backend/tests/security/test_admin_api.py``'s own copy: ``db_url`` is
    session-scoped (one physical database for the whole pytest run), so earlier tests have
    already created admin accounts that are still live. Marks them ``deleted_at`` only (NOT
    a real erasure: no email scrub, no session revoke) so "only remaining admin" is
    deterministic regardless of execution order."""
    from rag_app.db.models import User

    with Session(engine) as session:
        session.execute(
            update(User)
            .where(User.role == "admin", User.deleted_at.is_(None))
            .values(deleted_at=dt.datetime.now(dt.UTC))
        )
        session.commit()


@pytest.mark.db
def test_delete_account_409s_when_the_caller_is_the_only_remaining_admin(
    db_engine: Engine, master_key: str
) -> None:
    """Security review 2026-12-22 M2: self-service erasure (``DELETE /account``) used to let
    the last admin erase themselves with no recovery path left (only the offline
    ``rag_app.admin`` CLI). Same 409, same wording as
    ``rag_app.api.admin.admin_erase_user``'s own DEC-033 guard -- this fails on the old
    code (no guard existed in ``delete_account`` at all). Sends a valid re-auth body (M1's
    own password+code requirement, merged in after M2 was first written) -- the guard must
    still fire even when re-authentication itself succeeds."""
    import pyotp
    from fastapi.testclient import TestClient

    from conftest import cookie_auth_headers, ensure_mfa_enrolled
    from rag_app.api.app import create_app

    _retire_every_live_admin(db_engine)  # only THIS admin stays live
    admin_id = _make_admin(db_engine)
    auth = cookie_auth_headers(db_engine, admin_id)
    with Session(db_engine) as session:
        secret = ensure_mfa_enrolled(session, admin_id)
        session.commit()
    client = TestClient(create_app())

    response = _delete(client, auth, "correct horse battery", pyotp.TOTP(secret).now())
    assert response.status_code == 409, response.text
    assert "only remaining admin" in response.json()["detail"]

    with db_engine.connect() as conn:
        deleted_at = conn.execute(
            text("SELECT deleted_at FROM users WHERE id = :u"), {"u": admin_id}
        ).scalar_one()
    assert deleted_at is None  # nothing changed
    assert client.get("/auth/me", headers=auth).status_code == 200  # still a live session


@pytest.mark.db
def test_delete_account_allows_an_admin_to_self_erase_while_another_admin_remains(
    db_engine: Engine, master_key: str
) -> None:
    """The guard only ever counts how many LIVE admin rows are left (DEC-033's own rule,
    shared via ``rag_app.switches.store.guard_last_live_admin``) -- self-erase stays allowed
    whenever at least one OTHER admin remains. Sends a valid re-auth body (M1)."""
    import pyotp
    from fastapi.testclient import TestClient

    from conftest import cookie_auth_headers, ensure_mfa_enrolled
    from rag_app.api.app import create_app

    _other_admin = _make_admin(db_engine)  # keeps at least one admin alive after this erase
    admin_id = _make_admin(db_engine)
    auth = cookie_auth_headers(db_engine, admin_id)
    with Session(db_engine) as session:
        secret = ensure_mfa_enrolled(session, admin_id)
        session.commit()
    client = TestClient(create_app())

    response = _delete(client, auth, "correct horse battery", pyotp.TOTP(secret).now())
    assert response.status_code == 202, response.text

    with db_engine.connect() as conn:
        deleted_at = conn.execute(
            text("SELECT deleted_at FROM users WHERE id = :u"), {"u": admin_id}
        ).scalar_one()
    assert deleted_at is not None


@pytest.mark.db
def test_a_lock_timeout_in_the_last_admin_guard_is_a_retryable_503(
    db_engine: Engine, master_key: str
) -> None:
    """DA-sec-last-admin-3: the guard's ``FOR UPDATE`` runs inside the same DEC-035
    503 + Retry-After handling as ``request_erasure`` (it used to sit before that ``try`` --
    a lock timeout there was a 500 on the old code). Sends a valid re-auth body (M1)."""
    import pyotp
    from fastapi.testclient import TestClient

    from conftest import cookie_auth_headers, ensure_mfa_enrolled
    from rag_app.api.app import create_app

    bystander_admin = _make_admin(db_engine)
    admin_id = _make_admin(db_engine)
    auth = cookie_auth_headers(db_engine, admin_id)
    with Session(db_engine) as session:
        secret = ensure_mfa_enrolled(session, admin_id)
        session.commit()
    client = TestClient(create_app(), raise_server_exceptions=False)
    with db_engine.connect() as holder:
        holder.begin()
        holder.execute(text("SELECT 1 FROM users WHERE id = :u FOR UPDATE"), {"u": bystander_admin})
        busy = _delete(client, auth, "correct horse battery", pyotp.TOTP(secret).now())
        holder.rollback()
    assert busy.status_code == 503, busy.text
    assert busy.headers["Retry-After"] == str(erasure.ERASURE_RETRY_AFTER_SECONDS)
    with db_engine.connect() as conn:
        deleted_at = conn.execute(
            text("SELECT deleted_at FROM users WHERE id = :u"), {"u": admin_id}
        ).scalar_one()
    assert deleted_at is None  # nothing changed


@pytest.mark.db
def test_an_erased_accounts_email_can_re_register_immediately(
    db_engine: Engine, master_key: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """T12.4.4 (D-ER): the scrubbed email is free at once -- register, erase, then register
    the SAME address again right away. A genuinely NEW account is created, not just the same
    generic response masking the old (scrubbed) one.

    T15.9.1: the dev/test-only escape hatch lets this test reach ``/auth/register`` at all
    (closed signup, AUTH_MODE, would otherwise 403 before either call does anything)."""
    monkeypatch.setenv("AUTH_ALLOW_OPEN_SIGNUP", "true")
    from fastapi.testclient import TestClient

    from rag_app.api.app import create_app

    client = TestClient(create_app())
    email = f"reregister-{uuid.uuid4().hex[:10]}@example.test"
    creds = {"email": email, "password": "correct horse battery staple " + uuid.uuid4().hex[:6]}

    first = client.post("/auth/register", json=creds)
    assert first.status_code == 202
    with db_engine.connect() as conn:
        first_id = conn.execute(
            text("SELECT id FROM users WHERE email = :e"), {"e": email}
        ).scalar_one()

    with Session(db_engine) as session:
        assert erasure.request_erasure(session, first_id) is True

    second = client.post("/auth/register", json=creds)
    assert second.status_code == 202
    with db_engine.connect() as conn:
        second_id = conn.execute(
            text("SELECT id FROM users WHERE email = :e"), {"e": email}
        ).scalar_one()
    assert second_id != first_id  # a genuinely new row, not the scrubbed old one


@pytest.mark.db
def test_verify_ignores_an_erased_account(db_engine: Engine, master_key: str) -> None:
    """DA-G1-5: a verification link of an erased account (its token row lives until the
    purge) is refused and changes nothing."""
    from fastapi.testclient import TestClient

    from rag_app.api.app import create_app
    from rag_app.db.models import EmailVerificationToken
    from rag_app.security import generate_verification_token, hash_token

    user_id, _ = _make_user(db_engine, conversations=0, token=False)
    raw = generate_verification_token()
    with Session(db_engine) as session:
        session.add(
            EmailVerificationToken(
                user_id=user_id,
                token_hash=hash_token(raw),
                expires_at=dt.datetime.now(dt.UTC) + dt.timedelta(hours=1),
            )
        )
        session.commit()
    _request(db_engine, user_id)
    client = TestClient(create_app())
    res = client.post("/auth/verify", json={"token": raw})  # T12.4.5: POST, not a GET query param
    # T12.4.6 DA re-check: the atomic consume (X10, _consume_email_verification_token) checks
    # the live-account subquery IN THE SAME statement as used_at/expires_at -- an erased
    # account's still-unused, unexpired token now gets the SAME "invalid or expired token"
    # message as a genuinely bad one (never the old, more specific "invalid token"), which if
    # anything discloses LESS (a caller can no longer distinguish "erased" from "expired").
    assert res.status_code == 400 and res.json()["detail"] == "invalid or expired token"
    with db_engine.connect() as conn:
        verified, used = conn.execute(
            text(
                "SELECT u.email_verified, t.used_at FROM users u"
                " JOIN email_verification_tokens t ON t.user_id = u.id WHERE u.id = :u"
            ),
            {"u": user_id},
        ).one()
    assert verified is False and used is None  # no state change on the erased account


@pytest.mark.db
def test_erasure_scrubs_the_audit_target_for_the_erased_users_email(
    db_engine: Engine, master_key: str
) -> None:
    """DA-15-C-fix2-1: ``audit_events.target`` stores ``lockout.lockout_key(secret, email)``
    for ``login_failure``/``lockout`` rows (``auth.py``'s ``login()``) -- a keyed pseudonym of
    the email, just like ``login_lockouts.email_hmac``, which the request path already
    deletes while the email is still known. Erasure must do the SAME for this column: the
    erased user's own rows lose their ``target`` (pseudonymised, row KEPT -- never deleted,
    same convention as every other ``audit_events``/``admin_actions`` purge step), but an
    UNRELATED user's own rows, created in the same window, are untouched. Fails on the
    pre-fix code (``_short_step`` only ever nulled ``user_id``, never ``target``)."""
    from rag_app import audit
    from rag_app.lockout import lockout_key

    secret = get_settings().lockout_hmac_secret
    user_id, email = _make_user(db_engine, conversations=0, messages=0, token=False)
    other_id, other_email = _make_user(db_engine, conversations=0, messages=0, token=False)
    target = lockout_key(secret, email)
    other_target = lockout_key(secret, other_email)
    with Session(db_engine) as session:
        audit.record_event(
            session,
            audit.EVENT_LOGIN_FAILURE,
            user_id=user_id,
            target=target,
            result="invalid_credentials",
        )
        audit.record_event(session, audit.EVENT_LOCKOUT, target=target, result="blocked")
        audit.record_event(
            session,
            audit.EVENT_LOGIN_FAILURE,
            user_id=other_id,
            target=other_target,
            result="invalid_credentials",
        )
        session.commit()
    with db_engine.connect() as conn:
        lockout_id = conn.execute(
            text("SELECT id FROM audit_events WHERE event_type = 'lockout' AND target = :t"),
            {"t": target},
        ).scalar_one()

    with Session(db_engine) as session:
        assert erasure.request_erasure(session, user_id)

    with db_engine.connect() as conn:
        # Anchored by `user_id` (a fresh uuid for this test), never a blind `target IS NULL`
        # scan -- the harness database is shared (session-scoped) across every `db` test in
        # this run, so a loose filter could pick up an unrelated row.
        login_failure_target, login_failure_user = conn.execute(
            text(
                "SELECT target, user_id FROM audit_events"
                " WHERE event_type = 'login_failure' AND user_id = :u"
            ),
            {"u": user_id},
        ).one()
        lockout_target = conn.execute(
            text("SELECT target FROM audit_events WHERE id = :i"), {"i": lockout_id}
        ).scalar_one()
        other_row = conn.execute(
            text(
                "SELECT target, user_id FROM audit_events"
                " WHERE event_type = 'login_failure' AND user_id = :u"
            ),
            {"u": other_id},
        ).one()
    # The erased user's login_failure row: target scrubbed; user_id NOT yet nulled (that is
    # the audit_events PURGE_STEPS entry's own job, run later, batched, by the purger).
    assert login_failure_target is None and login_failure_user == user_id
    assert lockout_target is None  # the lockout row never had a user_id at all
    # The unrelated user's row, from the same window: completely untouched.
    assert tuple(other_row) == (other_target, other_id)


# --- T11.2b.4: the batched purger as secrag_purger ---------------------------------------


@pytest.mark.db
def test_the_purger_removes_everything_leaf_first_in_batches(
    db_engine: Engine, purger_engine: Engine, master_key: str
) -> None:
    from rag_app.purger import Purger

    user_id, _ = _make_user(db_engine, conversations=3, messages=25)
    other_id, _ = _make_user(db_engine, conversations=1, messages=3)
    request_id = _request(db_engine, user_id)
    seen: list[str] = []
    result = Purger(
        purger_engine, batch_size=10, sleep=_no_sleep, after_batch=lambda s, n: seen.append(s)
    ).run(only=request_id)
    assert result.ok and result.done == 1
    assert result.rows == {
        "messages": 75,
        "conversations": 3,
        "email_verification_tokens": 1,
        "password_reset_tokens": 0,
        "sessions": 0,
        "mfa_recovery_codes": 0,
        "user_mfa": 0,
        # T15.11.1 (0016): this user never had an MFA lockout row.
        "mfa_lockouts": 0,
        "admin_actions": 0,
        # T15.14.1 (0018, block 15-switches-be): same shape as admin_actions above -- this
        # user never set an emergency switch as an admin, so no `switches.admin_user_id` row
        # references them either.
        "switches": 0,
        # T15.9.4 (0013, block 15-G2): this user never created any invites as an admin.
        "signup_invites": 0,
        # T15.3.5 (0010): two new leaf-first steps, same "always an entry, even 0" shape
        # as every other step above. audit_events is 1, not 0: rag_app.erasure.request_erasure
        # (called by the `_request` helper below, via `_short_step`) itself emits ONE
        # `erasure_requested` audit event for this user BEFORE the purger ever runs -- the
        # purger's own job is to pseudonymise (null user_id on) exactly that one row.
        # daily_token_budget stays 0 -- this user never had a per-day token-budget row.
        "audit_events": 1,
        # T15.15.1 (0021, block 15-reqpanel-be): same "always an entry, even 0" shape --
        # this user never has a request_log row in this fixture.
        "request_log": 0,
        "daily_token_budget": 0,
        # T15.19.1 (0020, block dsar-export): this user never requested an export.
        "data_exports": 0,
        # T17.3b.6 (0023, block docgen-bucket, dormant/X13): this user never made a document
        # request, so no doc_token_buckets row exists for them either.
        "doc_token_buckets": 0,
        # T17.2.1 (0027, block 17-D1, dormant/X13): this user never enqueued a job.
        "jobs": 0,
        # T21.1.1/T21.1.3 (0024, block 21-B): ``_make_user`` creates this account AFTER the
        # migration's own one-off backfill already ran, so it has no department row at all
        # (never auto-backfilled after the fact) and no four-eyes request either.
        "user_departments": 0,
        "department_grants_pending": 0,
        "users": 1,
    }
    assert result.batches >= 8 + 1 + 1 + 1 and result.max_transaction_seconds < 2
    order = [s for i, s in enumerate(seen) if i == 0 or seen[i - 1] != s]
    assert order == [
        "messages",
        "conversations",
        "email_verification_tokens",
        "password_reset_tokens",
        "sessions",
        "mfa_recovery_codes",
        "user_mfa",
        "mfa_lockouts",
        "admin_actions",
        "switches",
        "signup_invites",
        "audit_events",
        "request_log",
        "daily_token_budget",
        "data_exports",
        "doc_token_buckets",
        "jobs",
        "user_departments",
        "department_grants_pending",
        "users",
    ]
    gone = _counts(db_engine, user_id)
    assert gone["users"] == gone["conversations"] == gone["messages"] == gone["tokens"] == 0
    assert gone["tombstone"] == "done"
    with db_engine.connect() as conn:
        progress, completed = conn.execute(
            text("SELECT progress, completed_at FROM deletion_requests WHERE id = :i"),
            {"i": request_id},
        ).one()
        run = conn.execute(
            text(
                "SELECT finished_at IS NOT NULL, requests_processed, errors FROM purger_runs"
                " ORDER BY started_at DESC LIMIT 1"
            )
        ).one()
    # T15.3.5: audit_events joins here too (1, same as email_verification_tokens -- the
    # erasure_requested event the request itself emitted); daily_token_budget stays absent
    # (0 rows, same as password_reset_tokens/sessions/etc. above -- progress only records a
    # step once it actually deleted something).
    assert progress == {"messages": 75, "conversations": 3, "email_verification_tokens": 1,
                        "audit_events": 1, "users": 1}  # fmt: skip
    assert completed is not None and tuple(run) == (True, 1, 0)
    other = _counts(db_engine, other_id)  # another account is untouched
    assert other["users"] == 1 and other["messages"] == 3 and other["keys"] == 1


@pytest.mark.db
def test_an_alerts_processing_failure_does_not_abort_the_purge_run(
    db_engine: Engine,
    purger_engine: Engine,
    master_key: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DA-15-H-alerts-2/4: ``process_pending_alerts`` can raise something other than
    ``SQLAlchemyError`` (a malformed header used to be a real example, DA-15-H-alerts-2) --
    ``Purger._run_locked``'s alerts call site now catches ``Exception`` generically (same
    discipline as the ``export.publish`` block right below it), so a bug in the e-mail layer
    never aborts the rest of the hourly purge run: the erasure deletion still completes, and
    the run is still recorded in ``purger_runs`` with ``finished_at`` set."""
    from rag_app.purger import Purger

    user_id, _ = _make_user(db_engine, conversations=1, messages=1)
    request_id = _request(db_engine, user_id)

    def _boom(engine: Engine, **kwargs: object) -> int:
        raise ValueError("forced failure (DA-15-H-alerts-2/4)")

    monkeypatch.setattr("rag_app.alerts.process_pending_alerts", _boom)

    result = Purger(purger_engine, sleep=_no_sleep).run(only=request_id)

    assert result.done == 1  # the actual erasure request still completed, despite the alert bug
    assert result.errors == 1
    assert not result.ok
    assert result.last_error is not None and "security alert" in result.last_error

    with db_engine.connect() as conn:
        finished = conn.execute(
            text(
                "SELECT finished_at IS NOT NULL FROM purger_runs"
                " ORDER BY started_at DESC LIMIT 1"
            )
        ).scalar_one()
    assert finished is True


@pytest.mark.db
def test_the_purger_removes_the_conversation_summary_too(
    db_engine: Engine, purger_engine: Engine, master_key: str
) -> None:
    """T14.2.4 (block 14-C1): ``summary_encrypted`` needs no PURGE_STEP of its own (0009's
    own docstring) -- the existing "conversations" step DELETEs the whole row. Explicit,
    focused proof (the generic count-based assertion above already implies this, but this
    names the actual column): a conversation WITH a non-null summary is, after the purger
    runs, gone entirely -- not just its messages."""
    from rag_app.crypto import encrypt, generate_user_key
    from rag_app.purger import Purger

    user_id, _ = _make_user(db_engine, conversations=1, messages=1)
    with db_engine.begin() as conn:
        conv_id = conn.execute(
            text("SELECT id FROM conversations WHERE user_id = :u"), {"u": user_id}
        ).scalar_one()
        conn.execute(
            text("UPDATE conversations SET summary_encrypted = :s WHERE id = :c"),
            {"s": encrypt(generate_user_key(), '{"topics": ["sqli"]}'), "c": conv_id},
        )
    request_id = _request(db_engine, user_id)

    result = Purger(purger_engine, batch_size=10, sleep=_no_sleep).run(only=request_id)

    assert result.ok and result.done == 1
    with db_engine.connect() as conn:
        remaining = conn.execute(
            text("SELECT count(*) FROM conversations WHERE id = :c"), {"c": conv_id}
        ).scalar_one()
    assert remaining == 0


@pytest.mark.db
def test_the_summary_is_undecryptable_once_the_account_key_is_destroyed(
    db_engine: Engine, master_key: str
) -> None:
    """T14.2.8 (block 14-C2): the "undecryptable" half of "purged/undecryptable" --
    distinct from ``test_the_purger_removes_the_conversation_summary_too`` above (which
    proves the row is PURGED) and from the generic ``keys == 0`` count in
    ``test_delete_account_is_a_short_step_then_202_and_the_session_dies`` (which proves the
    key is gone for the WHOLE account, not this column specifically). Here: encrypt a
    summary with the account's REAL per-user key (round-trips BEFORE erasure, sanity check),
    run the request path's SHORT step (key deletion -- before the purger ever physically
    removes the row), then prove the ciphertext that is still sitting in the row cannot be
    recovered any more -- crypto-shredding, not merely a pending delete."""
    from rag_app.crypto import decrypt, encrypt, generate_user_key, wrap_key
    from rag_app.db.models import Conversation, User, UserKey
    from rag_app.security import hash_password

    email = f"erasure-summary-{uuid.uuid4().hex[:10]}@example.test"
    data_key = generate_user_key()
    plaintext = (
        '{"topics": ["sqli"], "entities": [], "owasp_version": "2021", "open_questions": []}'
    )
    summary_blob = encrypt(data_key, plaintext)
    with Session(db_engine) as session:
        user = User(email=email, password_hash=hash_password("correct horse battery"))
        session.add(user)
        session.flush()
        session.add(UserKey(user_id=user.id, wrapped_key=wrap_key(data_key)))
        conv = Conversation(user_id=user.id, summary_encrypted=summary_blob)
        session.add(conv)
        session.commit()
        user_id = user.id
        conv_id = conv.id

    # Sanity: the summary round-trips with the real key BEFORE erasure.
    assert decrypt(data_key, summary_blob) == plaintext

    with Session(db_engine) as session:
        assert erasure.request_erasure(session, user_id)

    # The wrapped key row is gone -- nothing in the system can unwrap/retrieve `data_key`
    # any more (it was never stored anywhere outside that now-deleted row).
    with db_engine.connect() as conn:
        remaining_keys, stored_blob = conn.execute(
            text(
                "SELECT (SELECT count(*) FROM user_keys WHERE user_id = :u),"
                " (SELECT summary_encrypted FROM conversations WHERE id = :c)"
            ),
            {"u": user_id, "c": conv_id},
        ).one()
    assert remaining_keys == 0
    # The ciphertext itself is untouched (still there until the purger's own DELETE runs --
    # proven separately above) but is now permanently opaque: a key nobody still holds
    # (modelled here by a freshly generated, unrelated key -- the same thing a backup
    # restore or an attacker would be left with) cannot decrypt it.
    assert stored_blob == summary_blob
    forged_key = generate_user_key()
    with pytest.raises(Exception):  # noqa: B017 - cryptography.fernet.InvalidToken
        decrypt(forged_key, stored_blob)


@pytest.mark.db
def test_the_purger_deletes_a_live_session_row(
    db_engine: Engine, purger_engine: Engine, master_key: str
) -> None:
    """DEBT-031 / DA-12aB-1: the ``sessions`` purge step is a backstop registered by analogy
    with ``messages``/``conversations`` (T12.1.1) but never exercised against a real row --
    every existing purger test's tombstone already has 0 live sessions, because the
    request-path's own revoke-all (``erasure._short_step``) always runs first. Here a session
    is inserted directly AFTER the erasure request, bypassing that revoke-all (simulating one
    created on another "device" in the gap before the purger gets to it), so this is the
    first test where ``secrag_purger``'s own ``DELETE`` grant on ``sessions`` is what has to
    do the work."""
    from rag_app import sessions as session_service
    from rag_app.db.models import User
    from rag_app.purger import Purger

    user_id, _ = _make_user(db_engine, conversations=0, messages=0, token=False)
    request_id = _request(db_engine, user_id)  # revoke-all runs here; no session exists yet

    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        session_service.create_session(session, user)
        session.commit()

    with db_engine.connect() as conn:
        before = conn.execute(
            text("SELECT count(*) FROM sessions WHERE user_id = :u"), {"u": user_id}
        ).scalar_one()
    assert before == 1

    result = Purger(purger_engine, batch_size=10, sleep=_no_sleep).run(only=request_id)
    assert result.ok and result.done == 1
    assert result.rows.get("sessions") == 1

    with db_engine.connect() as conn:
        after = conn.execute(
            text("SELECT count(*) FROM sessions WHERE user_id = :u"), {"u": user_id}
        ).scalar_one()
    assert after == 0


class _Killed(Exception):
    pass


@pytest.mark.db
def test_a_killed_run_is_completed_by_the_next_one(
    db_engine: Engine, purger_engine: Engine, master_key: str
) -> None:
    from rag_app.purger import Purger

    user_id, _ = _make_user(db_engine, conversations=2, messages=30)
    request_id = _request(db_engine, user_id)
    batches = 0

    def kill_after_two(_step: str, _n: int) -> None:
        nonlocal batches
        batches += 1
        if batches == 2:
            raise _Killed

    with pytest.raises(_Killed):
        Purger(purger_engine, batch_size=10, sleep=_no_sleep, after_batch=kill_after_two).run(
            only=request_id
        )
    half = _counts(db_engine, user_id)
    assert half["tombstone"] == "running" and half["messages"] == 40  # 2 batches of 10 done
    result = Purger(purger_engine, batch_size=10, sleep=_no_sleep).run(only=request_id)
    assert result.done == 1 and _counts(db_engine, user_id)["users"] == 0
    with db_engine.connect() as conn:
        attempts, progress = conn.execute(
            text("SELECT attempts, progress FROM deletion_requests WHERE id = :i"),
            {"i": request_id},
        ).one()
    assert attempts == 2 and progress["messages"] == 60


@pytest.mark.db
def test_runs_never_overlap(db_engine: Engine, purger_engine: Engine, master_key: str) -> None:
    from rag_app.purger import ADVISORY_LOCK_KEY, Purger

    user_id, _ = _make_user(db_engine, conversations=1, messages=2)
    request_id = _request(db_engine, user_id)
    with purger_engine.connect() as other_run:
        assert other_run.execute(
            text("SELECT pg_try_advisory_lock(:k)"), {"k": ADVISORY_LOCK_KEY}
        ).scalar()
        result = Purger(purger_engine, sleep=_no_sleep).run(only=request_id)
        assert result.skipped and "skipped" in result.summary()
        assert _counts(db_engine, user_id)["tombstone"] == "pending"
        other_run.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": ADVISORY_LOCK_KEY})
    assert Purger(purger_engine, sleep=_no_sleep).run(only=request_id).done == 1


@pytest.mark.db
def test_locked_rows_back_off_then_fail_and_retry_later(
    db_engine: Engine, purger_engine: Engine, master_key: str
) -> None:
    from rag_app.purger import BACKOFF_CAP_SECONDS, MAX_RETRIES, Purger

    user_id, _ = _make_user(db_engine, conversations=1, messages=3)
    request_id = _request(db_engine, user_id)
    sleeps: list[float] = []
    with db_engine.connect() as holder:
        holder.begin()  # a transaction holds one of the user's messages
        holder.execute(
            text(
                "SELECT m.id FROM messages m JOIN conversations c ON c.id = m.conversation_id"
                " WHERE c.user_id = :u LIMIT 1 FOR UPDATE OF m"
            ),
            {"u": user_id},
        )
        result = Purger(purger_engine, sleep=sleeps.append).run(only=request_id)
        holder.rollback()
    assert result.failed == 1 and not result.ok
    assert len(sleeps) == MAX_RETRIES and sleeps == sorted(sleeps)  # growing back-off
    assert max(sleeps) <= BACKOFF_CAP_SECONDS and min(sleeps) > 0  # never a tight loop
    state = _counts(db_engine, user_id)
    assert state["tombstone"] == "failed" and state["messages"] == 1  # the others went
    with db_engine.connect() as conn:
        last_error = conn.execute(
            text("SELECT last_error FROM deletion_requests WHERE id = :i"), {"i": request_id}
        ).scalar()
    assert last_error == "messages: rows locked by another transaction"
    assert Purger(purger_engine, sleep=_no_sleep).run(only=request_id).done == 1  # retried


@pytest.mark.db
def test_the_purger_never_removes_an_account_that_is_not_marked_deleted(
    db_engine: Engine, purger_engine: Engine, master_key: str
) -> None:
    from rag_app import metrics
    from rag_app.db.models import DeletionRequest
    from rag_app.purger import Purger

    user_id, _ = _make_user(db_engine, conversations=1, messages=2)
    with Session(db_engine) as session:
        tombstone = DeletionRequest(user_id=user_id, status="pending")
        session.add(tombstone)
        session.commit()
        request_id = tombstone.id
    before = metrics.ERASURE_FAILURES_TOTAL._value.get()
    try:
        result = Purger(purger_engine, sleep=_no_sleep).run(only=request_id)
        assert result.failed == 1
        state = _counts(db_engine, user_id)
        assert state["users"] == 1 and state["keys"] == 1 and state["messages"] == 2
        assert state["tombstone"] == "failed"
        # T13.0.6 (D-ER): every "failed" mark increments the counter, this call site included
        # (``Purger._mark``).
        assert metrics.ERASURE_FAILURES_TOTAL._value.get() == before + 1
    finally:
        with db_engine.begin() as conn:  # the shared harness DB: leave no open tombstone
            conn.execute(text("DELETE FROM deletion_requests WHERE id = :i"), {"i": request_id})


@pytest.mark.db
def test_the_export_is_written_every_run_and_old_done_entries_are_left_out(
    db_engine: Engine, purger_engine: Engine, master_key: str, tmp_path: Path
) -> None:
    from rag_app.db.models import DeletionRequest
    from rag_app.purger import LocalExport, Purger
    from rag_app.retention import TOMBSTONE_EXPORT_DONE_DAYS
    from rag_app.tombstones import read_exports

    now = dt.datetime.now(dt.UTC)
    old_done, recent_done = uuid.uuid4(), uuid.uuid4()
    with Session(db_engine) as session:
        for uid, days in ((old_done, TOMBSTONE_EXPORT_DONE_DAYS + 1), (recent_done, 3)):
            when = now - dt.timedelta(days=days)
            session.add(
                DeletionRequest(user_id=uid, status="done", requested_at=when, completed_at=when)
            )
        session.commit()
    user_id, _ = _make_user(db_engine, conversations=1, messages=1)
    request_id = _request(db_engine, user_id)
    exports = tmp_path / "exports"
    exports.mkdir(mode=0o700)
    stale = exports / f"tombstones-{now - dt.timedelta(days=40):%Y%m%dT%H%M%SZ}.jsonl"
    stale.write_text("")
    result = Purger(purger_engine, sleep=_no_sleep, export=LocalExport(exports)).run(
        only=request_id
    )
    assert result.ok and result.export and stale.name in result.pruned
    found, files = read_exports(exports)
    assert files == 1 and user_id in found and recent_done in found and old_done not in found


@pytest.mark.db
def test_the_blob_export_uploads_and_prunes(
    db_engine: Engine, purger_engine: Engine, master_key: str
) -> None:
    from rag_app.purger import BlobExport, Purger
    from test_backups import _MemoryContainer

    client = _MemoryContainer()
    now = dt.datetime.now(dt.UTC)
    old = f"tombstones/tombstones-{now - dt.timedelta(days=31):%Y%m%dT%H%M%SZ}.jsonl"
    client.blobs[old] = (b"", now)
    user_id, _ = _make_user(db_engine, conversations=1, messages=1)
    request_id = _request(db_engine, user_id)
    result = Purger(purger_engine, sleep=_no_sleep, export=BlobExport(client)).run(only=request_id)
    assert result.ok and result.pruned == [old]
    names = [n for n in client.blobs if n.startswith("tombstones/")]
    assert len(names) == 1 and str(user_id).encode() in client.blobs[names[0]][0]
    client.blobs["tombstones/tombstones-20990101T000000Z.jsonl"] = (b"", now)  # DA-F2-1
    time.sleep(1.1)  # a new export name (one per second; an existing blob is never overwritten)
    again = Purger(purger_engine, sleep=_no_sleep, export=BlobExport(client)).run(only=request_id)
    assert again.problems and not again.ok and again.pruned == []


@pytest.mark.db
def test_the_cli_prints_counts_only(
    db_engine: Engine,
    db_url: URL,
    master_key: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from rag_app.purger import main

    # T15.3.7/15-C2: main() (the real standalone CLI, run_one_in_background too) builds its
    # OWN engine from ambient DATABASE_URL -- correct in production (the purger Job/compose
    # service sets its own secrag_purger-scoped DATABASE_URL), but this in-process call
    # otherwise inherits the APP's own secrag_app DATABASE_URL (no access to purger_runs).
    # Pin it to the harness OWNER for just this CLI simulation, same "test setup/teardown
    # legitimately needs owner rights" rule as db_engine itself.
    monkeypatch.setenv("DATABASE_URL", db_url.render_as_string(hide_password=False))
    user_id, _ = _make_user(db_engine, conversations=1, messages=2)
    request_id = _request(db_engine, user_id)
    assert main(["purge-now", str(request_id), "--export-dir", str(tmp_path / "e")]) == 0
    out = capsys.readouterr().out
    assert "1 done" in out and "messages 2" in out
    assert not UUID_RE.search(out.replace(str(tmp_path), "")) and "@" not in out


def _age(engine: Engine, request_id: uuid.UUID, hours: float) -> None:
    with engine.begin() as conn:
        conn.execute(
            text(
                "UPDATE deletion_requests SET requested_at = now() - make_interval(hours => :h)"
                " WHERE id = :i"
            ),
            {"h": hours, "i": request_id},
        )


@pytest.mark.db
def test_an_overdue_erasure_is_a_warning_and_exit_1(
    db_engine: Engine,
    db_url: URL,
    purger_engine: Engine,
    master_key: str,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DA-G1-1: a tombstone still open more than PURGE_DEADLINE_HOURS after the request
    (the 202 promise) fails the run visibly — also a run that could not do the work (time
    limit) and a run skipped because another one holds the lock."""
    from rag_app.purger import ADVISORY_LOCK_KEY, Purger, main

    # T15.3.7/15-C2: see test_the_cli_prints_counts_only's own comment -- main() below
    # needs the harness OWNER's DATABASE_URL, not the app's own secrag_app one.
    monkeypatch.setenv("DATABASE_URL", db_url.render_as_string(hide_password=False))
    user_id, _ = _make_user(db_engine, conversations=1, messages=2)
    request_id = _request(db_engine, user_id)
    try:
        fresh = Purger(purger_engine, sleep=_no_sleep, max_seconds=0).run()
        assert fresh.overdue == 0 and fresh.open_left and fresh.ok  # < 24 h: not overdue
        _age(db_engine, request_id, erasure.PURGE_DEADLINE_HOURS + 1)
        late = Purger(purger_engine, sleep=_no_sleep, max_seconds=0).run()
        assert late.overdue == 1 and not late.ok
        assert main(["purge", "--no-export", "--max-seconds", "0"]) == 1
        err = capsys.readouterr().err
        assert "purger: WARNING: 1 erasure(s) overdue" in err
        assert not UUID_RE.search(err)
        with purger_engine.connect() as other_run:
            other_run.execute(text("SELECT pg_advisory_lock(:k)"), {"k": ADVISORY_LOCK_KEY})
            other_run.commit()
            skipped = Purger(purger_engine, sleep=_no_sleep).run()
            other_run.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": ADVISORY_LOCK_KEY})
            other_run.commit()
        assert skipped.skipped and skipped.overdue == 1 and not skipped.ok
        assert "1 overdue" in skipped.summary()
    finally:
        done = Purger(purger_engine, sleep=_no_sleep).run(only=request_id)
    assert done.done == 1 and done.overdue == 0 and done.ok  # purged: no longer overdue


@pytest.mark.db
def test_until_done_fails_while_an_erasure_is_still_open(
    db_engine: Engine,
    db_url: URL,
    purger_engine: Engine,
    master_key: str,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DA-G1-8: ``--until-done`` (restore.sh) exits 1 when the run stops at its time limit
    with work left; without it the same run is not an error (the next hourly run resumes)."""
    from rag_app.purger import Purger, main

    # T15.3.7/15-C2: see test_the_cli_prints_counts_only's own comment -- main() below
    # needs the harness OWNER's DATABASE_URL, not the app's own secrag_app one.
    monkeypatch.setenv("DATABASE_URL", db_url.render_as_string(hide_password=False))
    user_id, _ = _make_user(db_engine, conversations=1, messages=2)
    request_id = _request(db_engine, user_id)
    try:
        assert Purger(purger_engine, sleep=_no_sleep, max_seconds=0).run().ok
        stopped = Purger(purger_engine, sleep=_no_sleep, max_seconds=0, until_done=True).run()
        assert stopped.open_left and stopped.unfinished and not stopped.ok
        rc = main(["purge", "--no-export", "--max-seconds", "0", "--until-done"])
        assert rc == 1 and "still open after this run" in capsys.readouterr().err
        assert _counts(db_engine, user_id)["tombstone"] == "pending"
    finally:
        Purger(purger_engine, sleep=_no_sleep).run(only=request_id)
    assert _counts(db_engine, user_id)["users"] == 0


# --- T11.2b.5: purge_orphaned / replay_deletions enqueue ---------------------------------


@pytest.mark.db
def test_purge_orphaned_enqueues_instead_of_bulk_deleting(
    db_engine: Engine, purger_engine: Engine, master_key: str
) -> None:
    from rag_app.purger import Purger

    user_id, _ = _make_user(db_engine, conversations=1, messages=4)
    with db_engine.begin() as conn:  # a key lost outside the app
        conn.execute(text("DELETE FROM user_keys WHERE user_id = :u"), {"u": user_id})
    with Session(db_engine) as session:
        assert erasure.purge_orphaned(session) >= 1
        assert erasure.purge_orphaned(session) == 0  # already queued: left alone
    queued = _counts(db_engine, user_id)
    assert queued["users"] == 1 and queued["messages"] == 4 and queued["tombstone"] == "pending"
    request_id = queued["request_id"]
    assert isinstance(request_id, uuid.UUID)
    assert Purger(purger_engine, sleep=_no_sleep).run(only=request_id).done == 1
    assert _counts(db_engine, user_id)["users"] == 0


@pytest.mark.db
def test_replay_deletions_re_applies_the_short_step_and_re_queues(
    db_engine: Engine, master_key: str
) -> None:
    from rag_app.db.models import DeletionRequest

    user_id, _ = _make_user(db_engine, conversations=1, messages=2)
    with Session(db_engine) as session:  # a restored DB: old `done` tombstone, account back
        session.add(DeletionRequest(user_id=user_id, status="done", completed_at=func.now()))
        session.commit()
        assert erasure.replay_deletions(session) >= 1
    state = _counts(db_engine, user_id)
    assert state["keys"] == 0 and state["tombstone"] == "pending" and state["messages"] == 2
    with db_engine.connect() as conn:
        assert (
            conn.execute(
                select(func.count())
                .select_from(text("users"))
                .where(text("id = :u AND email IS NULL AND deleted_at IS NOT NULL")),
                {"u": user_id},
            ).scalar()
            == 1
        )
