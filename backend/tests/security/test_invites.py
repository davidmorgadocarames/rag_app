"""Signup invites: one-time, expiring links (T15.9.4, DEC-072 = D1).

Covers: only the token hash is stored; atomic single redeem (X10) incl. a concurrent
double-redeem race with real connections; revoke is atomic and cannot re-open a closed
invite; the daily new-account cap applies to invite redemptions; a failed user insert never
burns the invite (one transaction); ``POST /auth/register {invite}`` in ``invite`` mode
(T15.10.3/DEC-078: renamed from ``demo``) is the only other way in -- ``enterprise`` mode
refuses even with a valid token, every closed-signup
outcome gets the identical generic 403; admin endpoints (create/list/revoke) require
``admin:users`` + step-up + CSRF; the raw token/link never reaches a log, an audit row or a
metric label, and the list endpoint carries no token/hash; the age-based retention sweep;
redeeming an invite assigns the department the issuing admin chose at creation time, in the
same transaction as the new account."""

from __future__ import annotations

import datetime as dt
import threading
import uuid

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, text, update
from sqlalchemy.orm import Session

from rag_app import metrics
from rag_app.admin import create_admin
from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.db.models import AuditEvent, Department, SignupInvite, User, UserDepartment
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.invites import (
    INVITE_RETENTION_DAYS,
    create_invite,
    purge_expired_invites,
    redeem_invite,
    revoke_invite,
)
from rag_app.risk import SignupTracker

pytestmark = [pytest.mark.db, pytest.mark.security]

BASE_URL = "https://testserver"


@pytest.fixture()
def api_env(db_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Engine:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", "l" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")
    monkeypatch.setenv("AUTH_MODE", "invite")
    monkeypatch.delenv("AUTH_ALLOW_OPEN_SIGNUP", raising=False)  # closed by default, this file
    return db_engine


def _client() -> TestClient:
    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def _password() -> str:
    return "correct horse battery staple " + uuid.uuid4().hex[:6]


def _csrf_header(response) -> dict[str, str]:  # noqa: ANN001
    from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME

    token = response.cookies.get(CSRF_COOKIE_NAME)
    assert token
    return {CSRF_HEADER_NAME: token}


def _department_id(engine: Engine, code: str = "engineering") -> str:
    """``department_id`` is mandatory on ``POST /admin/users`` and ``POST /admin/invites``."""
    with Session(engine) as session:
        dept = session.scalar(select(Department).where(Department.code == code))
        assert dept is not None, f"seed department {code!r} missing"
        return str(dept.id)


def _department_uuid(session: Session, code: str = "engineering") -> uuid.UUID:
    """Same lookup as ``_department_id`` above, but for a caller that already has an open
    ``session`` and wants a real ``uuid.UUID`` to pass straight into ``create_invite``."""
    dept = session.scalar(select(Department).where(Department.code == code))
    assert dept is not None, f"seed department {code!r} missing"
    return dept.id


def _stepped_up_admin(db_engine: Engine, client: TestClient) -> tuple[dict[str, str], uuid.UUID]:
    email = f"admin-{uuid.uuid4().hex[:10]}@example.test"
    password = _password()
    with Session(db_engine) as session:
        admin_user = create_admin(session, email, password)
        admin_id = admin_user.id
    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    csrf = _csrf_header(login)
    enroll = client.post("/account/mfa/enroll", json={"current_password": password}, headers=csrf)
    secret = enroll.json()["secret"]
    client.post(
        "/account/mfa/confirm",
        json={"code": pyotp.TOTP(secret).now(), "current_password": password},
        headers=csrf,
    )
    totp = pyotp.TOTP(secret)
    next_code = totp.at(dt.datetime.now() + dt.timedelta(seconds=totp.interval))
    step_up = client.post("/account/mfa/step-up", json={"code": next_code}, headers=csrf)
    assert step_up.status_code == 200, step_up.text
    return _csrf_header(step_up), admin_id


# --- rag_app.invites unit-level (X10, no HTTP) -----------------------------------------------


def test_create_invite_stores_only_the_hash(api_env: Engine) -> None:
    with Session(api_env) as session:
        admin_user = create_admin(session, f"a-{uuid.uuid4().hex[:8]}@example.test", _password())
        admin_id = admin_user.id
        dept_id = _department_uuid(session)
        invite_id, raw_token, expires_at = create_invite(session, admin_id, department_id=dept_id)
        session.commit()
        row = session.get(SignupInvite, invite_id)
        assert row is not None
        assert row.token_hash != raw_token
        assert raw_token not in row.token_hash
        assert row.created_by == admin_id
        assert row.department_id == dept_id
        assert row.expires_at == expires_at


def test_redeem_invite_is_single_use(api_env: Engine) -> None:
    with Session(api_env) as session:
        admin_user = create_admin(session, f"a-{uuid.uuid4().hex[:8]}@example.test", _password())
        admin_id = admin_user.id
        dept_id = _department_uuid(session)
        _, raw_token, _ = create_invite(session, admin_id, department_id=dept_id)
        session.commit()

        claimed = redeem_invite(session, raw_token)
        session.commit()
        assert claimed is not None
        assert claimed[1] == dept_id

        second = redeem_invite(session, raw_token)
        session.commit()
        assert second is None


def test_redeem_invite_rejects_unknown_expired_and_revoked_tokens(api_env: Engine) -> None:
    with Session(api_env) as session:
        admin_user = create_admin(session, f"a-{uuid.uuid4().hex[:8]}@example.test", _password())
        admin_id = admin_user.id
        dept_id = _department_uuid(session)

        assert redeem_invite(session, "not-a-real-token") is None

        expired_id, expired_token, _ = create_invite(
            session, admin_id, department_id=dept_id, ttl_hours=1
        )
        session.execute(
            update(SignupInvite)
            .where(SignupInvite.id == expired_id)
            .values(expires_at=dt.datetime.now(dt.UTC) - dt.timedelta(seconds=1))
        )
        session.commit()
        assert redeem_invite(session, expired_token) is None

        invite_id, revoked_token, _ = create_invite(session, admin_id, department_id=dept_id)
        session.commit()
        assert revoke_invite(session, invite_id) is True
        session.commit()
        assert redeem_invite(session, revoked_token) is None


def test_revoke_invite_cannot_reopen_a_redeemed_or_already_revoked_invite(api_env: Engine) -> None:
    with Session(api_env) as session:
        admin_user = create_admin(session, f"a-{uuid.uuid4().hex[:8]}@example.test", _password())
        admin_id = admin_user.id
        dept_id = _department_uuid(session)

        invite_id, raw_token, _ = create_invite(session, admin_id, department_id=dept_id)
        session.commit()
        assert redeem_invite(session, raw_token) is not None
        session.commit()
        assert revoke_invite(session, invite_id) is False  # already redeemed

        invite_id2, _, _ = create_invite(session, admin_id, department_id=dept_id)
        session.commit()
        assert revoke_invite(session, invite_id2) is True
        session.commit()
        assert revoke_invite(session, invite_id2) is False  # already revoked

        assert revoke_invite(session, uuid.uuid4()) is False  # unknown id


def test_concurrent_redeem_of_the_same_invite_lets_exactly_one_through(api_env: Engine) -> None:
    """X10: ``redeem_invite`` is a SINGLE ``UPDATE ... WHERE redeemed_at IS NULL`` statement,
    so N threads racing to redeem the SAME token get exactly one success, whatever the
    scheduling -- same shape/precedent as
    ``test_mfa.py::test_concurrent_claims_of_the_same_recovery_code_let_exactly_one_through``.
    Real connections (one ``Session`` per thread, each committing). Uses ``api_env`` (not a
    bare ``db_engine``) -- ``create_admin``/``create_invite`` need a real ``DATA_MASTER_KEY``
    to wrap the new admin's data key, which only exists ambiently in a developer's own
    ``backend/.env``, never in CI (F51): a bare ``db_engine`` here passed locally and failed
    in CI with ``Fernet key must be 32 url-safe base64-encoded bytes``."""
    with Session(api_env) as session:
        admin_user = create_admin(session, f"a-{uuid.uuid4().hex[:8]}@example.test", _password())
        admin_id = admin_user.id
        _, raw_token, _ = create_invite(session, admin_id, department_id=_department_uuid(session))
        session.commit()

    thread_count = 8
    barrier = threading.Barrier(thread_count)
    results: list[tuple[uuid.UUID, uuid.UUID | None] | None] = []
    lock = threading.Lock()

    def claim() -> None:
        barrier.wait()
        with Session(api_env) as session:
            claimed = redeem_invite(session, raw_token)
            session.commit()
        with lock:
            results.append(claimed)

    threads = [threading.Thread(target=claim) for _ in range(thread_count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)

    successes = [r for r in results if r is not None]
    assert len(successes) == 1


def test_purge_expired_invites_removes_only_closed_old_rows(api_env: Engine) -> None:
    with Session(api_env) as session:
        admin_user = create_admin(session, f"a-{uuid.uuid4().hex[:8]}@example.test", _password())
        admin_id = admin_user.id
        dept_id = _department_uuid(session)

        # Closed long ago -> purged.
        old_redeemed_id, old_redeemed_token, _ = create_invite(
            session, admin_id, department_id=dept_id
        )
        session.commit()
        redeem_invite(session, old_redeemed_token)
        session.commit()
        session.execute(
            update(SignupInvite)
            .where(SignupInvite.id == old_redeemed_id)
            .values(redeemed_at=dt.datetime.now(dt.UTC) - dt.timedelta(days=60))
        )
        session.commit()

        # Still open (unexpired, unredeemed, unrevoked) -> kept, however old created_at is.
        open_id, _, _ = create_invite(session, admin_id, department_id=dept_id)
        session.commit()
        session.execute(
            update(SignupInvite)
            .where(SignupInvite.id == open_id)
            .values(created_at=dt.datetime.now(dt.UTC) - dt.timedelta(days=60))
        )
        session.commit()

        # Closed recently -> kept (within the retention window).
        recent_id, recent_token, _ = create_invite(session, admin_id, department_id=dept_id)
        session.commit()
        redeem_invite(session, recent_token)
        session.commit()

    deleted = purge_expired_invites(api_env, retention_days=INVITE_RETENTION_DAYS)
    assert deleted == 1

    with Session(api_env) as session:
        assert session.get(SignupInvite, old_redeemed_id) is None
        assert session.get(SignupInvite, open_id) is not None
        assert session.get(SignupInvite, recent_id) is not None


# --- /admin/invites (admin:users + step-up + CSRF) -------------------------------------------


def test_admin_create_invite_requires_step_up(api_env: Engine) -> None:
    client = _client()
    email, password = f"admin2-{uuid.uuid4().hex[:10]}@example.test", _password()
    with Session(api_env) as session:
        create_admin(session, email, password)
    login = client.post("/auth/login", json={"email": email, "password": password})
    csrf = _csrf_header(login)
    response = client.post("/admin/invites", json={}, headers=csrf)
    assert response.status_code == 403


def test_admin_create_invite_rejects_an_approval_gated_department(api_env: Engine) -> None:
    """A ``requires_approval`` department (``hr`` in this demo) can never be pre-granted
    through an invite link either -- same rule as ``POST /admin/users``. No invite row is
    persisted when this is rejected -- proven by counting rows, since ``db_engine`` is shared
    across tests in this module (other tests' own invites are already in the table)."""
    client = _client()
    csrf, _ = _stepped_up_admin(api_env, client)
    with Session(api_env) as session:
        before = session.scalar(text("SELECT count(*) FROM signup_invites"))
    rejected = client.post(
        "/admin/invites",
        json={"department_id": _department_id(api_env, "hr")},
        headers=csrf,
    )
    assert rejected.status_code == 400, rejected.text
    with Session(api_env) as session:
        after = session.scalar(text("SELECT count(*) FROM signup_invites"))
    assert after == before


def test_admin_create_invite_rejects_an_unknown_department(api_env: Engine) -> None:
    client = _client()
    csrf, _ = _stepped_up_admin(api_env, client)
    rejected = client.post(
        "/admin/invites", json={"department_id": str(uuid.uuid4())}, headers=csrf
    )
    assert rejected.status_code == 400, rejected.text


def test_admin_create_list_and_revoke_invite(api_env: Engine) -> None:
    client = _client()
    csrf, admin_id = _stepped_up_admin(api_env, client)

    created = client.post(
        "/admin/invites", json={"department_id": _department_id(api_env)}, headers=csrf
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert "register_link=" not in str(body)  # sanity: no stray literal key name
    assert "/register?invite=" in body["register_link"]
    invite_id = body["invite_id"]

    listing = client.get("/admin/invites", headers=csrf)
    assert listing.status_code == 200
    rows = listing.json()["invites"]
    assert any(row["id"] == invite_id for row in rows)
    for row in rows:
        assert "token" not in row and "hash" not in row and "token_hash" not in row
    first = next(row for row in rows if row["id"] == invite_id)
    assert first["status"] == "pending"
    # An admin can audit what an outstanding link grants without a second request.
    assert first["department_code"] == "engineering"
    assert first["department_name"]

    revoke = client.post(f"/admin/invites/{invite_id}/revoke", headers=csrf)
    assert revoke.status_code == 200, revoke.text

    second_revoke = client.post(f"/admin/invites/{invite_id}/revoke", headers=csrf)
    assert second_revoke.status_code == 409

    with Session(api_env) as session:
        # Scoped to THIS invite's own id -- db_engine is shared across tests in this module.
        rows_audit = session.scalars(
            select(AuditEvent).where(
                AuditEvent.event_type.in_(["invite_created", "invite_revoked"]),
                AuditEvent.target == invite_id,
            )
        ).all()
        assert {row.event_type for row in rows_audit} == {"invite_created", "invite_revoked"}
        for row in rows_audit:
            assert row.user_id == admin_id
            # No token/raw value anywhere in the audit target -- only the invite's own id.
            assert row.target == invite_id


def test_admin_create_invite_ttl_is_bounded(api_env: Engine) -> None:
    client = _client()
    csrf, _ = _stepped_up_admin(api_env, client)
    dept_id = _department_id(api_env)
    too_long = client.post(
        "/admin/invites",
        json={"department_id": dept_id, "ttl_hours": 24 * 7 + 1},
        headers=csrf,
    )
    assert too_long.status_code == 422
    too_short = client.post(
        "/admin/invites", json={"department_id": dept_id, "ttl_hours": 0}, headers=csrf
    )
    assert too_short.status_code == 422


# --- POST /auth/register {invite} (DEC-072 = D1) ---------------------------------------------


def test_register_with_a_valid_invite_succeeds_in_invite_mode_only(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _client()
    csrf, _ = _stepped_up_admin(api_env, client)
    dept_code = "software"
    created = client.post(
        "/admin/invites",
        json={"department_id": _department_id(api_env, dept_code)},
        headers=csrf,
    )
    link = created.json()["register_link"]
    raw_token = link.rsplit("invite=", 1)[1]

    email = f"invited-{uuid.uuid4().hex[:10]}@example.test"
    response = client.post(
        "/auth/register", json={"email": email, "password": _password(), "invite": raw_token}
    )
    assert response.status_code == 202, response.text
    with Session(api_env) as session:
        user = session.scalar(select(User).where(User.email == email))
        assert user is not None
        # RED on old code: before this block, redeeming an invite left no membership row at
        # all -- the new user now belongs to exactly the department the admin chose.
        memberships = session.scalars(
            select(Department.code)
            .join(UserDepartment, UserDepartment.department_id == Department.id)
            .where(UserDepartment.user_id == user.id)
        ).all()
        assert memberships == [dept_code]

    # The SAME token cannot be reused by a different registration.
    reuse = client.post(
        "/auth/register",
        json={
            "email": f"other-{uuid.uuid4().hex[:10]}@example.test",
            "password": _password(),
            "invite": raw_token,
        },
    )
    assert reuse.status_code == 403


def test_register_with_an_invite_redeemed_with_no_department_falls_back_to_the_placeholder(
    api_env: Engine,
) -> None:
    """A row a PREVIOUS image inserted mid-rolling-deploy (before it set this column) still
    has ``department_id IS NULL`` after the migration -- the backfill only ever touches rows
    that existed AT migration time. Redeeming such a row must not break the registration
    (the non-breaking choice): the new account falls back to the placeholder department,
    exactly like dev-only open signup, instead of a 403. Simulated here with a raw
    ``UPDATE`` the admin API itself can never produce (``create_invite`` always requires a
    department), standing in for the old image's own INSERT."""
    client = _client()
    csrf, admin_id = _stepped_up_admin(api_env, client)
    with Session(api_env) as session:
        dept_id = _department_uuid(session)
        invite_id, raw_token, _ = create_invite(session, admin_id, department_id=dept_id)
        session.commit()
        session.execute(
            text("UPDATE signup_invites SET department_id = NULL WHERE id = :id"),
            {"id": invite_id},
        )
        session.commit()

    email = f"rollout-{uuid.uuid4().hex[:10]}@example.test"
    response = client.post(
        "/auth/register", json={"email": email, "password": _password(), "invite": raw_token}
    )
    assert response.status_code == 202, response.text

    with Session(api_env) as session:
        user = session.scalar(select(User).where(User.email == email))
        assert user is not None
        memberships = session.scalars(
            select(Department.code)
            .join(UserDepartment, UserDepartment.department_id == Department.id)
            .where(UserDepartment.user_id == user.id)
        ).all()
        assert memberships == ["demo"]
        # The invite was still consumed (redeemed), never left usable again.
        row = session.get(SignupInvite, invite_id)
        assert row is not None
        assert row.redeemed_at is not None
        assert row.revoked_at is None


def test_register_with_a_valid_invite_still_refused_in_enterprise_mode(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _client()
    csrf, _ = _stepped_up_admin(api_env, client)
    created = client.post(
        "/admin/invites", json={"department_id": _department_id(api_env)}, headers=csrf
    )
    invite_id = created.json()["invite_id"]
    raw_token = created.json()["register_link"].rsplit("invite=", 1)[1]

    monkeypatch.setenv("AUTH_MODE", "enterprise")
    response = client.post(
        "/auth/register",
        json={
            "email": f"x-{uuid.uuid4().hex[:8]}@example.test",
            "password": _password(),
            "invite": raw_token,
        },
    )
    assert response.status_code == 403

    # The token is still unredeemed -- enterprise mode never even attempted it. Scoped to
    # THIS invite's own id (db_engine is shared across tests in this module).
    with Session(api_env) as session:
        row = session.get(SignupInvite, uuid.UUID(invite_id))
        assert row is not None and row.redeemed_at is None


@pytest.mark.parametrize("invite_body", [{}, {"invite": None}, {"invite": "bogus-token-value"}])
def test_register_refusal_is_the_same_generic_403_whatever_the_closed_reason(
    api_env: Engine, invite_body: dict[str, object]
) -> None:
    client = _client()
    body = {"email": f"x-{uuid.uuid4().hex[:8]}@example.test", "password": _password()}
    body.update(invite_body)
    response = client.post("/auth/register", json=body)
    assert response.status_code == 403
    assert response.json()["detail"] == "signup blocked by risk check"


def test_daily_new_account_cap_applies_to_invite_redemptions(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NEW_ACCOUNT_DAILY_CAP", "1")
    with Session(api_env) as session:
        session.execute(text("DELETE FROM new_accounts_daily"))
        session.commit()
    client = _client()
    csrf, _ = _stepped_up_admin(api_env, client)

    # The one slot is spent by an admin-created account first.
    first = client.post(
        "/admin/users",
        json={
            "email": f"cap1-{uuid.uuid4().hex[:8]}@example.test",
            "department_id": _department_id(api_env),
        },
        headers=csrf,
    )
    assert first.status_code == 201

    created = client.post(
        "/admin/invites", json={"department_id": _department_id(api_env)}, headers=csrf
    )
    raw_token = created.json()["register_link"].rsplit("invite=", 1)[1]
    before = metrics.SIGNUP_BLOCKED_TOTAL.labels(reason="new_account_cap")._value.get()
    response = client.post(
        "/auth/register",
        json={
            "email": f"cap2-{uuid.uuid4().hex[:8]}@example.test",
            "password": _password(),
            "invite": raw_token,
        },
    )
    assert response.status_code == 429
    after = metrics.SIGNUP_BLOCKED_TOTAL.labels(reason="new_account_cap")._value.get()
    assert after == before + 1

    # The invite was never burned by the cap refusal -- still redeemable once the cap frees up.
    with Session(api_env) as session:
        session.execute(text("DELETE FROM new_accounts_daily"))
        session.commit()
    retry = client.post(
        "/auth/register",
        json={
            "email": f"cap3-{uuid.uuid4().hex[:8]}@example.test",
            "password": _password(),
            "invite": raw_token,
        },
    )
    assert retry.status_code == 202, retry.text


def test_a_failed_user_insert_does_not_burn_the_invite(api_env: Engine) -> None:
    """Changes-since-plan item (d): the redeem and the user insert are ONE transaction -- a
    duplicate-email IntegrityError rolls back the redeem too, so the SAME invite still works
    for a genuinely new address afterwards."""
    client = _client()
    csrf, _ = _stepped_up_admin(api_env, client)
    existing_email = f"dup-{uuid.uuid4().hex[:10]}@example.test"
    with Session(api_env) as session:
        from rag_app.crypto import generate_user_key, wrap_key
        from rag_app.db.models import UserKey
        from rag_app.security import hash_password

        user = User(email=existing_email, password_hash=hash_password(_password()))
        session.add(user)
        session.flush()
        session.add(UserKey(user_id=user.id, wrapped_key=wrap_key(generate_user_key())))
        session.commit()

    created = client.post(
        "/admin/invites", json={"department_id": _department_id(api_env)}, headers=csrf
    )
    invite_id = created.json()["invite_id"]
    raw_token = created.json()["register_link"].rsplit("invite=", 1)[1]

    collide = client.post(
        "/auth/register",
        json={"email": existing_email, "password": _password(), "invite": raw_token},
    )
    # Enumeration-safe: the SAME generic 202 whatever happened server-side.
    assert collide.status_code == 202

    # Scoped to THIS invite's own id -- db_engine is shared across tests in this module.
    with Session(api_env) as session:
        row = session.get(SignupInvite, uuid.UUID(invite_id))
        assert row is not None and row.redeemed_at is None  # not burned

    retry = client.post(
        "/auth/register",
        json={
            "email": f"fresh-{uuid.uuid4().hex[:10]}@example.test",
            "password": _password(),
            "invite": raw_token,
        },
    )
    assert retry.status_code == 202, retry.text
    with Session(api_env) as session:
        row = session.get(SignupInvite, uuid.UUID(invite_id))
        assert row is not None and row.redeemed_at is not None  # burned by the real success


def test_disposable_email_refusal_with_a_valid_invite_does_not_burn_it(api_env: Engine) -> None:
    """DA-15-G2-1: the risk-check branch runs AFTER ``redeem_invite()`` on the SAME session.
    A disposable-email refusal must roll back that uncommitted redeem before
    ``release_new_account``'s own commit (which would otherwise also commit the pending
    redeem) -- otherwise a 403 nobody can act on permanently burns the admin's one-time
    link. Proven by redeeming the SAME raw token again afterwards for a clean signup."""
    client = _client()
    csrf, _ = _stepped_up_admin(api_env, client)
    created = client.post(
        "/admin/invites", json={"department_id": _department_id(api_env)}, headers=csrf
    )
    invite_id = created.json()["invite_id"]
    raw_token = created.json()["register_link"].rsplit("invite=", 1)[1]

    blocked = client.post(
        "/auth/register",
        json={
            "email": f"x-{uuid.uuid4().hex[:8]}@mailinator.com",
            "password": _password(),
            "invite": raw_token,
        },
    )
    assert blocked.status_code == 403

    with Session(api_env) as session:
        row = session.get(SignupInvite, uuid.UUID(invite_id))
        assert row is not None and row.redeemed_at is None  # not burned

    retry = client.post(
        "/auth/register",
        json={
            "email": f"fresh-{uuid.uuid4().hex[:10]}@example.test",
            "password": _password(),
            "invite": raw_token,
        },
    )
    assert retry.status_code == 202, retry.text
    with Session(api_env) as session:
        row = session.get(SignupInvite, uuid.UUID(invite_id))
        assert row is not None and row.redeemed_at is not None  # burned by the real success


def test_signup_velocity_refusal_with_a_valid_invite_does_not_burn_it(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same DA-15-G2-1 bug, the OTHER half of ``is_high_risk`` (velocity instead of a
    disposable domain) -- a separate code path reaching the exact same ``if invite_claimed``
    branch, so it needs its own proof the invite survives the refusal."""
    from rag_app.client_ip import CLIENT_IP_HEADER, sign_client_ip

    key = "k" * 36
    monkeypatch.setenv("CLIENT_IP_HMAC_KEYS", key)
    ip = "203.0.113.77"
    tracker = SignupTracker()
    for _ in range(5):
        tracker.record(ip)

    app = create_app()
    app.dependency_overrides[get_signup_tracker] = lambda: tracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    client = TestClient(app, base_url=BASE_URL)
    csrf, _ = _stepped_up_admin(api_env, client)
    created = client.post(
        "/admin/invites", json={"department_id": _department_id(api_env)}, headers=csrf
    )
    invite_id = created.json()["invite_id"]
    raw_token = created.json()["register_link"].rsplit("invite=", 1)[1]

    header = {CLIENT_IP_HEADER: sign_client_ip(key, ip, "POST", "/auth/register")}
    blocked = client.post(
        "/auth/register",
        json={
            "email": f"v-{uuid.uuid4().hex[:8]}@example.test",
            "password": _password(),
            "invite": raw_token,
        },
        headers=header,
    )
    assert blocked.status_code == 403

    with Session(api_env) as session:
        row = session.get(SignupInvite, uuid.UUID(invite_id))
        assert row is not None and row.redeemed_at is None  # not burned

    retry = client.post(
        "/auth/register",
        json={
            "email": f"fresh-{uuid.uuid4().hex[:10]}@example.test",
            "password": _password(),
            "invite": raw_token,
        },
    )
    assert retry.status_code == 202, retry.text
    with Session(api_env) as session:
        row = session.get(SignupInvite, uuid.UUID(invite_id))
        assert row is not None and row.redeemed_at is not None  # burned by the real success


def test_invite_redeemed_audit_row_has_no_token_and_is_keyed_by_the_new_account(
    api_env: Engine,
) -> None:
    client = _client()
    csrf, _ = _stepped_up_admin(api_env, client)
    created = client.post(
        "/admin/invites", json={"department_id": _department_id(api_env)}, headers=csrf
    )
    invite_id = created.json()["invite_id"]
    raw_token = created.json()["register_link"].rsplit("invite=", 1)[1]
    email = f"audit-{uuid.uuid4().hex[:10]}@example.test"
    response = client.post(
        "/auth/register", json={"email": email, "password": _password(), "invite": raw_token}
    )
    assert response.status_code == 202

    with Session(api_env) as session:
        user = session.scalar(select(User).where(User.email == email))
        assert user is not None
        # Scoped to THIS invite's own id -- db_engine is shared across tests in this module,
        # so an earlier test's own invite_redeemed row must not be picked up instead.
        row = session.scalar(
            select(AuditEvent).where(
                AuditEvent.event_type == "invite_redeemed", AuditEvent.target == invite_id
            )
        )
        assert row is not None
        assert row.user_id == user.id
        assert raw_token not in (row.target or "")
        assert email not in (row.target or "")
