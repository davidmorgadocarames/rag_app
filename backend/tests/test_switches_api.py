"""``/admin/switches`` (T15.14.1, block 15-switches-be): admin + step-up (MFA) gated,
audited, with optional auto-expiry -- the HTTP surface on top of ``rag_app.switches.store``
(unit-tested directly in ``test_switches_store.py``). Same test-harness conventions as
``backend/tests/security/test_admin_api.py`` (``_admin_headers``' own docstring there: a
session's ``mfa_verified_at`` is set DIRECTLY, no TOTP round trip)."""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, text, update
from sqlalchemy.orm import Session

from rag_app.admin import create_admin
from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.config import get_settings
from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, csrf_token
from rag_app.db.models import AdminAction, User
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.erasure import ERASURE_RETRY_AFTER_SECONDS
from rag_app.risk import SignupTracker
from rag_app.sessions import SESSION_COOKIE_NAME, create_session, set_mfa_verified
from rag_app.switches.store import is_user_suspended

pytestmark = [pytest.mark.db, pytest.mark.security]

BASE_URL = "https://testserver"


@pytest.fixture(autouse=True)
def _master_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())


def _client() -> TestClient:
    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def _admin_headers(db_engine: Engine, *, stepped_up: bool) -> dict[str, str]:
    """T15.24.1: ``ensure_mfa_enrolled`` is unconditional (the login-MFA gate refuses every
    route for an unenrolled account regardless of ``stepped_up``); ``stepped_up=False``
    stamps ``mfa_verified_at`` in the PAST (decayed) rather than never, so this session
    still satisfies the login gate and the 403 these tests expect keeps coming from the
    admin step-up check (``require_permission_and_mfa``), not the broader login gate."""
    from conftest import ensure_mfa_enrolled

    creds_email = f"switches-admin-{uuid.uuid4().hex[:10]}@example.test"
    with Session(db_engine) as session:
        user = create_admin(session, creds_email, "correct horse battery staple 9")
        raw = create_session(session, user)
        ensure_mfa_enrolled(session, user.id)
        if stepped_up:
            set_mfa_verified(session, raw)
        else:
            set_mfa_verified(session, raw, now=dt.datetime.now(dt.UTC) - dt.timedelta(minutes=20))
        session.commit()
    csrf = csrf_token(get_settings().csrf_secret, raw)
    return {
        "Cookie": f"{SESSION_COOKIE_NAME}={raw}; {CSRF_COOKIE_NAME}={csrf}",
        CSRF_HEADER_NAME: csrf,
    }


def test_admin_switches_list_requires_mfa_step_up(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=False)
    response = client.get("/admin/switches", headers=headers)
    assert response.status_code == 403


def test_admin_switches_list_returns_categories_and_empty_list(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    response = client.get("/admin/switches", headers=headers)
    assert response.status_code == 200, response.text
    body = response.json()
    assert set(body["categories"]) == {
        "chat",
        "agent_tools",
        "accounts",
        "email",
        "models",
        "general",
        "rollout",
    }
    assert body["switches"] == []
    assert "stack-health-endpoint" in body["rollout_eligible_feature_ids"]
    assert "rag-answer-cache" not in body["rollout_eligible_feature_ids"]  # dormant today


def test_admin_switches_set_requires_csrf(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    no_csrf = {"Cookie": headers["Cookie"]}
    response = client.post(
        "/admin/switches",
        headers=no_csrf,
        json={"switch_id": "chat:pause_all", "category": "chat", "mode": "on"},
    )
    assert response.status_code == 403


def test_admin_switches_set_requires_mfa_step_up(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=False)
    response = client.post(
        "/admin/switches",
        headers=headers,
        json={"switch_id": "chat:pause_all", "category": "chat", "mode": "on"},
    )
    assert response.status_code == 403


def test_admin_switches_set_then_list_round_trips_and_is_audited(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    response = client.post(
        "/admin/switches",
        headers=headers,
        json={
            "switch_id": "chat:pause_all",
            "category": "chat",
            "mode": "on",
            "reason": "incident drill",
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["switch"]["mode"] == "on"
    assert body["switch"]["reason"] == "incident drill"

    listed = client.get("/admin/switches", headers=headers).json()
    assert [s["switch_id"] for s in listed["switches"]] == ["chat:pause_all"]

    with Session(db_engine) as session:
        # Narrowed by target (same pattern as `..._clear_removes_it_and_is_audited` below):
        # this file's own `db_url` is session-scoped, and another file's own switch_set audit
        # row for a DIFFERENT switch_id could otherwise be the first one this unfiltered query
        # finds, whenever that file's tests ran earlier in the same session.
        action = session.scalar(
            select(AdminAction).where(
                AdminAction.action == "switch_set", AdminAction.target == "chat:pause_all"
            )
        )
        assert action is not None
        assert action.result == "on"

    # Fix round 1: this file's own `db_url` is session-scoped (one shared database for every
    # test in the run, conftest.py's own docstring) -- clean up the switch this test set so a
    # LATER test (`..._clear_404s_when_nothing_was_set`, which targets this exact switch_id
    # expecting it absent) is not accidentally left with something to clear.
    cleanup = client.delete("/admin/switches/chat:pause_all", headers=headers)
    assert cleanup.status_code == 200, cleanup.text


@pytest.mark.parametrize(
    ("switch_id", "category", "extra", "expected_enforced"),
    [
        # DA-15-switches-be-2-r1 (block 15-switches-wire): Chat/General are now wired for
        # real (rag_app.api.deps.require_chat_not_paused, rag_app.api.auth.get_current_user/
        # login) -- enforced: true, unlike the DA-15-switches-be-2 original which expected
        # false for both.
        ("chat:pause_all", "chat", {}, True),
        ("general:lockdown", "general", {}, True),
        # Already wired since 15-switches-be fix round 1 -- unchanged.
        ("accounts:freeze_creation", "accounts", {}, True),
        ("email:pause_sends", "email", {}, True),
        # Rollout is fully wired (rag_app.rollout/switches.store, used by GET /me/features).
        ("rollout:stack-health-endpoint", "rollout", {}, True),
        # DA-15-switches-be-2-r1: Agent tools / Models have no real target to gate yet (no
        # MCP/agent tool before Phase 17, no model catalogue before 15-model-be) -- the two
        # categories ADDED to NOT_YET_ENFORCED_PREFIXES by this block.
        ("agent_tools:tool:fake-tool", "agent_tools", {}, False),
        ("models:retire:fake-model", "models", {}, False),
        # DEBT-104 (block block-ip-enforce): `/admin/requests`' "block IP" action sets an
        # `accounts:block_ip:<ip_hmac>` switch through this same `set_switch` call, and the
        # request-path enforcement middleware (`rag_app.api.app`) now reads it for real on
        # every route -- removed from `NOT_YET_ENFORCED_PREFIXES`. Fails on the pre-fix code
        # (prefix still listed): the switch would read `enforced: false` even though a
        # blocked IP really is refused now (see `test_block_ip_enforce.py`).
        ("accounts:block_ip:deadbeef", "accounts", {}, True),
    ],
)
def test_admin_switches_set_reports_whether_the_switch_is_actually_enforced(
    db_engine: Engine,
    switch_id: str,
    category: str,
    extra: dict[str, object],
    expected_enforced: bool,
) -> None:
    """DA-15-switches-be-2 / DA-15-switches-be-2-r1 / DA-15-reqpanel-be-2: an admin setting a
    switch during a live incident gets ``enforced`` in the SAME response that confirms the
    write -- never a convincing "done" that implies an emergency action already took effect
    when nothing in the app actually reads that switch yet. One category at a time (own
    parametrize id), proving neither direction is hard-coded: a real, wired category (incl.
    ``accounts:block_ip:*`` since DEBT-104, block block-ip-enforce) reads ``true``, one with
    no real target yet (``agent_tools:``/``models:``) reads ``false``."""
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    response = client.post(
        "/admin/switches",
        headers=headers,
        json={"switch_id": switch_id, "category": category, "mode": "on", **extra},
    )
    assert response.status_code == 200, response.text
    assert response.json()["switch"]["enforced"] is expected_enforced

    listed = client.get("/admin/switches", headers=headers).json()
    by_id = {s["switch_id"]: s["enforced"] for s in listed["switches"]}
    assert by_id[switch_id] is expected_enforced

    # This file's own `db_url` is session-scoped (one shared database for every test in the
    # run) -- clean up so a later test/parametrize case is never left with something set.
    cleanup = client.delete(f"/admin/switches/{switch_id}", headers=headers)
    assert cleanup.status_code == 200, cleanup.text


def _retire_every_live_admin(engine: Engine) -> None:
    """Test-only clean slate (same pattern as
    ``backend/tests/security/test_admin_api.py``'s own helper of the same name, DEC-033):
    this file's ``db_url`` is session-scoped, so earlier tests in this run have already
    created several admin accounts that are still live -- marked ``deleted_at`` only (never
    a real erasure) so "only remaining active admin" below is deterministic regardless of
    execution order."""
    with Session(engine) as session:
        session.execute(
            update(User)
            .where(User.role == "admin", User.deleted_at.is_(None))
            .values(deleted_at=dt.datetime.now(dt.UTC))
        )
        session.commit()


def test_a_lock_timeout_in_the_last_admin_guard_is_a_retryable_503(db_engine: Engine) -> None:
    """DA-sec-last-admin-3: the shared guard's ``FOR UPDATE`` timing out is the DEC-035
    503 + Retry-After, not a 500 (old code: ``OperationalError`` escaped the route)."""
    client = TestClient(create_app(), base_url=BASE_URL, raise_server_exceptions=False)
    headers = _admin_headers(db_engine, stepped_up=True)
    with Session(db_engine) as session:
        target = create_admin(
            session,
            f"switches-busy-target-{uuid.uuid4().hex[:10]}@example.test",
            "correct horse battery staple 9",
        )
        bystander = create_admin(
            session,
            f"switches-busy-bystander-{uuid.uuid4().hex[:10]}@example.test",
            "correct horse battery staple 9",
        )
        target_id, bystander_id = target.id, bystander.id
        session.commit()
    with db_engine.connect() as holder:
        holder.begin()
        holder.execute(text("SELECT 1 FROM users WHERE id = :u FOR UPDATE"), {"u": bystander_id})
        busy = client.post(
            "/admin/switches",
            headers=headers,
            json={
                "switch_id": f"accounts:suspend_user:{target_id}",
                "category": "accounts",
                "mode": "on",
            },
        )
        holder.rollback()
    assert busy.status_code == 503, busy.text
    assert busy.headers["Retry-After"] == str(ERASURE_RETRY_AFTER_SECONDS)
    with Session(db_engine) as session:
        assert is_user_suspended(session, target_id) is False


def test_admin_switches_set_refuses_to_suspend_the_only_remaining_active_admin(
    db_engine: Engine,
) -> None:
    """T15.19.2 fix round 1 (DA finding 3): `accounts:suspend_user:<id>` is the exact same
    switch `rag_app.accounts.inactivity.run_inactivity_cycle` engages automatically, and that
    cycle already refuses to deactivate the only remaining active admin (P13-D8) -- this
    generic route had no equivalent guard. Two live admins, suspend one (allowed, a second
    active admin remains), then try to suspend the SECOND one too -- the only one left --
    and it must be refused (409), never silently leaving zero active admins. Fails against
    the pre-fix-round code (no 409, the switch would be set)."""
    _retire_every_live_admin(db_engine)
    client = _client()
    acting_email = f"switches-lastadmin-acting-{uuid.uuid4().hex[:10]}@example.test"
    with Session(db_engine) as session:
        acting_admin = create_admin(session, acting_email, "correct horse battery staple 9")
        acting_admin_id = acting_admin.id
        raw = create_session(session, acting_admin)
        from conftest import ensure_mfa_enrolled

        ensure_mfa_enrolled(session, acting_admin_id)
        set_mfa_verified(session, raw)
        other_admin = create_admin(
            session,
            f"switches-lastadmin-other-{uuid.uuid4().hex[:10]}@example.test",
            "correct horse battery staple 9",
        )
        other_admin_id = other_admin.id
        session.commit()
    csrf = csrf_token(get_settings().csrf_secret, raw)
    acting_headers = {
        "Cookie": f"{SESSION_COOKIE_NAME}={raw}; {CSRF_COOKIE_NAME}={csrf}",
        CSRF_HEADER_NAME: csrf,
    }

    first = client.post(
        "/admin/switches",
        headers=acting_headers,
        json={
            "switch_id": f"accounts:suspend_user:{other_admin_id}",
            "category": "accounts",
            "mode": "on",
        },
    )
    assert first.status_code == 200, first.text  # the acting admin is still active -> allowed

    second = client.post(
        "/admin/switches",
        headers=acting_headers,
        json={
            "switch_id": f"accounts:suspend_user:{acting_admin_id}",
            "category": "accounts",
            "mode": "on",
        },
    )
    assert second.status_code == 409, second.text
    assert "only remaining active admin" in second.text

    # Cleanup: this file's db_url is session-scoped (shared across tests).
    client.delete(f"/admin/switches/accounts:suspend_user:{other_admin_id}", headers=acting_headers)


def test_admin_switches_set_allows_suspending_an_admin_when_another_stays_active(
    db_engine: Engine,
) -> None:
    """Negative control for the guard above: suspending an admin is still allowed when at
    least one OTHER admin stays active -- the guard must not refuse every admin suspension,
    only the one that would leave zero active admins."""
    client = _client()
    acting_headers = _admin_headers(db_engine, stepped_up=True)
    with Session(db_engine) as session:
        target_admin = create_admin(
            session,
            f"switches-notlast-{uuid.uuid4().hex[:10]}@example.test",
            "correct horse battery staple 9",
        )
        target_id = target_admin.id
        session.commit()

    response = client.post(
        "/admin/switches",
        headers=acting_headers,
        json={
            "switch_id": f"accounts:suspend_user:{target_id}",
            "category": "accounts",
            "mode": "on",
        },
    )
    assert response.status_code == 200, response.text

    client.delete(f"/admin/switches/accounts:suspend_user:{target_id}", headers=acting_headers)


def test_admin_switches_set_rejects_an_invalid_body_with_400(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    response = client.post(
        "/admin/switches",
        headers=headers,
        json={"switch_id": "chat:pause_all", "category": "chat", "mode": "not-a-mode"},
    )
    assert response.status_code == 400


def test_admin_switches_set_rejects_rollout_for_a_dormant_feature_with_400(
    db_engine: Engine,
) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    response = client.post(
        "/admin/switches",
        headers=headers,
        json={
            "switch_id": "rollout:rag-answer-cache",
            "category": "rollout",
            "mode": "on",
        },
    )
    assert response.status_code == 400
    assert "launched" in response.text


def test_admin_switches_set_rejects_an_unknown_field_422(db_engine: Engine) -> None:
    """T12.3.6 (mass-assignment defence, ``StrictModel``): an unexpected field is a 422, not
    silently dropped."""
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    response = client.post(
        "/admin/switches",
        headers=headers,
        json={
            "switch_id": "chat:pause_all",
            "category": "chat",
            "mode": "on",
            "admin_user_id": "attacker-controlled",
        },
    )
    assert response.status_code == 422


def test_admin_switches_clear_404s_when_nothing_was_set(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    response = client.delete("/admin/switches/chat:pause_all", headers=headers)
    assert response.status_code == 404


def test_admin_switches_clear_removes_it_and_is_audited(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    client.post(
        "/admin/switches",
        headers=headers,
        json={"switch_id": "general:lockdown", "category": "general", "mode": "on"},
    )
    response = client.delete("/admin/switches/general:lockdown", headers=headers)
    assert response.status_code == 200, response.text

    listed = client.get("/admin/switches", headers=headers).json()
    assert listed["switches"] == []

    with Session(db_engine) as session:
        # Fix round 1: narrowed by `target` too -- this file's own `db_url` is
        # session-scoped (shared database for the whole run), and earlier tests' own
        # cleanup `DELETE`s (added in this same fix round) now also record `switch_clear`
        # actions, so "the first switch_clear ever" is no longer unique to this test.
        action = session.scalar(
            select(AdminAction).where(
                AdminAction.action == "switch_clear",
                AdminAction.target == "general:lockdown",
            )
        )
        assert action is not None


def test_admin_switches_set_with_expiry_in_the_past_reads_as_not_engaged(
    db_engine: Engine,
) -> None:
    """Optional auto-expiry (T15.14.1): the stored row is still THERE (the admin can see it
    in the list), but the store's own effective-state read treats it as cleared."""
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    client.post(
        "/admin/switches",
        headers=headers,
        json={
            "switch_id": "email:pause_sends",
            "category": "email",
            "mode": "on",
            "expires_at": "2000-01-01T00:00:00Z",
        },
    )
    with Session(db_engine) as session:
        from rag_app.switches.store import is_email_sending_paused

        assert is_email_sending_paused(session) is False
