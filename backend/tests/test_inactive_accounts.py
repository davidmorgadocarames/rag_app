"""``rag_app.accounts.inactivity`` (T15.19.2, block inactive-accounts) -- the literal
done-when: with a frozen clock, a user passes warn -> deactivate -> erase on the configured
days, an admin is never erased and the last active admin is never deactivated."""

from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Iterator

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

from rag_app.accounts.inactivity import (
    AUTO_DEACTIVATED_REASON_PREFIX,
    DEACTIVATION_KIND_INACTIVITY,
    SecuritySuspensionError,
    account_status,
    list_expiring_accounts,
    reactivate_account,
    run_inactivity_cycle,
    thresholds_for_role,
)
from rag_app.config import get_settings
from rag_app.db.models import User
from rag_app.devtools import e2e_seed_inactive_accounts
from rag_app.switches.store import accounts_suspend_user_id, is_user_suspended, set_switch

pytestmark = pytest.mark.db

NOW = dt.datetime(2026, 12, 14, 12, 0, 0, tzinfo=dt.UTC)


@pytest.fixture(autouse=True)
def _fixed_thresholds(monkeypatch: pytest.MonkeyPatch) -> None:
    """F51 discipline: never rely on the ambient `.env` -- every threshold is set here,
    explicitly, to the plan's own canonical numbers (DEC-092 C2+C3), regardless of what a
    local `.env`/CI env happens to carry."""
    monkeypatch.setenv("INACTIVE_USER_WARN_DAYS", "90")
    monkeypatch.setenv("INACTIVE_USER_DEACTIVATE_DAYS", "120")
    monkeypatch.setenv("INACTIVE_USER_ERASE_DAYS", "180")
    monkeypatch.setenv("INACTIVE_ADMIN_WARN_DAYS", "30")
    monkeypatch.setenv("INACTIVE_ADMIN_DEACTIVATE_DAYS", "45")


@pytest.fixture(autouse=True)
def _clean_after_every_test(db_engine: Engine) -> Iterator[None]:
    yield
    with db_engine.begin() as conn:
        conn.execute(text("DELETE FROM security_alerts"))
        conn.execute(text("DELETE FROM switches"))
        conn.execute(text("DELETE FROM deletion_requests"))
        conn.execute(text("DELETE FROM users"))


def _make_user(
    engine: Engine,
    *,
    role: str = "user",
    created_at: dt.datetime = NOW,
    last_login_at: dt.datetime | None = None,
    suspended: bool = False,
) -> uuid.UUID:
    user_id = uuid.uuid4()
    with Session(engine) as session:
        session.execute(
            text(
                "INSERT INTO users (id, email, password_hash, role, created_at, last_login_at)"
                " VALUES (:id, :email, 'x', :role, :created_at, :last_login_at)"
            ),
            {
                "id": user_id,
                "email": f"{user_id.hex}@example.test",
                "role": role,
                "created_at": created_at,
                "last_login_at": last_login_at,
            },
        )
        if suspended:
            set_switch(
                session,
                switch_id=accounts_suspend_user_id(user_id),
                category="accounts",
                mode="on",
                admin_user_id=None,
                # The exact shape the cycle's own deactivate step writes.
                reason=f"{AUTO_DEACTIVATED_REASON_PREFIX} inactive for 120 day(s)",
                deactivation_kind=DEACTIVATION_KIND_INACTIVITY,
            )
        session.commit()
    return user_id


def _incident_suspend_then_erase_admin(engine: Engine, user_id: uuid.UUID) -> None:
    """A human incident suspension whose acting admin is later erased: ``rag_app.erasure``
    nulls ``switches.admin_user_id`` (DA-sec-last-admin-1), the row then looks like a
    system one by that column alone."""
    acting_admin_id = _make_user(engine, role="admin", created_at=NOW)
    with Session(engine) as session:
        set_switch(
            session,
            switch_id=accounts_suspend_user_id(user_id),
            category="accounts",
            mode="on",
            admin_user_id=acting_admin_id,
            reason="incident response",
        )
        session.commit()
    with engine.begin() as conn:
        conn.execute(
            text("UPDATE switches SET admin_user_id = NULL WHERE admin_user_id = :a"),
            {"a": acting_admin_id},
        )


def _is_live(engine: Engine, user_id: uuid.UUID) -> bool:
    with engine.connect() as conn:
        return conn.execute(
            text("SELECT deleted_at IS NULL FROM users WHERE id = :uid"), {"uid": user_id}
        ).scalar_one()


def _pending_alert(engine: Engine, dedup_key: str) -> int:
    with engine.connect() as conn:
        return (
            conn.execute(
                text("SELECT pending_count FROM security_alerts WHERE dedup_key = :k"),
                {"k": dedup_key},
            ).scalar_one_or_none()
            or 0
        )


# --- the warn -> deactivate -> erase progression (users) -----------------------------------


def test_user_is_warned_at_90_days(db_engine: Engine) -> None:
    user_id = _make_user(db_engine, created_at=NOW - dt.timedelta(days=91))
    result = run_inactivity_cycle(db_engine, now=NOW)
    assert result.warned == 1
    with Session(db_engine) as session:
        assert is_user_suspended(session, user_id) is False
    assert _pending_alert(db_engine, f"inactive_warn:{user_id}") >= 1


def test_user_below_warn_threshold_is_untouched(db_engine: Engine) -> None:
    _make_user(db_engine, created_at=NOW - dt.timedelta(days=89))
    result = run_inactivity_cycle(db_engine, now=NOW)
    assert result.warned == 0
    assert result.deactivated == 0


def test_user_is_deactivated_at_120_days(db_engine: Engine) -> None:
    user_id = _make_user(db_engine, last_login_at=NOW - dt.timedelta(days=121))
    result = run_inactivity_cycle(db_engine, now=NOW)
    assert result.deactivated == 1
    with Session(db_engine) as session:
        assert is_user_suspended(session, user_id) is True


def test_user_is_erased_at_180_days(db_engine: Engine) -> None:
    user_id = _make_user(db_engine, last_login_at=NOW - dt.timedelta(days=181), suspended=True)
    result = run_inactivity_cycle(db_engine, now=NOW)
    assert result.erased == 1
    assert _is_live(db_engine, user_id) is False


def test_suspended_user_not_yet_past_erase_days_is_left_alone(db_engine: Engine) -> None:
    user_id = _make_user(db_engine, last_login_at=NOW - dt.timedelta(days=130), suspended=True)
    result = run_inactivity_cycle(db_engine, now=NOW)
    assert result.erased == 0
    assert result.deactivated == 0
    assert _is_live(db_engine, user_id) is True


def test_full_progression_with_a_frozen_clock_advancing(db_engine: Engine) -> None:
    """The literal done-when: one account passes warn -> deactivate -> erase as a frozen
    clock advances past each configured threshold."""
    created_at = NOW - dt.timedelta(days=200)
    user_id = _make_user(db_engine, created_at=created_at)

    warn_at = created_at + dt.timedelta(days=91)
    r1 = run_inactivity_cycle(db_engine, now=warn_at)
    assert r1.warned == 1 and r1.deactivated == 0 and r1.erased == 0

    deactivate_at = created_at + dt.timedelta(days=121)
    r2 = run_inactivity_cycle(db_engine, now=deactivate_at)
    assert r2.deactivated == 1 and r2.erased == 0
    with Session(db_engine) as session:
        assert is_user_suspended(session, user_id) is True

    erase_at = created_at + dt.timedelta(days=181)
    r3 = run_inactivity_cycle(db_engine, now=erase_at)
    assert r3.erased == 1
    assert _is_live(db_engine, user_id) is False


def test_warn_fires_once_then_is_silent_until_it_resets(db_engine: Engine) -> None:
    """Re-running the cycle every hour for the whole warn window must not re-warn every
    time (it would otherwise spam the alert recipient) -- see the module's own docstring."""
    created_at = NOW - dt.timedelta(days=200)
    _make_user(db_engine, created_at=created_at)
    first = run_inactivity_cycle(db_engine, now=created_at + dt.timedelta(days=91))
    second = run_inactivity_cycle(db_engine, now=created_at + dt.timedelta(days=92))
    assert first.warned == 1
    assert second.warned == 0  # already warned, still below deactivate -- silent


# --- admins: warn/deactivate, never auto-erased, never the last active admin ---------------


def test_admin_is_warned_at_30_and_deactivated_at_45(db_engine: Engine) -> None:
    other_admin = _make_user(db_engine, role="admin", created_at=NOW - dt.timedelta(days=1))
    target = _make_user(db_engine, role="admin", created_at=NOW - dt.timedelta(days=31))
    r1 = run_inactivity_cycle(db_engine, now=NOW)
    assert r1.admin_warned == 1
    with Session(db_engine) as session:
        assert is_user_suspended(session, target) is False

    later = NOW + dt.timedelta(days=20)  # target now ~51 days inactive, past 45
    r2 = run_inactivity_cycle(db_engine, now=later)
    assert r2.admin_deactivated == 1
    with Session(db_engine) as session:
        assert is_user_suspended(session, target) is True
        assert is_user_suspended(session, other_admin) is False


def test_admin_is_never_auto_erased(db_engine: Engine) -> None:
    _make_user(db_engine, role="admin", created_at=NOW - dt.timedelta(days=1))
    target = _make_user(
        db_engine, role="admin", last_login_at=NOW - dt.timedelta(days=400), suspended=True
    )
    result = run_inactivity_cycle(db_engine, now=NOW)
    assert result.erased == 0
    assert result.admin_deactivated == 0  # already suspended -- nothing left to do
    assert _is_live(db_engine, target) is True


def test_the_last_active_admin_is_never_deactivated(db_engine: Engine) -> None:
    only_admin = _make_user(db_engine, role="admin", last_login_at=NOW - dt.timedelta(days=46))
    result = run_inactivity_cycle(db_engine, now=NOW)
    assert result.skipped_last_admin == 1
    assert result.admin_deactivated == 0
    with Session(db_engine) as session:
        assert is_user_suspended(session, only_admin) is False


def test_the_second_to_last_active_admin_can_still_be_deactivated(db_engine: Engine) -> None:
    """Two active admins both past the threshold: the first deactivation must never leave
    zero active admins -- the second one is skipped (not both proceed)."""
    _make_user(db_engine, role="admin", last_login_at=NOW - dt.timedelta(days=46))
    _make_user(db_engine, role="admin", last_login_at=NOW - dt.timedelta(days=46))
    result = run_inactivity_cycle(db_engine, now=NOW)
    assert result.admin_deactivated == 1
    assert result.skipped_last_admin == 1


# --- configurable cycle (DEC-092 C2+C3: "all configurable per install") --------------------


def test_the_cycle_is_configurable_per_install(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("INACTIVE_USER_WARN_DAYS", "5")
    monkeypatch.setenv("INACTIVE_USER_DEACTIVATE_DAYS", "10")
    monkeypatch.setenv("INACTIVE_USER_ERASE_DAYS", "15")
    user_id = _make_user(db_engine, created_at=NOW - dt.timedelta(days=6))
    result = run_inactivity_cycle(db_engine, now=NOW)
    assert result.warned == 1
    with Session(db_engine) as session:
        assert is_user_suspended(session, user_id) is False  # below the new 10-day deactivate


def test_misconfigured_thresholds_refuse_at_settings_construction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("INACTIVE_USER_WARN_DAYS", "120")
    monkeypatch.setenv("INACTIVE_USER_DEACTIVATE_DAYS", "90")  # out of order
    with pytest.raises(ValueError, match="INACTIVE_USER_WARN_DAYS"):
        get_settings()


# --- pure helpers (account_status/thresholds_for_role) --------------------------------------


def test_account_status_is_deactivated_whenever_suspended_regardless_of_age() -> None:
    settings = get_settings()
    status, _age = account_status(
        role="user",
        reference_at=NOW,  # not inactive at all by age
        suspended=True,
        now=NOW,
        settings=settings,
    )
    assert status == "deactivated"


def test_thresholds_for_role_admin_has_no_erase_days() -> None:
    settings = get_settings()
    assert thresholds_for_role("admin", settings).erase_days is None
    assert thresholds_for_role("user", settings).erase_days == 180


# --- admin "expiring accounts" list + reactivate --------------------------------------------


def test_list_expiring_accounts_only_includes_warn_and_deactivated(db_engine: Engine) -> None:
    ok_user = _make_user(db_engine, created_at=NOW - dt.timedelta(days=1))
    warn_user = _make_user(db_engine, created_at=NOW - dt.timedelta(days=95))
    deactivated_user = _make_user(
        db_engine, last_login_at=NOW - dt.timedelta(days=125), suspended=True
    )
    with Session(db_engine) as session:
        accounts = list_expiring_accounts(session, now=NOW)
    ids = {a.id: a.status for a in accounts}
    assert ok_user not in ids
    assert ids[warn_user] == "warn"
    assert ids[deactivated_user] == "deactivated"


def test_reactivate_account_clears_the_suspend_switch(db_engine: Engine) -> None:
    user_id = _make_user(db_engine, last_login_at=NOW - dt.timedelta(days=125), suspended=True)
    with Session(db_engine) as session:
        assert reactivate_account(session, user_id) is True
        session.commit()
    with Session(db_engine) as session:
        assert is_user_suspended(session, user_id) is False


def test_reactivate_account_is_false_when_not_suspended(db_engine: Engine) -> None:
    user_id = _make_user(db_engine, created_at=NOW - dt.timedelta(days=1))
    with Session(db_engine) as session:
        assert reactivate_account(session, user_id) is False


def test_reactivate_account_refuses_a_human_admin_suspension(db_engine: Engine) -> None:
    """Security review 2026-12-22 L4: inactivity deactivation and an incident-response
    suspension (``/admin/switches``, ``/admin/requests/.../actions``) both write the exact
    same ``accounts:suspend_user:<id>`` switch -- a human admin action always carries a
    non-null ``admin_user_id`` (this module's own automatic cycle always writes ``None``, see
    ``_set_system_switch``). ``reactivate_account`` must refuse (raise), never silently lift
    the security suspension. Fails on the old code (the old ``reactivate_account`` cleared
    ANY suspend switch unconditionally)."""
    user_id = _make_user(db_engine, created_at=NOW - dt.timedelta(days=1))
    acting_admin_id = _make_user(db_engine, role="admin", created_at=NOW)
    with Session(db_engine) as session:
        set_switch(
            session,
            switch_id=accounts_suspend_user_id(user_id),
            category="accounts",
            mode="on",
            admin_user_id=acting_admin_id,
            reason="incident response",
        )
        session.commit()

    with Session(db_engine) as session:
        with pytest.raises(SecuritySuspensionError):
            reactivate_account(session, user_id)
        session.rollback()

    with Session(db_engine) as session:
        assert is_user_suspended(session, user_id) is True  # still suspended, not cleared


def test_reactivate_refuses_a_human_suspension_whose_admin_was_later_erased(
    db_engine: Engine,
) -> None:
    """DA-sec-last-admin-1: ``admin_user_id IS NULL`` alone is not the inactivity marker --
    erasing the acting admin nulls it. Fails on the old code (cleared the switch)."""
    user_id = _make_user(db_engine, created_at=NOW - dt.timedelta(days=1))
    _incident_suspend_then_erase_admin(db_engine, user_id)
    with Session(db_engine) as session:
        with pytest.raises(SecuritySuspensionError):
            reactivate_account(session, user_id)
        session.rollback()
    with Session(db_engine) as session:
        assert is_user_suspended(session, user_id) is True


def test_cycle_never_erases_an_incident_suspended_account(db_engine: Engine) -> None:
    """DA-sec-last-admin-2: past ``erase_days`` an incident suspension (human, even with its
    ``admin_user_id`` later nulled) is evidence and is never auto-erased. Fails on the old
    code (erased any suspended account past the threshold)."""
    user_id = _make_user(db_engine, last_login_at=NOW - dt.timedelta(days=181))
    _incident_suspend_then_erase_admin(db_engine, user_id)
    result = run_inactivity_cycle(db_engine, now=NOW)
    assert result.erased == 0
    assert _is_live(db_engine, user_id) is True
    with Session(db_engine) as session:
        assert is_user_suspended(session, user_id) is True


def test_list_expiring_accounts_omits_an_incident_suspended_account(db_engine: Engine) -> None:
    """DA-sec-last-admin-2: the inactive-accounts list never shows an incident suspension as
    an inactivity "deactivated" row. Fails on the old code (listed as "deactivated")."""
    user_id = _make_user(db_engine, last_login_at=NOW - dt.timedelta(days=125))
    _incident_suspend_then_erase_admin(db_engine, user_id)
    with Session(db_engine) as session:
        accounts = list_expiring_accounts(session, now=NOW)
    assert user_id not in {a.id for a in accounts}


def test_e2e_seed_deactivated_account_is_a_real_inactivity_suspension(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The devtools e2e seed fixture must write the SAME reason shape the real inactivity
    cycle writes, or ``is_inactivity_suspension`` wrongly treats the seeded "deactivated"
    row as a human incident suspension and ``list_expiring_accounts`` -- which the admin
    panel's own list endpoint calls -- omits it entirely. Fails on the old seed script (a
    free-text reason that does not start with ``AUTO_DEACTIVATED_REASON_PREFIX``): the row
    would be missing from the list and ``reactivate_account`` would raise
    ``SecuritySuspensionError`` instead of clearing it. The seed script creates real users
    through ``rag_app.admin.create_verified_user``, which wraps a per-user key with
    ``DATA_MASTER_KEY`` (``rag_app.crypto.wrap_key``) -- every other DB test file that
    creates a user this way sets a throwaway key itself (module-level ``_master_key``
    fixture or an explicit ``monkeypatch.setenv`` call); this file's other tests insert
    users with a raw SQL statement that bypasses crypto entirely, so this is the only test
    here that needs one. Without it, the test is not hermetic: it only passes where an
    ambient ``DATA_MASTER_KEY`` happens to be set (a local ``backend/.env``), and fails
    wherever it is not (CI)."""
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("E2E_ADMIN_PASSWORD", "a-throwaway-password-1!")
    monkeypatch.setenv("INACTIVE_USER_WARN_DAYS", "90")
    monkeypatch.setenv("INACTIVE_USER_DEACTIVATE_DAYS", "120")
    warn_email = "e2e-inactive-warn-test@example.test"
    deactivated_email = "e2e-inactive-deactivated-test@example.test"

    rc = e2e_seed_inactive_accounts.main(
        ["--warn-email", warn_email, "--deactivated-email", deactivated_email]
    )
    assert rc == 0

    with Session(db_engine) as session:
        deactivated_id = session.scalar(select(User.id).where(User.email == deactivated_email))
        assert deactivated_id is not None
        assert is_user_suspended(session, deactivated_id) is True

        accounts = list_expiring_accounts(session, now=dt.datetime.now(dt.UTC))
        assert deactivated_id in {a.id for a in accounts}

    with Session(db_engine) as session:
        reactivate_account(session, deactivated_id)  # must not raise SecuritySuspensionError
        session.commit()
    with Session(db_engine) as session:
        assert is_user_suspended(session, deactivated_id) is False
