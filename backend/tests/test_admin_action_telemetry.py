"""A soft telemetry signal for a burst of destructive admin actions (erase a user, block an
IP, suspend a user, switch off a feature) in a short window (``rag_app.api.admin.
_admin_action_telemetry``), reusing the existing audit-log windowed-count mechanism
(``rag_app.audit.ADMIN_DESTRUCTIVE_ACTIONS``) rather than a second detector. Never a hard
alert (never mixed into ``_banner_alerts``' incidents list) and never a throttle on the admin
account producing the burst -- see the module docstring in ``rag_app.api.admin`` for the
window/threshold rationale.

No clock-skew test: the aggregate compares ``created_at`` (DB server-assigned,
``server_default=func.now()``) against the DB server's own ``now()`` inside one SQL
statement -- no application wall clock is read anywhere on this path, so there is no skew
vector to exercise (same property as the pre-existing audit-anomaly banner query this reuses
the shape of)."""

from __future__ import annotations

import uuid

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import Engine, delete, func, select, text
from sqlalchemy.orm import Session

from rag_app import audit
from rag_app.admin_audit import record_admin_action
from rag_app.api.admin import (
    ADMIN_DESTRUCTIVE_ACTION_THRESHOLD,
    ADMIN_DESTRUCTIVE_ACTION_WINDOW_MINUTES,
    _admin_action_telemetry,
)
from rag_app.crypto import generate_user_key, wrap_key
from rag_app.db.models import AdminAction, User, UserKey

pytestmark = pytest.mark.db


@pytest.fixture(autouse=True)
def _master_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Same throwaway-key convention as ``test_admin_audit.py``: ``_make_admin``'s
    ``wrap_key`` call must never rely on the worktree's ambient ``backend/.env``."""
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())


def _clear_audit_events(engine: Engine) -> None:
    """Same reasoning as ``tests/security/test_admin_api.py``'s own helper: the shared
    ``db_engine`` accumulates rows from every other test in the session, which would
    otherwise leak into a windowed-count assertion here."""
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM audit_events"))


def _make_admin(session: Session) -> uuid.UUID:
    user = User(email=f"{uuid.uuid4().hex}@example.test", password_hash="x", role="admin")
    session.add(user)
    session.flush()
    session.add(UserKey(user_id=user.id, wrapped_key=wrap_key(generate_user_key())))
    session.commit()
    return user.id


def _record_destructive(session: Session, admin_id: uuid.UUID, action: str, n: int) -> None:
    """``n`` destructive-action audit rows for ``admin_id``, same ``f"{action}:{target}"``
    convention ``rag_app.admin_audit.record_admin_action`` writes -- the opaque target id
    is a throwaway uuid, never anything meaningful."""
    for _ in range(n):
        audit.record_event(
            session,
            audit.EVENT_ADMIN_ACTION,
            user_id=admin_id,
            target=f"{action}:{uuid.uuid4()}",
            result="accepted",
        )
    session.commit()


def _record_switch_set(
    session: Session, admin_id: uuid.UUID, switch_id: str, mode: str, n: int
) -> None:
    """``n`` generic-switch-route audit rows for ``admin_id`` -- same
    ``target=f"switch_set:{switch_id}"``/``result=mode`` shape
    ``rag_app.api.admin_switches.admin_switches_set`` writes via ``record_admin_action``."""
    for _ in range(n):
        audit.record_event(
            session,
            audit.EVENT_ADMIN_ACTION,
            user_id=admin_id,
            target=f"switch_set:{switch_id}",
            result=mode,
        )
    session.commit()


def _age_audit_events(engine: Engine, minutes: float) -> None:
    """Pushes every ``audit_events`` row's ``created_at`` back by ``minutes`` -- same
    time-travel pattern ``tests/security/test_admin_api.py``'s ``_age_request`` uses for the
    erasure-deadline alert, so a window-boundary assertion does not need to sleep."""
    with engine.begin() as conn:
        conn.execute(
            text("UPDATE audit_events SET created_at = created_at - make_interval(mins => :m)"),
            {"m": minutes},
        )


# --- the core signal: fires on a real burst, stays silent otherwise ------------------------


def test_fires_on_a_burst_of_destructive_actions_from_one_admin(db_engine: Engine) -> None:
    _clear_audit_events(db_engine)
    admin_id = uuid.uuid4()
    with Session(db_engine) as session:
        _record_destructive(session, admin_id, "erase_user", ADMIN_DESTRUCTIVE_ACTION_THRESHOLD)
        alerts = _admin_action_telemetry(session)
    assert [a.code for a in alerts] == ["admin_destructive_action_burst"]
    assert alerts[0].severity == "amber"
    assert str(ADMIN_DESTRUCTIVE_ACTION_THRESHOLD) in alerts[0].message


def test_stays_silent_one_below_the_threshold(db_engine: Engine) -> None:
    """Boundary: THRESHOLD - 1 never fires -- "a single admin's normal cadence" Done-when."""
    _clear_audit_events(db_engine)
    admin_id = uuid.uuid4()
    with Session(db_engine) as session:
        _record_destructive(
            session, admin_id, "request_action:block_ip", ADMIN_DESTRUCTIVE_ACTION_THRESHOLD - 1
        )
        alerts = _admin_action_telemetry(session)
    assert alerts == []


def test_fires_exactly_at_the_threshold(db_engine: Engine) -> None:
    """Boundary: THRESHOLD itself (not THRESHOLD + 1) already fires."""
    _clear_audit_events(db_engine)
    admin_id = uuid.uuid4()
    with Session(db_engine) as session:
        _record_destructive(
            session, admin_id, "request_action:suspend_user", ADMIN_DESTRUCTIVE_ACTION_THRESHOLD
        )
        alerts = _admin_action_telemetry(session)
    assert len(alerts) == 1


def test_an_ordinary_days_cadence_never_fires(db_engine: Engine) -> None:
    """A couple of destructive actions -- nowhere near the threshold -- is normal, not an
    anomaly."""
    _clear_audit_events(db_engine)
    admin_id = uuid.uuid4()
    with Session(db_engine) as session:
        _record_destructive(session, admin_id, "erase_user", 2)
        alerts = _admin_action_telemetry(session)
    assert alerts == []


# --- the design question the brief flagged: never count read-only/harmless admin actions ---


def test_ignores_harmless_admin_actions_even_in_a_large_burst(db_engine: Engine) -> None:
    """``EVENT_ADMIN_ACTION`` also covers ``create_invite``/``defence_lab_run``/a non-accounts
    ``switch_set`` -- none of those is in ``audit.ADMIN_DESTRUCTIVE_ACTIONS``, so a burst of
    them (well above the threshold) must never trip this signal."""
    _clear_audit_events(db_engine)
    admin_id = uuid.uuid4()
    with Session(db_engine) as session:
        _record_destructive(
            session, admin_id, "create_invite", ADMIN_DESTRUCTIVE_ACTION_THRESHOLD * 5
        )
        _record_destructive(
            session, admin_id, "defence_lab_run", ADMIN_DESTRUCTIVE_ACTION_THRESHOLD * 5
        )
        alerts = _admin_action_telemetry(session)
    assert alerts == []


# --- window boundary ------------------------------------------------------------------------


def test_events_pushed_outside_the_window_no_longer_count(db_engine: Engine) -> None:
    _clear_audit_events(db_engine)
    admin_id = uuid.uuid4()
    with Session(db_engine) as session:
        _record_destructive(session, admin_id, "erase_user", ADMIN_DESTRUCTIVE_ACTION_THRESHOLD)
    # Just outside the window -- the exact same rows that fired a moment ago now don't.
    _age_audit_events(db_engine, ADMIN_DESTRUCTIVE_ACTION_WINDOW_MINUTES + 1)
    with Session(db_engine) as session:
        alerts = _admin_action_telemetry(session)
    assert alerts == []


def test_events_still_just_inside_the_window_still_count(db_engine: Engine) -> None:
    _clear_audit_events(db_engine)
    admin_id = uuid.uuid4()
    with Session(db_engine) as session:
        _record_destructive(session, admin_id, "erase_user", ADMIN_DESTRUCTIVE_ACTION_THRESHOLD)
    _age_audit_events(db_engine, ADMIN_DESTRUCTIVE_ACTION_WINDOW_MINUTES - 1)
    with Session(db_engine) as session:
        alerts = _admin_action_telemetry(session)
    assert len(alerts) == 1


# --- many admins: per-admin grouping, never a system-wide sum ------------------------------


def test_many_admins_each_below_the_threshold_never_sum_to_a_false_positive(
    db_engine: Engine,
) -> None:
    _clear_audit_events(db_engine)
    per_admin = ADMIN_DESTRUCTIVE_ACTION_THRESHOLD - 1
    admin_count = 6
    assert per_admin * admin_count > ADMIN_DESTRUCTIVE_ACTION_THRESHOLD  # the naive, wrong sum
    with Session(db_engine) as session:
        for _ in range(admin_count):
            _record_destructive(session, uuid.uuid4(), "erase_user", per_admin)
        alerts = _admin_action_telemetry(session)
    assert alerts == []


def test_one_admin_over_threshold_fires_even_amid_many_quiet_admins(db_engine: Engine) -> None:
    _clear_audit_events(db_engine)
    burst_admin = uuid.uuid4()
    with Session(db_engine) as session:
        for _ in range(4):
            _record_destructive(session, uuid.uuid4(), "erase_user", 1)
        _record_destructive(
            session,
            burst_admin,
            "request_action:switch_off_feature",
            ADMIN_DESTRUCTIVE_ACTION_THRESHOLD,
        )
        alerts = _admin_action_telemetry(session)
    assert len(alerts) == 1


# --- never leaks content, never blocks the action --------------------------------------------


def test_message_never_carries_the_admin_id_or_any_target_id(db_engine: Engine) -> None:
    _clear_audit_events(db_engine)
    admin_id = uuid.uuid4()
    target_id = uuid.uuid4()
    with Session(db_engine) as session:
        for _ in range(ADMIN_DESTRUCTIVE_ACTION_THRESHOLD):
            audit.record_event(
                session,
                audit.EVENT_ADMIN_ACTION,
                user_id=admin_id,
                target=f"erase_user:{target_id}",
                result="accepted",
            )
        session.commit()
        alerts = _admin_action_telemetry(session)
    assert len(alerts) == 1
    assert str(admin_id) not in alerts[0].message
    assert str(target_id) not in alerts[0].message
    assert "@" not in alerts[0].message


def test_the_signal_never_blocks_a_real_admin_action(db_engine: Engine) -> None:
    """Soft only: crossing the threshold through the REAL ``record_admin_action`` entry point
    (not the raw ``audit.record_event`` helper the other tests use) must never raise, never
    skip the write and never gate a later call -- every destructive action in the burst, and
    one more right after, still succeeds."""
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
    _clear_audit_events(db_engine)
    with Session(db_engine) as session:
        for _ in range(ADMIN_DESTRUCTIVE_ACTION_THRESHOLD + 1):
            record_admin_action(
                session, admin_id, "erase_user", target=str(uuid.uuid4()), result="accepted"
            )
            session.commit()  # same per-call commit convention as the real route handlers
        action_count = session.execute(
            select(func.count())
            .select_from(AdminAction)
            .where(AdminAction.admin_user_id == admin_id)
        ).scalar_one()
        alerts = _admin_action_telemetry(session)
    assert action_count == ADMIN_DESTRUCTIVE_ACTION_THRESHOLD + 1  # nothing was ever rejected
    assert len(alerts) == 1  # the signal did trip -- it just never gated anything above
    # The shared db_engine outlives this test -- other tests in the suite query
    # `admin_actions` by `action == "erase_user"` with no further filter (e.g.
    # tests/security/test_admin_api.py's own erase-account test), so these rows must not
    # linger once this test is done asserting against them.
    with db_engine.begin() as conn:
        conn.execute(delete(AdminAction).where(AdminAction.admin_user_id == admin_id))


# --- the generic switch-set route engages the same switches, must count too ---------------


def test_a_burst_via_the_generic_switch_route_alone_fires(db_engine: Engine) -> None:
    from rag_app.switches.store import accounts_block_ip_id

    _clear_audit_events(db_engine)
    admin_id = uuid.uuid4()
    with Session(db_engine) as session:
        for _ in range(ADMIN_DESTRUCTIVE_ACTION_THRESHOLD):
            _record_switch_set(
                session, admin_id, accounts_block_ip_id(f"ip-hmac-{uuid.uuid4()}"), "on", 1
            )
        alerts = _admin_action_telemetry(session)
    assert len(alerts) == 1


def test_mixed_switch_and_request_action_routes_sum_together(db_engine: Engine) -> None:
    """2+ DIFFERENT destructive kinds from one admin sum, not just repeats of one
    kind -- here a mix of the generic switch route (suspend + feature-off) and the
    request-log action route (block-IP + erase)."""
    from rag_app.switches.store import accounts_suspend_user_id, rollout_id

    _clear_audit_events(db_engine)
    admin_id = uuid.uuid4()
    half = ADMIN_DESTRUCTIVE_ACTION_THRESHOLD // 2
    assert half >= 1
    with Session(db_engine) as session:
        _record_switch_set(session, admin_id, accounts_suspend_user_id(uuid.uuid4()), "on", half)
        _record_switch_set(session, admin_id, rollout_id("some-feature"), "off", half)
        _record_destructive(session, admin_id, "request_action:block_ip", half)
        _record_destructive(session, admin_id, "erase_user", half)
        alerts = _admin_action_telemetry(session)
    # 4 * half destructive actions of 4 different kinds, well past the threshold.
    assert len(alerts) == 1


def test_switch_route_burst_below_threshold_never_fires(db_engine: Engine) -> None:
    from rag_app.switches.store import accounts_suspend_user_id

    _clear_audit_events(db_engine)
    admin_id = uuid.uuid4()
    with Session(db_engine) as session:
        for _ in range(ADMIN_DESTRUCTIVE_ACTION_THRESHOLD - 1):
            _record_switch_set(session, admin_id, accounts_suspend_user_id(uuid.uuid4()), "on", 1)
        alerts = _admin_action_telemetry(session)
    assert alerts == []


def test_harmless_switch_toggles_are_never_counted_even_in_a_large_burst(
    db_engine: Engine,
) -> None:
    """The HARMLESS direction of each switch kind (un-suspend/un-block: mode "off" on
    accounts:* switches; turning a rollout ON, not off) must never count, however large the
    burst -- same "soft signal, not noise" guarantee as the harmless-admin-action test above.
    A non-accounts, non-rollout switch category (``chat``, ``email``, ``general``) toggled at
    volume must not count either."""
    from rag_app.switches.store import accounts_block_ip_id, accounts_suspend_user_id, rollout_id

    _clear_audit_events(db_engine)
    admin_id = uuid.uuid4()
    n = ADMIN_DESTRUCTIVE_ACTION_THRESHOLD * 5
    with Session(db_engine) as session:
        _record_switch_set(session, admin_id, accounts_suspend_user_id(uuid.uuid4()), "off", n)
        _record_switch_set(session, admin_id, accounts_block_ip_id("some-hmac"), "off", n)
        _record_switch_set(session, admin_id, rollout_id("some-feature"), "on", n)
        _record_switch_set(session, admin_id, "chat:pause_all", "on", n)
        alerts = _admin_action_telemetry(session)
    assert alerts == []


def test_switch_clear_is_never_counted_even_on_a_destructive_switch(db_engine: Engine) -> None:
    """``admin_switches.admin_switches_clear`` writes action ``"switch_clear"`` (removing a
    switch, e.g. un-suspending/un-blocking) -- the opposite of engaging it, so it must never
    be matched by the ``"switch_set:"`` prefix this signal looks for."""
    from rag_app.switches.store import accounts_suspend_user_id

    _clear_audit_events(db_engine)
    admin_id = uuid.uuid4()
    switch_id = accounts_suspend_user_id(uuid.uuid4())
    with Session(db_engine) as session:
        for _ in range(ADMIN_DESTRUCTIVE_ACTION_THRESHOLD * 3):
            audit.record_event(
                session,
                audit.EVENT_ADMIN_ACTION,
                user_id=admin_id,
                target=f"switch_clear:{switch_id}",
                result="cleared",
            )
        session.commit()
        alerts = _admin_action_telemetry(session)
    assert alerts == []


# --- a DB error must never fail the audit panel's own read ---------------------------------


class _RaisingSession:
    """A minimal stand-in whose ``execute`` always raises -- enough to prove
    ``_admin_action_telemetry`` swallows a query failure rather than propagating it."""

    def execute(self, *args: object, **kwargs: object) -> None:
        raise RuntimeError("simulated DB failure")


def test_a_failing_query_never_raises_and_reports_no_signal() -> None:
    alerts = _admin_action_telemetry(_RaisingSession())  # type: ignore[arg-type]
    assert alerts == []


# --- end-to-end: the dashboard's own read route carries the signal, separate from `alerts` --


def test_audit_events_route_carries_the_telemetry_entry_once_tripped(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fastapi.testclient import TestClient

    from conftest import ensure_mfa_enrolled
    from rag_app.admin import create_admin
    from rag_app.api.app import create_app
    from rag_app.config import get_settings
    from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, csrf_token
    from rag_app.sessions import SESSION_COOKIE_NAME, create_session, set_mfa_verified

    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")
    monkeypatch.setenv("PROMETHEUS_URL", "")
    _clear_audit_events(db_engine)

    with Session(db_engine) as session:
        admin = create_admin(
            session, f"telemetry-{uuid.uuid4().hex[:8]}@example.test", "correct horse battery x"
        )
        raw = create_session(session, admin)
        ensure_mfa_enrolled(session, admin.id)
        set_mfa_verified(session, raw)
        session.commit()
        admin_id = admin.id
    with Session(db_engine) as session:
        _record_destructive(session, admin_id, "erase_user", ADMIN_DESTRUCTIVE_ACTION_THRESHOLD)

    csrf = csrf_token(get_settings().csrf_secret, raw)
    headers = {
        "Cookie": f"{SESSION_COOKIE_NAME}={raw}; {CSRF_COOKIE_NAME}={csrf}",
        CSRF_HEADER_NAME: csrf,
    }
    client = TestClient(create_app(), base_url="https://testserver")
    response = client.get("/admin/audit/events", headers=headers)
    assert response.status_code == 200, response.text
    body = response.json()
    assert "telemetry" in body
    codes = {t["code"] for t in body["telemetry"]}
    assert "admin_destructive_action_burst" in codes

    alerts_response = client.get("/admin/alerts", headers=headers)
    assert alerts_response.status_code == 200, alerts_response.text
    assert "admin_destructive_action_burst" not in {
        a["code"] for a in alerts_response.json()["alerts"]
    }  # never mixed into the incidents banner


def test_vocabulary_stays_inside_the_pinned_event_type_set() -> None:
    """``ADMIN_DESTRUCTIVE_ACTIONS`` names ACTIONS (the ``target`` prefix), not event types --
    confirms it is not accidentally confused with ``EVENT_TYPES``/``ANOMALY_EVENT_TYPES``."""
    assert audit.ADMIN_DESTRUCTIVE_ACTIONS.isdisjoint(audit.EVENT_TYPES)
    assert audit.EVENT_ADMIN_ACTION not in audit.ADMIN_DESTRUCTIVE_ACTIONS
