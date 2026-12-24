"""``rag_app.switches.store`` (T15.14.1, block 15-switches-be): validation, read/write/clear,
expiry, and the per-category convenience read helpers every real call site (``auth.py``,
``admin.py``, ``emailer.py``) imports -- against a real database, the same pattern
``test_admin_audit.py`` already established for this kind of direct-store test (no HTTP)."""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from rag_app.db.models import User
from rag_app.rollout import RolloutValidationError
from rag_app.switches import store

pytestmark = pytest.mark.db


@pytest.fixture(autouse=True)
def _master_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())


def _make_admin(session: Session) -> uuid.UUID:
    user = User(email=f"{uuid.uuid4().hex}@example.test", password_hash="x", role="admin")
    session.add(user)
    session.flush()
    session.commit()
    return user.id


# --- validation ------------------------------------------------------------------------------


def test_set_switch_rejects_an_unknown_category(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        with pytest.raises(store.SwitchValidationError, match="unknown category"):
            store.set_switch(
                session,
                switch_id="bogus:thing",
                category="bogus",
                mode="on",
                admin_user_id=admin_id,
            )


def test_set_switch_rejects_a_switch_id_category_mismatch(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        with pytest.raises(store.SwitchValidationError, match="does not start with"):
            store.set_switch(
                session,
                switch_id=store.email_pause_sends_id(),
                category="chat",
                mode="on",
                admin_user_id=admin_id,
            )


def test_set_switch_rejects_an_invalid_toggle_mode(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        with pytest.raises(store.SwitchValidationError, match="mode must be one of"):
            store.set_switch(
                session,
                switch_id=store.chat_pause_all_id(),
                category="chat",
                mode="paused",
                admin_user_id=admin_id,
            )


def test_set_switch_rejects_percentage_on_a_non_rollout_category(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        with pytest.raises(store.SwitchValidationError, match="only meaningful for"):
            store.set_switch(
                session,
                switch_id=store.chat_pause_all_id(),
                category="chat",
                mode="on",
                admin_user_id=admin_id,
                percentage=50,
            )


def test_set_switch_rollout_delegates_to_validate_rollout_target(db_engine: Engine) -> None:
    """The real, currently-dormant feature (``rag-answer-cache``) must be refused -- proving
    the store's own validation actually calls ``rag_app.rollout.validate_rollout_target``,
    not a re-derived copy of its rule."""
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        with pytest.raises(RolloutValidationError):
            store.set_switch(
                session,
                switch_id=store.rollout_id("rag-answer-cache"),
                category="rollout",
                mode="on",
                admin_user_id=admin_id,
            )


def test_set_switch_rollout_percentage_needs_an_in_range_integer(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        with pytest.raises(store.SwitchValidationError, match="percentage"):
            store.set_switch(
                session,
                switch_id=store.rollout_id("stack-health-endpoint"),
                category="rollout",
                mode="percentage",
                admin_user_id=admin_id,
            )


def test_set_switch_rollout_groups_needs_a_non_empty_list(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        with pytest.raises(store.SwitchValidationError, match="group list"):
            store.set_switch(
                session,
                switch_id=store.rollout_id("stack-health-endpoint"),
                category="rollout",
                mode="groups",
                admin_user_id=admin_id,
            )


# --- round trip, expiry, clear -----------------------------------------------------------


def test_set_then_get_switch_round_trips(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        store.set_switch(
            session,
            switch_id=store.chat_pause_all_id(),
            category="chat",
            mode="on",
            admin_user_id=admin_id,
            reason="incident 42",
        )
        session.commit()
        record = store.get_switch(session, store.chat_pause_all_id())
        assert record is not None
        assert record.mode == "on"
        assert record.reason == "incident 42"
        assert record.admin_user_id == admin_id
        # T15.14.1 (15-switches-wire): this file's own `db_url` fixture is session-scoped
        # (one shared database for the whole `db-tests` gate step) -- `chat:pause_all` is
        # now read for real by `rag_app.api.deps.require_chat_not_paused` on every
        # `/chat/stream` call, so leaving it "on" here would 503 every later db test in the
        # SAME run that expects a normal chat turn (found exactly this way: `--full`'s
        # `db-tests` step, this test runs alphabetically before `test_token_budget.py`).
        store.clear_switch(session, store.chat_pause_all_id())
        session.commit()


def test_is_engaged_defaults_to_false_with_no_row(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        assert store.is_engaged(session, store.general_lockdown_id()) is False


def test_is_engaged_true_once_set_on(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        store.set_switch(
            session,
            switch_id=store.general_lockdown_id(),
            category="general",
            mode="on",
            admin_user_id=admin_id,
        )
        session.commit()
        assert store.is_engaged(session, store.general_lockdown_id()) is True
        # T15.14.1 (15-switches-wire): `general:lockdown` is now read for real by
        # `rag_app.api.auth.get_current_user`/`login` on every authenticated request --
        # same session-scoped-database cleanup reasoning as the chat:pause_all fix above
        # (found the SAME way: `test_token_budget.py::
        # test_chat_stream_refuses_a_user_already_at_their_token_budget` got a 403 instead
        # of its expected 200 because this row was still "on" from this earlier test).
        store.clear_switch(session, store.general_lockdown_id())
        session.commit()


def test_an_expired_switch_reads_as_not_engaged(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        store.set_switch(
            session,
            switch_id=store.email_pause_sends_id(),
            category="email",
            mode="on",
            admin_user_id=admin_id,
            expires_at=dt.datetime.now(dt.UTC) - dt.timedelta(minutes=1),
        )
        session.commit()
        assert store.is_engaged(session, store.email_pause_sends_id()) is False


def test_clear_switch_removes_the_row_and_reports_it(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        store.set_switch(
            session,
            switch_id=store.chat_pause_all_id(),
            category="chat",
            mode="on",
            admin_user_id=admin_id,
        )
        session.commit()
        assert store.clear_switch(session, store.chat_pause_all_id()) is True
        session.commit()
        assert store.get_switch(session, store.chat_pause_all_id()) is None


def test_clear_switch_reports_false_when_nothing_was_set(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        assert store.clear_switch(session, "chat:pause_all") is False


# --- category convenience helpers -----------------------------------------------------------


def test_is_chat_paused_for_checks_global_then_per_user(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        user_id = uuid.uuid4()
        assert store.is_chat_paused_for(session, user_id) is False
        store.set_switch(
            session,
            switch_id=store.chat_pause_user_id(user_id),
            category="chat",
            mode="on",
            admin_user_id=admin_id,
        )
        session.commit()
        assert store.is_chat_paused_for(session, user_id) is True
        other_user_id = uuid.uuid4()
        assert store.is_chat_paused_for(session, other_user_id) is False
        store.set_switch(
            session,
            switch_id=store.chat_pause_all_id(),
            category="chat",
            mode="on",
            admin_user_id=admin_id,
        )
        session.commit()
        assert store.is_chat_paused_for(session, other_user_id) is True
        # T15.14.1 (15-switches-wire): same session-scoped-database cleanup reasoning as
        # `test_set_then_get_switch_round_trips` above -- this is a SECOND, independent
        # source of the same `chat:pause_all` leak.
        store.clear_switch(session, store.chat_pause_all_id())
        store.clear_switch(session, store.chat_pause_user_id(user_id))
        session.commit()


def test_is_account_creation_frozen(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        assert store.is_account_creation_frozen(session) is False
        store.set_switch(
            session,
            switch_id=store.accounts_freeze_creation_id(),
            category="accounts",
            mode="on",
            admin_user_id=admin_id,
        )
        session.commit()
        assert store.is_account_creation_frozen(session) is True


def test_is_user_suspended(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        target_id = uuid.uuid4()
        assert store.is_user_suspended(session, target_id) is False
        store.set_switch(
            session,
            switch_id=store.accounts_suspend_user_id(target_id),
            category="accounts",
            mode="on",
            admin_user_id=admin_id,
        )
        session.commit()
        assert store.is_user_suspended(session, target_id) is True


def test_is_email_sending_paused(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        assert store.is_email_sending_paused(session) is False
        store.set_switch(
            session,
            switch_id=store.email_pause_sends_id(),
            category="email",
            mode="on",
            admin_user_id=admin_id,
        )
        session.commit()
        assert store.is_email_sending_paused(session) is True


def test_is_tool_switched_off_per_tool_and_all(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        assert store.is_tool_switched_off(session, "search_owasp") is False
        store.set_switch(
            session,
            switch_id=store.agent_tools_tool_id("search_owasp"),
            category="agent_tools",
            mode="on",
            admin_user_id=admin_id,
        )
        session.commit()
        assert store.is_tool_switched_off(session, "search_owasp") is True
        assert store.is_tool_switched_off(session, "other_tool") is False
        store.set_switch(
            session,
            switch_id=store.agent_tools_all_id(),
            category="agent_tools",
            mode="on",
            admin_user_id=admin_id,
        )
        session.commit()
        assert store.is_tool_switched_off(session, "other_tool") is True


def test_is_model_retired(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        assert store.is_model_retired(session, "gpt-4.1-mini") is False
        store.set_switch(
            session,
            switch_id=store.models_retire_id("gpt-4.1-mini"),
            category="models",
            mode="on",
            admin_user_id=admin_id,
        )
        session.commit()
        assert store.is_model_retired(session, "gpt-4.1-mini") is True


# --- per-test restore proof (switches-test-isolation) ---------------------------------------
#
# ``conftest.py``'s own ``_switches_table_restored`` autouse fixture snapshots/restores the
# whole table around every ``db`` test -- proven here directly, rather than only by inference
# from every OTHER test in this file never bothering to clean up after itself: a test that
# deliberately sets a switch and leaves it "on" (no cleanup, the exact shape of the real bug
# this block fixes) must not leak into ANY later test, in this file or another, including one
# that runs alphabetically/definition-order BEFORE it -- fails without the fixture (confirmed
# against `08afb7b`, this block's own base commit, with `test_account_creation_is_refused_
# while_frozen` playing the role of "the test that leaks").


def test_zz_a_switch_deliberately_left_on_here_does_not_survive_this_test(
    db_engine: Engine,
) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        store.set_switch(
            session,
            switch_id=store.accounts_freeze_creation_id(),
            category="accounts",
            mode="on",
            admin_user_id=admin_id,
        )
        session.commit()
        assert store.is_account_creation_frozen(session) is True
    # Deliberately no cleanup: the restore fixture's teardown is what must undo this, not any
    # code in this test.


def test_zz_b_the_switch_left_on_above_reads_off_again(db_engine: Engine) -> None:
    """Must run right after the test above (definition order, no `pytest-randomly` in this
    repo -- `pyproject.toml`'s own ``[tool.pytest.ini_options]`` has no reordering plugin)."""
    with Session(db_engine) as session:
        assert store.is_account_creation_frozen(session) is False
