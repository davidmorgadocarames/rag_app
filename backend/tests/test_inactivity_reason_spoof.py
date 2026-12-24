"""Reason-spoof fix (block inactivity-reason-spoof): an admin used to be able to type
``AUTO_DEACTIVATED_REASON_PREFIX`` into a manual deactivation reason, making
``is_inactivity_suspension`` misclassify an incident suspension as an inactivity one (which
may auto-reactivate, or be treated more leniently, than a real incident suspension). Covers
both halves of the fix:

1. ``is_inactivity_suspension`` no longer reads ``reason``/``admin_user_id`` at all -- only
   the dedicated ``switches.deactivation_kind`` column, set ONLY by
   ``rag_app.accounts.inactivity``'s own cycle.
2. ``rag_app.switches.store.set_switch`` (the single choke point every admin route goes
   through) refuses a human-provided reason that merely *looks like* the old prefix, after
   normalizing leading/trailing whitespace, case and common unicode lookalikes.
"""

from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Iterator

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from rag_app.accounts.inactivity import (
    AUTO_DEACTIVATED_REASON_PREFIX,
    DEACTIVATION_KIND_INACTIVITY,
    SecuritySuspensionError,
    is_inactivity_suspension,
    reactivate_account,
)
from rag_app.switches.store import (
    SwitchValidationError,
    accounts_suspend_user_id,
    set_switch,
)

pytestmark = pytest.mark.db


@pytest.fixture(autouse=True)
def _clean_after_every_test(db_engine: Engine) -> Iterator[None]:
    yield
    with db_engine.begin() as conn:
        conn.execute(text("DELETE FROM switches"))
        conn.execute(text("DELETE FROM users"))


def _make_user(engine: Engine, *, role: str = "user") -> uuid.UUID:
    user_id = uuid.uuid4()
    with Session(engine) as session:
        session.execute(
            text(
                "INSERT INTO users (id, email, password_hash, role, created_at)"
                " VALUES (:id, :email, 'x', :role, :created_at)"
            ),
            {
                "id": user_id,
                "email": f"{user_id.hex}@example.test",
                "role": role,
                "created_at": dt.datetime.now(dt.UTC),
            },
        )
        session.commit()
    return user_id


# --- 1. classification is field-based, never text-based -----------------------------------


def test_the_job_s_own_write_is_classified_as_inactivity(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        set_switch(
            session,
            switch_id=accounts_suspend_user_id(user_id),
            category="accounts",
            mode="on",
            admin_user_id=None,
            reason=f"{AUTO_DEACTIVATED_REASON_PREFIX} inactive for 120 day(s)",
            deactivation_kind=DEACTIVATION_KIND_INACTIVITY,
        )
        session.commit()
    with Session(db_engine) as session:
        assert is_inactivity_suspension(session, user_id) is True


def test_a_spoofed_row_with_no_deactivation_kind_is_never_classified_as_inactivity(
    db_engine: Engine,
) -> None:
    """The exact shape the OLD classifier trusted (``admin_user_id IS NULL`` + the prefix
    reason) -- simulating a human incident suspension typed with the spoofed prefix and
    later nulled by erasure (DA-sec-last-admin-1), written directly so this test is not
    itself blocked by the write-side guard below. Fails on the old code: the old
    ``is_inactivity_suspension`` read exactly this shape as ``True``."""
    user_id = _make_user(db_engine)
    with db_engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO switches (id, switch_id, category, mode, reason, admin_user_id,"
                " deactivation_kind) VALUES (gen_random_uuid(), :sid, 'accounts', 'on',"
                " :reason, NULL, NULL)"
            ),
            {
                "sid": accounts_suspend_user_id(user_id),
                "reason": f"{AUTO_DEACTIVATED_REASON_PREFIX} spoofed by a human admin",
            },
        )
    with Session(db_engine) as session:
        assert is_inactivity_suspension(session, user_id) is False


def test_reactivate_refuses_the_spoofed_row_even_without_deactivation_kind(
    db_engine: Engine,
) -> None:
    """Same shape as above, through the public ``reactivate_account`` entry point the
    inactive-accounts panel actually calls."""
    user_id = _make_user(db_engine)
    with db_engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO switches (id, switch_id, category, mode, reason, admin_user_id,"
                " deactivation_kind) VALUES (gen_random_uuid(), :sid, 'accounts', 'on',"
                " :reason, NULL, NULL)"
            ),
            {
                "sid": accounts_suspend_user_id(user_id),
                "reason": f"{AUTO_DEACTIVATED_REASON_PREFIX} spoofed by a human admin",
            },
        )
    with Session(db_engine) as session:
        with pytest.raises(SecuritySuspensionError):
            reactivate_account(session, user_id)


# --- 2. the write-side guard (store.set_switch) ---------------------------------------------


@pytest.mark.parametrize(
    "spoofed_reason",
    [
        f"{AUTO_DEACTIVATED_REASON_PREFIX} nice try",
        f"   {AUTO_DEACTIVATED_REASON_PREFIX} leading spaces",
        f"{AUTO_DEACTIVATED_REASON_PREFIX.upper()} upper case",
        f"{AUTO_DEACTIVATED_REASON_PREFIX.title()} title case",
        # Zero-width space spliced into the middle of the prefix -- invisible to a human
        # reading it, but would defeat a naive `.startswith()` without normalization.
        "auto-deactiv​ated: zero width",
        # Full-width unicode colon (U+FF1A), NFKC-folds to a plain ASCII ':'.
        "auto-deactivated： fullwidth colon",
    ],
)
def test_set_switch_refuses_a_human_reason_that_looks_like_the_system_prefix(
    db_engine: Engine, spoofed_reason: str
) -> None:
    user_id = _make_user(db_engine)
    admin_id = _make_user(db_engine, role="admin")
    with Session(db_engine) as session:
        with pytest.raises(SwitchValidationError):
            set_switch(
                session,
                switch_id=accounts_suspend_user_id(user_id),
                category="accounts",
                mode="on",
                admin_user_id=admin_id,
                reason=spoofed_reason,
            )
        session.rollback()


def test_set_switch_allows_the_prefix_mid_string_from_a_human(db_engine: Engine) -> None:
    """The prefix NOT at the start of the reason is not the spoof this guard closes (it was
    never what the old `.startswith()` classifier read either) -- a human reason that merely
    mentions the words must still be settable."""
    user_id = _make_user(db_engine)
    admin_id = _make_user(db_engine, role="admin")
    with Session(db_engine) as session:
        record = set_switch(
            session,
            switch_id=accounts_suspend_user_id(user_id),
            category="accounts",
            mode="on",
            admin_user_id=admin_id,
            reason=f"see the {AUTO_DEACTIVATED_REASON_PREFIX} entry from last week",
        )
        session.commit()
    assert record.deactivation_kind is None
    with Session(db_engine) as session:
        assert is_inactivity_suspension(session, user_id) is False


def test_set_switch_allows_an_empty_or_missing_reason_from_a_human(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    admin_id = _make_user(db_engine, role="admin")
    with Session(db_engine) as session:
        set_switch(
            session,
            switch_id=accounts_suspend_user_id(user_id),
            category="accounts",
            mode="on",
            admin_user_id=admin_id,
            reason="",
        )
        session.rollback()
        set_switch(
            session,
            switch_id=accounts_suspend_user_id(user_id),
            category="accounts",
            mode="on",
            admin_user_id=admin_id,
            reason=None,
        )
        session.commit()


def test_set_switch_allows_the_real_prefix_from_the_job_itself(db_engine: Engine) -> None:
    """``admin_user_id=None`` is the job's own call shape -- the guard only ever fires for a
    human caller (``admin_user_id is not None``)."""
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        record = set_switch(
            session,
            switch_id=accounts_suspend_user_id(user_id),
            category="accounts",
            mode="on",
            admin_user_id=None,
            reason=f"{AUTO_DEACTIVATED_REASON_PREFIX} inactive for 120 day(s)",
            deactivation_kind=DEACTIVATION_KIND_INACTIVITY,
        )
        session.commit()
    assert record.deactivation_kind == DEACTIVATION_KIND_INACTIVITY


def test_set_switch_guard_only_applies_to_the_suspend_user_switch(db_engine: Engine) -> None:
    """A human setting some OTHER switch category's reason to the same text is not this
    vulnerability (nothing reads that switch's reason as an inactivity marker) -- the guard
    must not over-reach to every switch_id."""
    admin_id = _make_user(db_engine, role="admin")
    with Session(db_engine) as session:
        set_switch(
            session,
            switch_id="general:lockdown",
            category="general",
            mode="on",
            admin_user_id=admin_id,
            reason=f"{AUTO_DEACTIVATED_REASON_PREFIX} unrelated",
        )
        session.commit()
