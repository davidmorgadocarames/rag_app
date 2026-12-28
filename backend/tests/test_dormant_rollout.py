"""`rollout` validation boundary (T15.10.6, DEC-076, dormant cascade §4 point 3): a rollout
write is only ever accepted for a currently `stage == "launched"`, non-`dev_only` feature id
-- enforced in `rag_app.rollout.validate_rollout_target`, the one function every caller
(`rag_app.switches.store`'s real write path, today's tests) goes through.

DB-backed since block 15-switches-be (`get_rollout`/`set_rollout` now read/write the real
`switches` table, see `rag_app.rollout`'s own module docstring) -- `validate_rollout_target`
itself stays pure/no-DB (it only reads the in-process `REGISTRY`)."""

from __future__ import annotations

import uuid
from dataclasses import replace

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from rag_app.db.models import User
from rag_app.features import REGISTRY
from rag_app.rollout import (
    RolloutNotSwitchableError,
    RolloutValidationError,
    get_rollout,
    set_rollout,
    validate_rollout_target,
)

pytestmark = pytest.mark.db


def test_validate_rollout_target_accepts_a_launched_switchable_id() -> None:
    launched = replace(
        REGISTRY[0], id="__test_rollout_launched__", stage="launched", switchable=True
    )
    entry = validate_rollout_target(launched.id, entries=(launched,))
    assert entry.id == launched.id


def test_validate_rollout_target_rejects_a_launched_non_switchable_id() -> None:
    """A launched, non-dev_only id still never accepts a rollout write unless it has
    explicitly opted in -- `switchable` defaults `False`."""
    launched = replace(REGISTRY[0], id="__test_rollout_not_switchable__", stage="launched")
    with pytest.raises(RolloutNotSwitchableError, match="not switchable"):
        validate_rollout_target(launched.id, entries=(launched,))


def test_validate_rollout_target_rejects_a_dormant_id() -> None:
    dormant = replace(REGISTRY[0], id="__test_rollout_dormant__", stage="dormant")
    with pytest.raises(RolloutValidationError, match="not 'launched'"):
        validate_rollout_target(dormant.id, entries=(dormant,))


def test_validate_rollout_target_rejects_a_retired_id() -> None:
    retired = replace(REGISTRY[0], id="__test_rollout_retired__", stage="retired")
    with pytest.raises(RolloutValidationError, match="not 'launched'"):
        validate_rollout_target(retired.id, entries=(retired,))


def test_validate_rollout_target_rejects_a_dev_only_id() -> None:
    dev_only = replace(
        REGISTRY[0],
        id="__test_rollout_dev_only__",
        stage="launched",
        dev_only=True,
        switchable=True,
    )
    with pytest.raises(RolloutValidationError, match="dev_only"):
        validate_rollout_target(dev_only.id, entries=(dev_only,))


def test_validate_rollout_target_rejects_an_unknown_id() -> None:
    with pytest.raises(RolloutValidationError, match="unknown feature id"):
        validate_rollout_target("__definitely_not_a_real_feature_id__", entries=())


@pytest.fixture()
def db_session(db_engine: Engine):  # noqa: ANN201
    with Session(db_engine) as session:
        yield session


@pytest.fixture()
def admin_id(db_session: Session) -> uuid.UUID:
    user = User(
        email=f"rollout-admin-{uuid.uuid4().hex[:10]}@example.test",
        password_hash="x",
        email_verified=True,
        role="admin",
    )
    db_session.add(user)
    db_session.flush()
    db_session.commit()
    return user.id


def test_set_rollout_rejects_a_dormant_feature_the_real_dormant_cache_feature(
    db_session: Session, admin_id: uuid.UUID
) -> None:
    """Against the REAL registry: `rag-answer-cache` is dormant today -- a rollout write for
    it must be refused, proving the boundary holds for the one real dormant feature that
    exists right now, not just a synthetic fixture."""
    with pytest.raises(RolloutValidationError):
        set_rollout(db_session, "rag-answer-cache", "on", admin_user_id=admin_id)


def test_set_rollout_then_get_rollout_round_trips_for_a_launched_feature(
    db_session: Session, admin_id: uuid.UUID, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No real launched feature is switchable today (see
    `test_rollout_never_switchable.py`) -- the real round trip is proven against a
    switchable COPY of one real entry (patched into `rag_app.rollout`'s own `REGISTRY`
    binding, which `validate_rollout_target`'s lazy lookup reads at call time)."""
    import rag_app.rollout as rollout_module

    launched_id = next(e.id for e in REGISTRY if e.stage == "launched" and not e.dev_only)
    patched_registry = tuple(
        replace(entry, switchable=True) if entry.id == launched_id else entry for entry in REGISTRY
    )
    monkeypatch.setattr(rollout_module, "REGISTRY", patched_registry)

    set_rollout(db_session, launched_id, "percentage", admin_user_id=admin_id, percentage=25)
    db_session.commit()
    assert get_rollout(db_session, launched_id) == "percentage"

    # Fix round 1 (found via the official `gate.sh --full` db-tests step, not one of the 3 DA
    # items): `db_url` is session-scoped (one shared database for the whole run, conftest.py's
    # own docstring) -- clear the row this test wrote so the very next test below, which reads
    # the SAME `launched_id` expecting no explicit row at all, is not accidentally left with one.
    from rag_app.switches.store import clear_switch, rollout_id

    clear_switch(db_session, rollout_id(launched_id))
    db_session.commit()


def test_get_rollout_defaults_to_on_with_no_explicit_row(db_session: Session) -> None:
    launched_id = next(e.id for e in REGISTRY if e.stage == "launched" and not e.dev_only)
    assert get_rollout(db_session, launched_id) == "on"
