"""``rag_app.admin_audit.record_admin_action`` (0008, T13.1.6; T15.3.1/T15.3.2 extension):
every call writes BOTH the admin-specific ``admin_actions`` row AND a generic
``audit_events`` row in the same transaction."""

from __future__ import annotations

import uuid

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from rag_app import audit
from rag_app.admin_audit import record_admin_action
from rag_app.crypto import generate_user_key, wrap_key
from rag_app.db.models import AdminAction, AuditEvent, User, UserKey

pytestmark = pytest.mark.db


@pytest.fixture(autouse=True)
def _master_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """A THROWAWAY master key so ``_make_admin``'s ``wrap_key`` call never relies on the
    worktree's ambient ``backend/.env`` (DA-15-C-fix5-2): CI has no ``.env`` so
    ``data_master_key`` would otherwise default to ``""`` and the ``Fernet(...)`` construction
    in ``rag_app.crypto`` raises. Same convention as ``test_erasure.py``/``test_crypto.py``."""
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())


def _make_admin(session: Session) -> uuid.UUID:
    user = User(email=f"{uuid.uuid4().hex}@example.test", password_hash="x", role="admin")
    session.add(user)
    session.flush()
    session.add(UserKey(user_id=user.id, wrapped_key=wrap_key(generate_user_key())))
    session.commit()
    return user.id


def test_record_admin_action_writes_both_tables(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        record_admin_action(session, admin_id, "erase_user", target="req-123", result="accepted")
        session.commit()

        action = session.scalar(select(AdminAction).where(AdminAction.admin_user_id == admin_id))
        assert action is not None
        assert action.action == "erase_user"
        assert action.target == "req-123"

        event = session.scalar(
            select(AuditEvent).where(
                AuditEvent.event_type == audit.EVENT_ADMIN_ACTION,
                AuditEvent.user_id == admin_id,
            )
        )
        assert event is not None
        assert event.target == "erase_user:req-123"
        assert event.result == "accepted"


def test_record_admin_action_without_a_target_has_no_trailing_colon(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        record_admin_action(session, admin_id, "defence_lab_run", result="all_matched")
        session.commit()
        event = session.scalar(
            select(AuditEvent).where(
                AuditEvent.event_type == audit.EVENT_ADMIN_ACTION,
                AuditEvent.user_id == admin_id,
            )
        )
        assert event is not None
        assert event.target == "defence_lab_run"
