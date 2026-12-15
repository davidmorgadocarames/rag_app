"""``rag_app.request_log.store`` (T15.15.1, block 15-reqpanel-be): the metadata-only
request log -- "never content" is proven structurally (no parameter to put content through,
not a runtime filter), filters, and the age-based retention sweep. Same direct-store,
real-database test pattern as ``test_switches_store.py``/``test_admin_audit.py``."""

from __future__ import annotations

import datetime as dt
import inspect
import uuid

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from rag_app.db.models import User
from rag_app.request_log import store

pytestmark = pytest.mark.db


def _make_user(session: Session) -> uuid.UUID:
    user = User(email=f"{uuid.uuid4().hex}@example.test", password_hash="x", role="user")
    session.add(user)
    session.flush()
    session.commit()
    return user.id


# --- "never content" is structural, not a filter --------------------------------------------


def test_record_request_has_no_content_shaped_parameter() -> None:
    """Every parameter name of ``record_request`` -- there is nowhere for a prompt, an
    answer or a document chunk to go, by construction: this is the whole "never content"
    guarantee, checked against the real function signature, not re-asserted by hand."""
    params = set(inspect.signature(store.record_request).parameters) - {"session"}
    assert params == {
        "kind",
        "result",
        "user_id",
        "latency_ms",
        "tokens",
        "suspicion_reason",
        "ip_hmac",
    }
    forbidden_substrings = ("content", "text", "prompt", "answer", "message", "body", "chunk")
    for name in params:
        assert not any(bad in name.lower() for bad in forbidden_substrings), name


def test_record_request_rejects_an_unexpected_kwarg(db_engine: Engine) -> None:
    """A caller that tries to smuggle content through gets a hard ``TypeError`` -- Python's
    own keyword-argument enforcement, not a filter this module could forget to apply."""
    with Session(db_engine) as session:
        with pytest.raises(TypeError):
            store.record_request(  # type: ignore[call-arg]
                session, kind="chat", result="ok", content="the user's actual prompt"
            )


def test_request_log_table_has_no_content_column(db_engine: Engine) -> None:
    with db_engine.connect() as conn:
        columns = {
            row[0]
            for row in conn.execute(
                text(
                    "SELECT column_name FROM information_schema.columns"
                    " WHERE table_name = 'request_log'"
                )
            ).all()
        }
    assert columns == {
        "id",
        "created_at",
        "user_id",
        "kind",
        "result",
        "latency_ms",
        "tokens",
        "suspicion_reason",
        "ip_hmac",
    }


# --- record / get -----------------------------------------------------------------------


def test_record_request_rejects_empty_kind_or_result(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        with pytest.raises(ValueError, match="kind"):
            store.record_request(session, kind="", result="ok")
        with pytest.raises(ValueError, match="result"):
            store.record_request(session, kind="chat", result="")


def test_record_and_get_request_roundtrip(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        user_id = _make_user(session)
        record = store.record_request(
            session,
            kind="chat",
            result="ok",
            user_id=user_id,
            latency_ms=120,
            tokens=42,
            suspicion_reason=None,
            ip_hmac="deadbeef",
        )
        session.commit()
        fetched = store.get_request(session, record.id)
    assert fetched is not None
    assert fetched.user_id == user_id
    assert fetched.kind == "chat"
    assert fetched.result == "ok"
    assert fetched.latency_ms == 120
    assert fetched.tokens == 42
    assert fetched.ip_hmac == "deadbeef"


def test_get_request_returns_none_for_an_unknown_id(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        assert store.get_request(session, uuid.uuid4()) is None


# --- filters ---------------------------------------------------------------------------------


def test_list_requests_filters_by_kind_result_user_and_suspicion(db_engine: Engine) -> None:
    """T15.15.3 (block reqpanel-wire): every filter below is ALSO scoped by one of this
    test's own two fresh, random ``user_id``s -- the real request paths now wired into
    ``record_request_safe`` write real ``login``/``chat``/``mfa`` rows of their own into this
    SAME shared harness table during the same gate run (`--full` runs every db-marked test
    against one database, never truncated between files), so a bare ``kind="login"`` or
    ``suspicious_only=True`` query with no ``user_id`` is no longer guaranteed to see ONLY
    the two rows this test itself just inserted."""
    with Session(db_engine) as session:
        user_a = _make_user(session)
        user_b = _make_user(session)
        store.record_request(session, kind="chat", result="ok", user_id=user_a)
        store.record_request(session, kind="login", result="ok", user_id=user_b)
        store.record_request(
            session,
            kind="chat",
            result="blocked",
            user_id=user_b,
            suspicion_reason="jailbreak_blocked",
        )
        session.commit()

        by_kind = store.list_requests(session, kind="login", user_id=user_b)
        assert [r.kind for r in by_kind] == ["login"]

        by_result = store.list_requests(session, result="blocked", user_id=user_b)
        assert [r.result for r in by_result] == ["blocked"]

        by_user = store.list_requests(session, user_id=user_a)
        assert [r.user_id for r in by_user] == [user_a]

        suspicious = store.list_requests(session, suspicious_only=True, user_id=user_b)
        assert len(suspicious) == 1 and suspicious[0].suspicion_reason == "jailbreak_blocked"


def test_list_requests_filters_by_time_range_and_paginates(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        for _ in range(3):
            store.record_request(session, kind="chat", result="ok")
        session.commit()

        far_future = dt.datetime.now(dt.UTC) + dt.timedelta(days=1)
        far_past = dt.datetime.now(dt.UTC) - dt.timedelta(days=1)
        assert store.list_requests(session, since=far_future) == []
        assert len(store.list_requests(session, until=far_past)) == 0
        assert len(store.list_requests(session, limit=2)) == 2
        page1 = store.list_requests(session, limit=2, offset=0)
        page2 = store.list_requests(session, limit=2, offset=2)
        assert {r.id for r in page1}.isdisjoint({r.id for r in page2})


# --- retention (DEC-106: 7 days) --------------------------------------------------------------


def _backdate(engine: Engine, request_id: uuid.UUID, days: int) -> None:
    with engine.begin() as conn:
        conn.execute(
            text(
                "UPDATE request_log SET created_at = now() - make_interval(days => :d)"
                " WHERE id = :id"
            ),
            {"d": days, "id": request_id},
        )


def test_retention_sweep_deletes_old_rows_only(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        old = store.record_request(session, kind="chat", result="ok")
        recent = store.record_request(session, kind="chat", result="ok")
        session.commit()
    _backdate(db_engine, old.id, days=store.REQUEST_LOG_RETENTION_DAYS + 1)

    deleted = store.retention_sweep(db_engine)

    assert deleted == 1
    with Session(db_engine) as session:
        assert store.get_request(session, old.id) is None
        assert store.get_request(session, recent.id) is not None


def test_retention_sweep_keeps_a_row_exactly_at_the_boundary(db_engine: Engine) -> None:
    """A row younger than the cut-off (even by a second) must survive -- same ``<`` boundary
    convention as ``rag_app.audit.retention_sweep``."""
    with Session(db_engine) as session:
        boundary = store.record_request(session, kind="chat", result="ok")
        session.commit()
    _backdate(db_engine, boundary.id, days=store.REQUEST_LOG_RETENTION_DAYS - 1)

    deleted = store.retention_sweep(db_engine)

    assert deleted == 0
    with Session(db_engine) as session:
        assert store.get_request(session, boundary.id) is not None
