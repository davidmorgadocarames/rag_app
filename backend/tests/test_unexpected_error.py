"""The global exception handler (T15.24.5, V16.3.4, block asvs-audit): a genuinely
unhandled exception writes ``audit.EVENT_UNEXPECTED_ERROR`` (route + exception class, never
the message) and still returns the SAME generic 500 the app returned with no handler at all;
a deliberately-raised ``HTTPException`` (an ordinary 401/404) never reaches it."""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from rag_app import audit
from rag_app.api.app import create_app
from rag_app.db.models import AuditEvent

pytestmark = pytest.mark.db


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ENV", raising=False)


def _client_with_a_boom_route(marker: str) -> TestClient:
    app = create_app()

    @app.get("/__test_unexpected_error_boom")
    def _boom() -> None:
        raise RuntimeError(f"secret-detail-{marker}")

    return TestClient(app, raise_server_exceptions=False)


def _unexpected_error_count(db_engine: Engine) -> int:
    with Session(db_engine) as session:
        return session.scalar(
            select(func.count())
            .select_from(AuditEvent)
            .where(AuditEvent.event_type == audit.EVENT_UNEXPECTED_ERROR)
        )


def test_an_unhandled_exception_still_returns_the_old_generic_500() -> None:
    """Client-visible outcome unchanged -- same body/status Starlette's own default 500
    handler already returned with NO handler installed at all."""
    client = _client_with_a_boom_route(str(uuid.uuid4()))
    response = client.get("/__test_unexpected_error_boom")
    assert response.status_code == 500
    assert response.text == "Internal Server Error"


def test_an_unhandled_exception_writes_one_audit_event_without_the_message(
    db_engine: Engine,
) -> None:
    marker = str(uuid.uuid4())
    client = _client_with_a_boom_route(marker)
    before = _unexpected_error_count(db_engine)
    response = client.get("/__test_unexpected_error_boom")
    assert response.status_code == 500
    after = _unexpected_error_count(db_engine)
    assert after == before + 1
    with Session(db_engine) as session:
        row = session.scalar(
            select(AuditEvent)
            .where(AuditEvent.event_type == audit.EVENT_UNEXPECTED_ERROR)
            .order_by(AuditEvent.created_at.desc())
        )
    assert row is not None
    assert row.result == "RuntimeError"
    assert row.target == "/__test_unexpected_error_boom"
    assert marker not in (row.result or "")
    assert marker not in (row.target or "")


def test_an_ordinary_404_never_writes_an_unexpected_error_event(db_engine: Engine) -> None:
    """Negative control: Starlette's own 404 (no matching route) must never reach the
    global handler -- it is handled entirely inside FastAPI's routing, long before
    ServerErrorMiddleware ever sees an exception."""
    client = TestClient(create_app())
    before = _unexpected_error_count(db_engine)
    response = client.get("/__this_route_does_not_exist")
    assert response.status_code == 404
    assert _unexpected_error_count(db_engine) == before


def test_an_ordinary_401_never_writes_an_unexpected_error_event(db_engine: Engine) -> None:
    """Negative control: an authenticated-route 401 (a deliberately-raised ``HTTPException``)
    never reaches the global handler either -- see ``_add_unexpected_error_handler``'s own
    docstring for why (FastAPI's inner ``ExceptionMiddleware`` resolves it by MRO first)."""
    client = TestClient(create_app())
    before = _unexpected_error_count(db_engine)
    response = client.get("/auth/me")
    assert response.status_code == 401
    assert _unexpected_error_count(db_engine) == before
