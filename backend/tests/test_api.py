"""API tests with stubbed dependencies (no DB/LLM needed)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from fastapi.testclient import TestClient

from rag_app.api.app import create_app
from rag_app.api.auth import get_current_user
from rag_app.api.deps import get_session


def test_health() -> None:
    client = TestClient(create_app())
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_health_is_liveness_only_no_db_dependency() -> None:
    """T16.2.1: /health (k8s livenessProbe) must answer even when the DB dependency
    override is set up to fail -- it never touches a session at all. Fails on pre-T16.2.1
    code that made /health itself check the DB (the exact regression this test guards)."""
    app = create_app()

    def _broken_session() -> Any:
        raise AssertionError("liveness must never resolve a DB session")

    app.dependency_overrides[get_session] = _broken_session
    client = TestClient(app)
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_health_ready_ok() -> None:
    """T16.2.1: /health/ready (k8s readinessProbe) is OK when the DB session can execute."""
    app = create_app()
    app.dependency_overrides[get_session] = lambda: SimpleNamespace(execute=lambda *a, **k: None)
    client = TestClient(app)
    response = client.get("/health/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_health_ready_fails_closed_when_db_unreachable() -> None:
    """T16.2.1: a DB failure makes /health/ready answer 503 (readiness fails, pod pulled
    out of the Service), never a 200 and never an unhandled 500. The failure happens at
    query time (``execute`` raising), matching a real "session built, connection refused"
    shape -- never at dependency-resolution time, which FastAPI would turn into a bare 500
    before this route's own try/except ever ran."""

    def _execute(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("could not connect to server")

    app = create_app()
    app.dependency_overrides[get_session] = lambda: SimpleNamespace(execute=_execute)
    client = TestClient(app)
    response = client.get("/health/ready")
    assert response.status_code == 503


# T15.21.5 (guardrail-fix-1, DEC-119): the legacy, non-streaming `POST /chat` route is gone
# (the web BFF already refused to proxy it). Its no-DB auth/validation tests move to
# `/chat/stream` below -- that route's own dependency chain (`CurrentUserDep`/
# `ChatStreamRequest`) still fails the SAME way (401 before any DB access with no session
# cookie; 422 from pydantic validation before the handler body runs) with `get_session`
# stubbed, exactly like `/chat`'s own version did. The two OTHER tests that used to live here
# (a stubbed 200 answer; N requests reusing the shared reranker) had no DB-free equivalent on
# `/chat/stream` (its handler needs a real conversation/user key) -- their guarantees are
# covered elsewhere without a stub: `test_reranking.py::
# test_get_shared_reranker_constructs_the_model_only_once_across_many_calls` proves the
# reuse directly, and `test_chat_stream.py`'s own DB-backed tests exercise the full
# stubbed-chat-client/citations-in-the-response shape already.


def test_chat_stream_requires_authentication() -> None:
    app = create_app()
    app.dependency_overrides[get_session] = lambda: None
    client = TestClient(app)

    response = client.post("/chat/stream", json={"question": "How do I prevent SQL injection?"})
    assert response.status_code == 401


def test_chat_stream_validation_rejects_empty_question() -> None:
    app = create_app()
    # T12.5.2: /chat/stream checks a permission (always user:base for a real account) --
    # the fake user needs a .role, not a bare object() any more.
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(role="user")
    # T15.14.1 (15-switches-wire): `require_chat_not_paused` is called EAGERLY as part of
    # dependency resolution, same as every other sub-dependency here, regardless of whether
    # the body ends up failing validation -- unlike the route's own `session: SessionDep`
    # FUNCTION parameter, which this test never used to need stubbing for because nothing
    # touched it before a body-validation error short-circuited the handler (a SQLAlchemy
    # `Session` object does not open a real connection just by being constructed). Stubbed
    # the same way `test_health_ready_ok` above stubs `get_session` -- a `.scalar()` that
    # returns `None` (no switch row) is read by `is_chat_paused_for` as "not paused".
    app.dependency_overrides[get_session] = lambda: SimpleNamespace(scalar=lambda *a, **k: None)
    client = TestClient(app)
    response = client.post("/chat/stream", json={"question": ""})
    assert response.status_code == 422
