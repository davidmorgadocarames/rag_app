"""FE-M1 (bugs-now, 2026-12-23): ``rag_app.api.body_limit.BodyLimitMiddleware`` caps every
request body BEFORE a route handler (or FastAPI's own request parsing) ever sees it -- both
when the client declares an oversized ``Content-Length`` and when it sends a chunked body
with no declared length at all (the gap the old code had: ``csp_report``'s own pre-check only
fired when the header was present, and otherwise ``await request.body()`` buffered the
WHOLE body before any size check ran).

No DB needed: ``TestClient(create_app())`` used WITHOUT ``with`` never starts the lifespan
(same pattern as ``test_security_headers.py``).
"""

from __future__ import annotations

import asyncio

import pytest
from fastapi.testclient import TestClient

from rag_app.api.app import create_app
from rag_app.api.body_limit import (
    CSP_REPORT_BODY_LIMIT,
    DEFAULT_BODY_LIMIT,
    BodyLimitMiddleware,
)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ENV", raising=False)


def _client() -> TestClient:
    return TestClient(create_app())


def _chunked_body(total: int, chunk_size: int = 4096):
    sent = 0
    while sent < total:
        n = min(chunk_size, total - sent)
        yield b"x" * n
        sent += n


# --- Integration: declared Content-Length ---------------------------------------------


def test_default_route_rejects_a_declared_oversized_content_length() -> None:
    client = _client()
    response = client.post(
        "/auth/login",
        content=b'{"email":"a@example.com","password":"x"}',
        headers={"Content-Length": str(DEFAULT_BODY_LIMIT + 1)},
    )
    assert response.status_code == 413


def test_csp_report_has_a_tighter_cap_than_the_default() -> None:
    # csp_report's own docstring: a bad/oversized report is ALWAYS dropped as a silent 204,
    # "never a 500 or a 400 that could itself become a probe surface" -- the middleware must
    # not change that externally-visible contract, so this is 204, not 413.
    client = _client()
    declared = CSP_REPORT_BODY_LIMIT + 1
    assert declared < DEFAULT_BODY_LIMIT
    response = client.post(
        "/csp-report",
        content=b"{}",
        headers={"Content-Type": "application/csp-report", "Content-Length": str(declared)},
    )
    assert response.status_code == 204


# --- Integration: no declared length (chunked) -----------------------------------------


def test_a_chunked_body_with_no_content_length_is_still_capped() -> None:
    """The exact gap FE-M1 reports: no ``Content-Length`` header at all, so the old
    pre-check in ``csp_report`` never ran, and ``await request.body()`` would have buffered
    the whole oversized body first. Still a silent 204 (see the test above), never a 413 --
    the memory-bound fix must not change this route's own "always 204" contract."""
    client = _client()
    oversized = CSP_REPORT_BODY_LIMIT + 4096
    response = client.post(
        "/csp-report",
        content=_chunked_body(oversized),
        headers={"Content-Type": "application/csp-report"},
    )
    assert response.status_code == 204


def test_a_chunked_body_within_the_cap_still_reaches_the_route() -> None:
    client = _client()
    body = b'{"csp-report": {"violated-directive": "img-src", "blocked-uri": ""}}'

    def one_chunk():
        yield body

    response = client.post(
        "/csp-report",
        content=one_chunk(),
        headers={"Content-Type": "application/csp-report"},
    )
    assert response.status_code == 204  # reached the route's own 204, not blocked


# --- Unit: the middleware stops reading once the cap is passed -------------------------


def test_the_middleware_stops_reading_the_stream_once_the_cap_is_passed() -> None:
    """Proves the fix is bounded-memory, not "buffer everything, then reject": once the
    running total exceeds the limit the middleware must send 413 and return WITHOUT pulling
    every remaining chunk from ``receive()``."""
    limit = 100
    chunks = [b"a" * 60, b"b" * 60, b"c" * 60, b"d" * 60]  # far more than `limit` in total
    pulled = 0

    async def fake_app(scope, receive, send):  # pragma: no cover - must never be called
        raise AssertionError("the app must not be invoked once the body exceeds the cap")

    async def fake_receive():
        nonlocal pulled
        chunk = chunks[pulled]
        pulled += 1
        return {
            "type": "http.request",
            "body": chunk,
            "more_body": pulled < len(chunks),
        }

    sent: list[dict] = []

    async def fake_send(message):
        sent.append(message)

    middleware = BodyLimitMiddleware(fake_app)
    # Patch the module-level default so this test does not depend on the real 64 KiB cap.
    import rag_app.api.body_limit as body_limit_module

    original = body_limit_module.DEFAULT_BODY_LIMIT
    body_limit_module.DEFAULT_BODY_LIMIT = limit
    try:
        scope = {"type": "http", "path": "/some/other/route", "headers": []}
        asyncio.run(middleware(scope, fake_receive, fake_send))
    finally:
        body_limit_module.DEFAULT_BODY_LIMIT = original

    # 60 + 60 = 120 > 100: the middleware must reject after the SECOND chunk, never reading
    # the third or fourth.
    assert pulled == 2
    assert sent[0]["status"] == 413


def test_the_middleware_rejects_on_the_declared_length_without_calling_receive_at_all() -> None:
    async def fake_app(scope, receive, send):  # pragma: no cover
        raise AssertionError("the app must not be invoked")

    async def fake_receive():  # pragma: no cover
        raise AssertionError("receive() must not be called when Content-Length alone proves it")

    sent: list[dict] = []

    async def fake_send(message):
        sent.append(message)

    middleware = BodyLimitMiddleware(fake_app)
    scope = {
        "type": "http",
        "path": "/auth/login",
        "headers": [(b"content-length", str(DEFAULT_BODY_LIMIT + 1).encode())],
    }
    asyncio.run(middleware(scope, fake_receive, fake_send))
    assert sent[0]["status"] == 413


def test_the_csp_report_path_gets_a_silent_204_from_the_middleware_itself_never_a_413() -> None:
    async def fake_app(scope, receive, send):  # pragma: no cover
        raise AssertionError("the app must not be invoked")

    async def fake_receive():  # pragma: no cover
        raise AssertionError("receive() must not be called when Content-Length alone proves it")

    sent: list[dict] = []

    async def fake_send(message):
        sent.append(message)

    middleware = BodyLimitMiddleware(fake_app)
    scope = {
        "type": "http",
        "path": "/csp-report",
        "headers": [(b"content-length", str(CSP_REPORT_BODY_LIMIT + 1).encode())],
    }
    asyncio.run(middleware(scope, fake_receive, fake_send))
    assert sent[0]["status"] == 204
    assert sent[1]["body"] == b""


def test_non_http_scopes_pass_through_untouched() -> None:
    called = False

    async def fake_app(scope, receive, send):
        nonlocal called
        called = True

    middleware = BodyLimitMiddleware(fake_app)
    asyncio.run(middleware({"type": "lifespan"}, lambda: None, lambda _msg: None))
    assert called is True
