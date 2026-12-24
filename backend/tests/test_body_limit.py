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
from starlette.responses import StreamingResponse

from rag_app.api.app import create_app
from rag_app.api.body_limit import (
    CSP_REPORT_BODY_LIMIT,
    DEFAULT_BODY_LIMIT,
    BodyLimitMiddleware,
    _replay,
)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ENV", raising=False)


@pytest.fixture(autouse=True)
def _no_live_database(monkeypatch: pytest.MonkeyPatch) -> None:
    """A well-formed ``/csp-report`` POST (the one test in this file that reaches the
    route's own 204 instead of being dropped earlier) schedules that route's background
    audit write, which opens its own engine from ``DATABASE_URL`` at call time -- same
    reason ``tests/test_csp_report.py`` pins this env var to a deliberately unreachable
    address rather than leaving it unset/absent: an unset var would fall back to the
    app's own dev-Postgres default, and an ambient value left over from an earlier test
    in the same process would let the write silently succeed against whatever database
    happens to be reachable, instead of failing closed as this file's own "no DB needed"
    docstring promises."""
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://x:x@127.0.0.1:1/x")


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


# --- Regression: a streaming response survives the middleware ----------------------------


async def _five_sse_events():
    for i in range(5):
        if i:
            # a real route always has at least one await between chunks (a DB fetch, a
            # model token, a flush) -- this is what gives the OTHER task (listen_for_disconnect,
            # racing against this one on the ASGI spec version this app's server reports in
            # production) a chance to run at all.
            await asyncio.sleep(0)
        yield f"event {i}\n".encode()


async def _streaming_app(scope, receive, send) -> None:
    response = StreamingResponse(_five_sse_events(), media_type="text/event-stream")
    await response(scope, receive, send)


def test_all_streamed_events_arrive_once_the_buffered_body_has_been_replayed() -> None:
    """The blocker this round fixes: once ``_replay`` has handed back the buffered request
    body, every later ``receive()`` must pass through to the real one -- never a synthesized
    ``http.disconnect``. Starlette's ``StreamingResponse`` races a background
    ``listen_for_disconnect(receive)`` against the body being streamed out; a fake disconnect
    handed out the moment the request body is exhausted wins that race and truncates the
    response. ``real_receive`` here blocks exactly like a live, still-open connection does
    (no disconnect has happened, so a real ASGI server never returns early) -- which is what
    makes the old code's fake disconnect observably wrong instead of merely racy."""
    middleware = BodyLimitMiddleware(_streaming_app)

    sent: list[dict] = []

    async def fake_send(message: dict) -> None:
        sent.append(message)

    body_sent = False

    async def fake_receive() -> dict:
        nonlocal body_sent
        if not body_sent:
            body_sent = True
            return {"type": "http.request", "body": b"hello", "more_body": False}
        await asyncio.Event().wait()  # a live connection: never returns on its own
        raise AssertionError("unreachable")  # pragma: no cover

    scope = {"type": "http", "path": "/stream", "headers": []}
    asyncio.run(asyncio.wait_for(middleware(scope, fake_receive, fake_send), timeout=5))

    body_chunks = [m["body"] for m in sent if m["type"] == "http.response.body"]
    assert b"".join(body_chunks) == "".join(f"event {i}\n" for i in range(5)).encode()


def test_replay_passes_a_real_disconnect_through_once_exhausted() -> None:
    """The fix must not go too far the other way: once the buffered body (and any `tail`)
    are used up, a genuine disconnect from the real ``receive`` must still reach the caller
    unchanged -- it is read from ``real_receive``, never swallowed or replaced."""
    calls = 0

    async def real_receive():
        nonlocal calls
        calls += 1
        return {"type": "http.disconnect"}

    receive = _replay([b"body"], None, real_receive)

    async def run() -> None:
        first = await receive()
        assert first == {"type": "http.request", "body": b"body", "more_body": False}
        assert calls == 0  # the buffered chunk must not touch the real receive at all

        second = await receive()
        assert second == {"type": "http.disconnect"}
        assert calls == 1  # ...but once exhausted, it must ask the real receive, exactly once

    asyncio.run(run())
