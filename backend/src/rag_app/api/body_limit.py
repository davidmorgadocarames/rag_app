"""A pure-ASGI request-body size cap, enforced before any route handler (or even FastAPI's
own request parsing) ever runs.

Without this, a handler that calls ``await request.body()`` (``rag_app.csp_report``, every
Pydantic JSON body on ``/auth/login``, ``/auth/register`` etc.) buffers the ENTIRE incoming
body in memory before any size check of its own can run -- and when the client sends no
``Content-Length`` (a chunked body, which an HTTP/1.1 client is always free to send), there
is nothing to check against up front at all. An anonymous POST to an unauthenticated,
CSRF-exempt route like ``/csp-report`` can therefore send an arbitrarily large chunked body
and OOM a backend replica before any route-level logic -- rate limiting included -- gets a
chance to see it.

This middleware fixes both gaps the same way, for every route (``csp_report``'s own
``MAX_BODY_BYTES`` pre-check stays as a second, route-local layer -- defense in depth, not
redundant: it is the one that actually proves this cap to a reader of that file alone):

- a declared ``Content-Length`` over the cap is rejected with ``413`` before ``receive()`` is
  even awaited once -- the route's handler, and the DB-touching background task some of them
  queue, never run at all;
- with no declared length, the body is read ahead (not forwarded to the app) up to
  ``limit + 1`` bytes: once the running total exceeds the cap the connection is rejected with
  ``413`` and nothing further is read from the client, so memory use is always bounded by the
  cap, not by whatever the client chooses to send. A body that stays within the cap is
  replayed to the wrapped app unchanged -- only in-cap bodies are ever buffered.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from starlette.types import ASGIApp, Message, Receive, Scope, Send

# CSP reports are small JSON blobs (a handful of short fields) -- matches
# ``rag_app.csp_report.MAX_BODY_BYTES``, kept as a separate constant here on purpose (this
# module must not import a route module, or vice versa).
CSP_REPORT_BODY_LIMIT = 8 * 1024
# Every other JSON body this API accepts today is a handful of short fields (credentials,
# TOTP codes, a chat message, an admin form) -- generous headroom over any real one. No route
# needs more: there is no file-upload route mounted today (``docgen-bucket`` is dormant).
DEFAULT_BODY_LIMIT = 64 * 1024

BODY_LIMIT_OVERRIDES: dict[str, int] = {"/csp-report": CSP_REPORT_BODY_LIMIT}


def _limit_for(path: str) -> int:
    return BODY_LIMIT_OVERRIDES.get(path, DEFAULT_BODY_LIMIT)


async def _send_413(send: Send) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": 413,
            "headers": [(b"content-type", b"application/json")],
        }
    )
    await send({"type": "http.response.body", "body": b'{"detail":"request body too large"}'})


class BodyLimitMiddleware:
    """Raw ASGI middleware (not ``BaseHTTPMiddleware``): it must see and control the body
    stream directly, before Starlette/FastAPI build a ``Request`` around it."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        limit = _limit_for(scope.get("path", ""))
        for name, value in scope.get("headers", []):
            if name.lower() == b"content-length":
                try:
                    declared = int(value)
                except ValueError:
                    break
                if declared > limit:
                    await _send_413(send)
                    return
                break

        buffered: list[bytes] = []
        total = 0
        while True:
            message: Message = await receive()
            if message["type"] != "http.request":
                # e.g. an early client disconnect mid-body: forward as-is, nothing to cap.
                buffered_app: Callable[[], Awaitable[Message]] = _replay(buffered, message)
                await self.app(scope, buffered_app, send)
                return
            chunk = message.get("body", b"") or b""
            total += len(chunk)
            if total > limit:
                await _send_413(send)
                return
            buffered.append(chunk)
            if not message.get("more_body", False):
                break

        await self.app(scope, _replay(buffered, None), send)


def _replay(chunks: list[bytes], tail: Message | None) -> Callable[[], Awaitable[Message]]:
    """A ``receive`` replacement that first hands back the already-buffered body chunks (one
    message per original chunk, matching their original ``more_body`` boundary), then ``tail``
    if any, then falls through to an idle ``http.disconnect`` forever -- the real ``receive``
    is never called again once the body has been fully consumed here."""
    queue = list(chunks)

    async def receive() -> Message:
        if queue:
            chunk = queue.pop(0)
            return {"type": "http.request", "body": chunk, "more_body": bool(queue)}
        nonlocal tail
        if tail is not None:
            message, tail = tail, None
            return message
        return {"type": "http.disconnect"}

    return receive
