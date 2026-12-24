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

- a declared ``Content-Length`` over the cap is rejected before ``receive()`` is even awaited
  once -- the route's handler, and the DB-touching background task some of them queue, never
  run at all;
- with no declared length, the body is read ahead (not forwarded to the app) up to
  ``limit + 1`` bytes: once the running total exceeds the cap the connection is rejected and
  nothing further is read from the client, so memory use is always bounded by the cap, not by
  whatever the client chooses to send. A body that stays within the cap is replayed to the
  wrapped app unchanged -- only in-cap bodies are ever buffered.

The rejection itself is a ``413`` for every route EXCEPT ``/csp-report`` (``SILENT_REJECT_PATHS``
below): that route's own contract is to never distinguish a bad body from a good one at the
HTTP level (see its own docstring), so an over-cap body there gets the same silent 204 the
route itself would have returned.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from starlette.types import ASGIApp, Message, Receive, Scope, Send

# CSP reports are small JSON blobs (a handful of short fields) -- matches
# ``rag_app.csp_report.MAX_BODY_BYTES``, kept as a separate constant here on purpose (this
# module must not import a route module, or vice versa).
CSP_REPORT_BODY_LIMIT = 8 * 1024
# Every other JSON body this API accepts today is a handful of short fields (credentials,
# TOTP codes, a chat message, an admin form) -- generous headroom over any real one. No
# currently-mounted route needs more: there is no file-upload route live today.
DEFAULT_BODY_LIMIT = 64 * 1024

BODY_LIMIT_OVERRIDES: dict[str, int] = {"/csp-report": CSP_REPORT_BODY_LIMIT}

# rag_app.csp_report's own docstring: that route never returns "a 500 or a 400 that could
# itself become a probe surface" for a malformed/oversized/wrongly-typed body -- a hostile or
# buggy report is always dropped silently as its own ``_NO_CONTENT`` (204, no body). This
# middleware enforces the SAME cap at the ASGI level (bounded-memory, see the module
# docstring) but must not change that route's externally-visible contract: an over-cap body
# there gets the same silent 204 the route itself would have returned, never a 413.
SILENT_REJECT_PATHS = frozenset({"/csp-report"})


def _limit_for(path: str) -> int:
    return BODY_LIMIT_OVERRIDES.get(path, DEFAULT_BODY_LIMIT)


async def _reject(send: Send, path: str) -> None:
    if path in SILENT_REJECT_PATHS:
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})
        return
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

        path = scope.get("path", "")
        limit = _limit_for(path)
        for name, value in scope.get("headers", []):
            if name.lower() == b"content-length":
                try:
                    declared = int(value)
                except ValueError:
                    break
                if declared > limit:
                    await _reject(send, path)
                    return
                break

        buffered: list[bytes] = []
        total = 0
        while True:
            message: Message = await receive()
            if message["type"] != "http.request":
                # e.g. an early client disconnect mid-body: forward as-is, nothing to cap.
                buffered_app: Callable[[], Awaitable[Message]] = _replay(buffered, message, receive)
                await self.app(scope, buffered_app, send)
                return
            chunk = message.get("body", b"") or b""
            total += len(chunk)
            if total > limit:
                await _reject(send, path)
                return
            buffered.append(chunk)
            if not message.get("more_body", False):
                break

        await self.app(scope, _replay(buffered, None, receive), send)


def _replay(
    chunks: list[bytes], tail: Message | None, real_receive: Receive
) -> Callable[[], Awaitable[Message]]:
    """A ``receive`` replacement that first hands back the already-buffered body chunks (one
    message per original chunk, matching their original ``more_body`` boundary), then ``tail``
    if any. Once that replay is exhausted, every further call passes straight through to
    ``real_receive`` -- never a synthesized ``http.disconnect``. A route that keeps `receive`
    alive for the rest of the connection needs this: ``StreamingResponse`` under the ASGI
    spec version this app's server reports (< 2.4) races a background
    ``listen_for_disconnect(receive)`` against the body being streamed out and cancels the
    whole response the moment that call returns anything with type ``http.disconnect`` -- so
    faking one here as soon as the request body is consumed would silently truncate every
    SSE/streaming response (chat, the admin export) behind this middleware to zero bytes. A
    real client disconnect is still reported correctly because it comes from
    ``real_receive`` itself."""
    queue = list(chunks)

    async def receive() -> Message:
        if queue:
            chunk = queue.pop(0)
            return {"type": "http.request", "body": chunk, "more_body": bool(queue)}
        nonlocal tail
        if tail is not None:
            message, tail = tail, None
            return message
        return await real_receive()

    return receive
