"""FastAPI application factory and routes."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy import text
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from rag_app import __version__, audit, authz, csp_report, metrics, reranking, timing, wake, warmup
from rag_app.api import admin, auth, conversations, me_features
from rag_app.api import registry as feature_registry
from rag_app.api.body_limit import BodyLimitMiddleware
from rag_app.api.deps import (
    SessionDep,
    get_session_factory,
    load_block_ip_cache_at_startup,
    request_ip_is_blocked,
)
from rag_app.api.schemas import HealthResponse
from rag_app.config import Settings, check_dev_only_flags, get_settings, validate_api_settings
from rag_app.db.session import make_engine
from rag_app.keycheck import check_master_key_fingerprint
from rag_app.logsafe import install_log_redaction
from rag_app.rollout import require_rollout

logger = logging.getLogger("rag_app.api.app")


def startup_checks(settings: Settings) -> None:
    """Fail closed before serving anything, in this order (API only — never a Job):

    1. settings: DATABASE_URL, CSRF_SECRET/LOCKOUT_HMAC_SECRET length, DATA_MASTER_KEY is
       Fernet, ENV (T11.2.2; JWT_SECRET removed from this check entirely, T15.2.5);
    2. no development-only flag with ENV=prod (T11.0.10);
    3. the master key matches the database's fingerprint, stored on the first start only
       when every existing user key unwraps (T11.2.4, R5-5).
    """
    validate_api_settings(settings)
    check_dev_only_flags(settings)
    engine = make_engine(settings.database_url)
    try:
        check_master_key_fingerprint(engine, settings.data_master_key)
    finally:
        engine.dispose()


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Start-up checks (``startup_checks``): any failure aborts the start.

    Starts the Prometheus metrics server on its own internal port (T11.3.2) — never on
    this API port — only once the fail-closed checks above have passed. Then loads and
    warms up the ONE shared cross-encoder reranker (T11.4.1): the first real chat request
    pays no model-load/first-inference cost, because it is already resident by the time
    this coroutine yields and the app starts serving traffic.

    T13.13.1 (DEBT-061): fires a background warm-up embed to Ollama
    (``rag_app.warmup.trigger_warm_up``) BEFORE the (synchronous, blocking) reranker
    warm-up above -- order matters here, measured in the ADR (13-J4): Ollama is a
    SEPARATE Container App, also scaled to zero on Azure, and its own cold start (image
    pull/container start + loading ``bge-m3``) is the slowest single thing in the whole
    pipeline (~19.7s avg). Firing the background thread first lets Ollama's cold start run
    CONCURRENTLY with the full remainder of this backend's own start-up (reranker
    load/warm-up, everything else below) instead of only overlapping whatever tiny gap is
    left between "this backend is ready" and "a request's classify step reaches
    ``embed_query()``" -- the fix is a few lines, reordering costs nothing, and the
    overlap window this buys is exactly the reranker warm-up's own duration. This call
    returns immediately either way (it only starts a background thread): readiness/
    ``/health`` never waits on it, and a failure there is only logged, never raised here.

    T15.10.1 (DEC-076): every ``stage``-gated feature lifespan task
    (``rag_app.api.registry.active_lifespan_tasks``) runs last, AFTER the stack's own
    start-up above -- a dormant/retired feature's task never runs at all (the "no task" half
    of the dormant-code guarantee; its router is the other half, see ``create_app`` below).
    One feature's task failing is logged, never raised: a bug in one feature's own start-up
    work must not take the whole API down.

    DEBT-104: ``load_block_ip_cache_at_startup`` runs right after ``startup_checks`` (which
    has already proven the DB reachable) -- a process that was already blocking an IP before
    it restarted/scaled back up must not "forget" that block until an admin touches the
    switches API again. A ``TestClient`` used without ``with`` never runs this coroutine at
    all (Starlette only starts a lifespan on ``__enter__``), so every existing non-DB test
    keeps working unchanged -- see ``rag_app.api.deps``'s own module comment for the full
    "no DB hit per request" design.
    """
    settings = get_settings()
    startup_checks(settings)
    load_block_ip_cache_at_startup()
    metrics.start_metrics_server(settings.metrics_port, addr=settings.metrics_bind_addr)
    warmup.trigger_warm_up()
    reranking.get_shared_reranker().warm_up()
    preview_all = bool(getattr(app.state, "preview_all", False))
    for reg in feature_registry.active_lifespan_tasks(preview_all=preview_all):
        try:
            reg.task()
        except Exception:  # noqa: BLE001 - one feature's task must never abort the API start
            logger.exception("lifespan task failed for feature_id=%s", reg.feature_id)
    yield


# DEBT-104: the two k8s probe paths (`deploy/k8s/base/backend/deployment.yaml`'s own
# `readinessProbe`/`livenessProbe`, same unprefixed paths in Docker) -- kubelet/compose hit
# these directly, from the pod's own internal address, to decide whether to route traffic to
# or restart this process; they are an infrastructure concern, not a user-facing one, and an
# admin blocking an unrelated IP must never also decide whether this pod stays in the
# Service. `/health` never touches the DB at all (T16.2.1's own "liveness never checks
# dependencies" rule) -- exempting it here keeps that true unconditionally too.
_HEALTH_PROBE_PATHS = frozenset({"/health", "/health/ready"})


def _add_ip_block_enforcement(app: FastAPI) -> None:
    """DEBT-104: refuses a request from a currently-blocked IP with a plain 403 BEFORE
    authentication, rate limiting or any route handler runs -- added to the middleware stack
    before ``_add_security_headers`` below (Starlette's ``add_middleware`` inserts at the
    FRONT of its own list, so the LAST one added ends up OUTERMOST): this one must be the
    inner of the two, so a blocked response still passes back up through the security-headers
    middleware and carries the exact same headers every other response does, rather than
    bypassing it. Applies to every route mounted on this app, including a dormant feature
    only reachable in the preview-all test shape (``POST /stream/v2/chat``) -- it runs before
    FastAPI routing even decides whether a route exists, so "every route" needs no per-router
    wiring and nothing a future feature module registers can ever skip it."""

    @app.middleware("http")
    async def enforce_ip_block(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if request.url.path in _HEALTH_PROBE_PATHS:
            return await call_next(request)
        if request_ip_is_blocked(request):
            # Generic body, no detail leak (never confirms to a caller which check refused
            # it, or that IP-blocking exists at all) -- same shape as every other refusal in
            # this codebase (`authz.require_permission`'s own plain "forbidden").
            return JSONResponse({"detail": "forbidden"}, status_code=status.HTTP_403_FORBIDDEN)
        return await call_next(request)


# A JSON API never renders a document a browser should run anything in: nothing may load,
# nothing may frame it, no <base>/<form> can be injected into it. `frame-ancestors` is the
# modern replacement for X-Frame-Options (same effect); `default-src` does not cover
# `base-uri`/`form-action`/`frame-ancestors`, hence the explicit ones.
API_CSP = "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
# FastAPI's own interactive docs pages (only mounted with ENV=dev) load Swagger UI / ReDoc
# from a CDN and run an inline bootstrap script -- the strict policy above would blank them,
# so those few paths keep only the anti-framing directive.
DOCS_CSP = "frame-ancestors 'none'"
_DOCS_PATHS = frozenset({"/docs", "/docs/oauth2-redirect", "/redoc"})

# The values match the frontend's static headers (frontend/lib/securityHeaders.mjs) on
# purpose: the BFF forwards these backend headers to the browser on every /api/... response,
# and two different values for one header name would be ambiguous (a test pins the parity).
# HSTS is sent unconditionally: a browser ignores it on a plain-HTTP response (RFC 6797
# section 8.1), so it only takes effect when TLS terminates in front of this API -- no
# setting is needed to make it safe locally. No `preload`, same reason as the frontend.
# Cache-Control: no-store everywhere -- an authenticated JSON API returns only
# session-specific or already up-to-date data, nothing benefits from a cache.
_STATIC_SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
    ("Cache-Control", "no-store"),
)


def security_headers_for(path: str, *, docs_enabled: bool) -> list[tuple[str, str]]:
    """The exact header set every response on ``path`` carries."""
    csp = DOCS_CSP if docs_enabled and path in _DOCS_PATHS else API_CSP
    return [*_STATIC_SECURITY_HEADERS, ("Content-Security-Policy", csp)]


class SecurityHeadersMiddleware:
    """The same security headers on every API response, never only on the "interesting"
    routes. Pure ASGI (it rewrites ``http.response.start``), added as the OUTERMOST user
    middleware so a response produced by another middleware -- the body-size cap's 413 /
    silent 204, the IP block's 403 -- carries them too, not only a routed one. It never
    reads the request body, so the body cap's "nothing reads the body first" guarantee holds.

    Each header is SET (replacing any value a route already put there, e.g. a streaming
    route's ``Cache-Control: no-cache``), never appended: exactly one value per name.

    An unhandled exception's 500 is produced by Starlette's ``ServerErrorMiddleware``, which
    sits OUTSIDE every user middleware -- ``_add_unexpected_error_handler`` below covers that
    one."""

    def __init__(self, app: ASGIApp, *, docs_enabled: bool = False) -> None:
        self.app = app
        self.docs_enabled = docs_enabled

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers_to_set = security_headers_for(scope["path"], docs_enabled=self.docs_enabled)

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                message.setdefault("headers", [])
                headers = MutableHeaders(scope=message)
                for name, value in headers_to_set:
                    headers[name] = value
            await send(message)

        await self.app(scope, receive, send_with_headers)


def _add_security_headers(app: FastAPI, *, docs_enabled: bool) -> None:
    """Adds the middleware half only -- every response that reaches it gets the same
    headers. The unhandled-exception 500, produced by Starlette's ``ServerErrorMiddleware``
    OUTSIDE every user middleware, never reaches this one; ``_add_unexpected_error_handler``
    below carries the same header set on that path instead. Must be the LAST middleware
    added to ``app`` (outermost of the three user middlewares)."""
    app.add_middleware(SecurityHeadersMiddleware, docs_enabled=docs_enabled)


def _add_unexpected_error_handler(app: FastAPI) -> None:
    """T15.24.5 (V16.3.4, Repudiation): an otherwise-unhandled exception writes
    ``audit.EVENT_UNEXPECTED_ERROR`` (route + exception CLASS NAME, never ``str(exc)`` --
    which could echo back whatever triggered it) and increments a counter, then returns the
    same generic 500 ``ServerErrorMiddleware`` would have sent with no handler at all
    (``starlette.middleware.errors.ServerErrorMiddleware.error_response`` -- confirmed by
    reading that source: ``PlainTextResponse("Internal Server Error", status_code=500)``),
    but with the same security headers every other response carries -- this is the one
    response Starlette builds OUTSIDE every user middleware, so ``SecurityHeadersMiddleware``
    above never sees it on its own.

    Registering a handler for the bare ``Exception`` class wires it into Starlette's
    OUTERMOST ``ServerErrorMiddleware`` (handlers for ``HTTPException``/any other SPECIFIC
    exception type stay in the inner ``ExceptionMiddleware``, resolved first by MRO) -- a
    deliberately-raised ``HTTPException`` (a plain 403/404 from this app's own code) is
    handled there and NEVER reaches this function; see ``test_unexpected_error.py``'s
    negative control. ``ServerErrorMiddleware`` re-raises the exception after sending the
    response either way, so Uvicorn's own error logging and a test client's
    ``raise_server_exceptions`` are unaffected -- this only ADDS the audit/metric/header side
    effects, the client-visible status/body is unchanged."""

    @app.exception_handler(Exception)
    async def unexpected_error_handler(request: Request, exc: Exception) -> Response:
        try:
            route = request.scope.get("route")
            target = getattr(route, "path", None) or request.url.path
            factory = get_session_factory()
            with factory() as session:
                audit.record_event(
                    session,
                    audit.EVENT_UNEXPECTED_ERROR,
                    target=target,
                    result=type(exc).__name__,
                )
                session.commit()
        except Exception:  # noqa: BLE001 - the audit write must never mask the real 500
            logger.warning("failed to record EVENT_UNEXPECTED_ERROR", exc_info=True)
        metrics.UNEXPECTED_ERROR_TOTAL.inc()
        docs_enabled = bool(getattr(request.app.state, "docs_enabled", False))
        return PlainTextResponse(
            "Internal Server Error",
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            headers=dict(security_headers_for(request.url.path, docs_enabled=docs_enabled)),
        )


def create_app(*, preview_all: bool = False) -> FastAPI:
    """Builds the FastAPI app. ``preview_all`` (T15.10.1, DEC-076) selects the test shape:

    - ``False`` (default, every production/CI call) -- **prod-shape**: a feature registered
      ``stage="dormant"`` contributes no route at all (a request gets a plain 404, never a
      403 -- the route was never mounted); a ``stage="retired"`` one never does either.
    - ``True`` -- **preview-all**: every registered feature is mounted regardless of
      ``stage``, for the walkers/probes/e2e that must see the whole surface for review
      (``docs/DORMANT_FEATURES.md``'s "two test shapes"). Never set from live settings or
      exposed to a caller -- only tests and explicit review tooling pass it.

    A registration with ``security_control=True`` (``rag_app.api.registry``) is mounted on
    BOTH shapes unconditionally -- "security controls are never dormant".
    """
    # Query strings (the e-mail verification token) never reach the access log (T11.2.15).
    install_log_redaction()
    # Per-answer timing JSON lines actually reach stdout (T11.3.1; see install_timing_log).
    timing.install_timing_log()
    settings = get_settings()
    # T12.2.4 (E6, F7): interactive API docs only with ENV=dev -- `None` makes FastAPI skip
    # registering the route entirely (a 404, not an auth-gated one) with ENV=prod.
    docs_enabled = settings.env == "dev"
    app = FastAPI(
        title="SecRAG API",
        version=__version__,
        lifespan=lifespan,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )
    app.state.preview_all = preview_all
    app.state.docs_enabled = docs_enabled
    # Registered BEFORE the security-headers middleware so it ends up INSIDE it
    # (see `_add_ip_block_enforcement`'s own docstring) -- a blocked response still gets the
    # same security headers every other response does.
    _add_ip_block_enforcement(app)
    # Added LAST of these two, so it ends up the OUTER of the first two -- a too-large body
    # is rejected before the IP-block check or any route/background task ever sees it. Pure
    # ASGI, added via `add_middleware` (Starlette inserts at the front of its own list, so
    # the last one added wins the outermost slot -- same rule `_add_ip_block_enforcement`'s
    # docstring explains).
    app.add_middleware(BodyLimitMiddleware)
    # Added LAST of all three = outermost: it only rewrites the response start, never reads
    # the body, so the body cap above still runs before anything reads the body -- and its
    # 413/204, and the IP block's 403, carry the security headers too.
    _add_security_headers(app, docs_enabled=docs_enabled)
    # A genuinely unhandled exception still writes an audit event and carries the same
    # security headers -- independent of the three middlewares above (Starlette's
    # ServerErrorMiddleware, not the `http` middleware stack), so call order here does not
    # matter relative to them.
    _add_unexpected_error_handler(app)
    # T12.5.3: CORS removed entirely (the BFF-based frontend is the only caller, same-origin
    # server-to-server, never a browser preflight) -- the legacy Bearer-only frontend that
    # needed cross-origin access is gone (see `get_current_user` in `rag_app.api.auth`).
    #
    # T15.10.1 (DEC-076): every core router is registered through `feature_registry` --
    # exactly like a new feature would be -- rather than a plain `app.include_router(...)`.
    # All five are `stage="launched"` (always mounted, on both shapes): nothing about their
    # own behaviour changes here, this only routes them through the same mount point a
    # dormant feature's router is filtered at.
    feature_registry.register_router("auth", auth.router, stage="launched")
    # T12.5.2 (route walker): `/auth/me` and `DELETE /account` live in `rag_app.api.auth`,
    # which cannot import `rag_app.authz` itself (a module cycle -- `authz.require_permission`
    # needs `auth.CurrentUserDep`; see `authz.declare_permission`'s docstring). Both routes
    # already enforce authentication via `CurrentUserDep`; this only registers the
    # permission for the walker, there is nothing left to decide at request time.
    authz.declare_permission("GET", "/auth/me", "user:base")
    authz.declare_permission("DELETE", "/account", "user:base")
    # T15.2.1/T15.2.2: same reasoning -- CurrentUserDep alone already authenticates both;
    # this only registers them for the walker.
    authz.declare_permission("GET", "/account/sessions", "user:base")
    authz.declare_permission("POST", "/account/sessions/logout-everywhere", "user:base")
    # T15.9.2: same reasoning -- CurrentUserDep (+ require_csrf) already authenticates it;
    # this only registers it for the walker.
    authz.declare_permission("POST", "/auth/change-password", "user:base")
    # T15.24.1: same reasoning -- CurrentUserDep (+ require_csrf) already authenticates it;
    # this only registers it for the walker.
    authz.declare_permission("POST", "/auth/login/mfa", "user:base")
    feature_registry.register_router("conversations", conversations.router, stage="launched")
    feature_registry.register_router("csp-report", csp_report.router, stage="launched")
    feature_registry.register_router("wake", wake.router, stage="launched")
    feature_registry.register_router("admin", admin.router, stage="launched")
    # T15.10.6 (DEC-076): always mounted, on every shape -- this is the dormant-code
    # mechanism's OWN "what can I see" endpoint (/me/features), never itself subject to a
    # stage. security_control=True (same bypass every real security control uses) rather
    # than stage="launched" on purpose: it documents the INTENT (this endpoint is never
    # dormant, by what it IS) rather than relying on nobody ever flipping its stage later.
    feature_registry.register_router(
        "me-features", me_features.router, stage="launched", security_control=True
    )
    # T13.3.1: the defence lab's routes are registered ONLY when LAB_ENABLED is on -- the
    # default is off, and the start-up guard (check_dev_only_flags, called from `lifespan`
    # below) refuses to serve AT ALL with ENV=prod whatever this setting says, so a
    # production/Azure deployment never reaches a request against `/admin/lab/*` either way.
    # Conditional registration (rather than a permission check inside the route) means the
    # routes are genuinely ABSENT with the lab off -- a 404, not a 403. This is a SEPARATE,
    # dev-only layer from `stage` (X13: "dormant" vs "dev-only" are different mechanisms) --
    # left as a direct `app.include_router` deliberately, not routed through the feature
    # registry's `stage`.
    if settings.lab_enabled:
        from rag_app.api import lab as lab_routes

        app.include_router(lab_routes.router)

    # T15.10.1 (DEC-076): every module under `rag_app.api.features` self-registers its own
    # router(s)/lifespan task(s) as a side effect of being imported -- a brand-new feature is
    # a NEW FILE in that package, nothing here changes for it.
    feature_registry.discover_feature_modules()
    # One mount loop for everything registered (the five core routers above, imported in
    # that fixed order, plus whatever `rag_app.api.features` modules just self-registered,
    # in their import order) -- `mounted_routers` preserves registration order, so the five
    # core routers keep their original, pre-registry mount order unchanged; a dormant/
    # retired feature's router is simply absent from this list (never 403 -- never mounted).
    for reg in feature_registry.mounted_routers(preview_all=preview_all):
        # A router bound to a REGISTRY id via
        # `rollout_feature_id` gets `require_rollout` attached HERE, at mount time -- every
        # route of that router 404s (never 403, no existence leak) the moment the feature is
        # not enabled for the caller. `register_router` already refuses this combined with
        # `security_control=True`, so this never runs for a security control's own router.
        extra_dependencies = (
            [require_rollout(reg.rollout_feature_id)] if reg.rollout_feature_id else []
        )
        app.include_router(reg.router, dependencies=extra_dependencies)

    # T13.0.5: a consistent `tags=` on every route (not just the ones with an explicit
    # security dependency) — the `registry` gate step cross-checks every tag that shows up
    # anywhere in the app against `rag_app.features.REGISTRY`, so a brand-new, untagged (or
    # mistagged) router fails the gate instead of going unnoticed.
    @app.get("/health", response_model=HealthResponse, tags=["stack"])
    def health() -> HealthResponse:
        """Liveness: the process answers HTTP at all -- NEVER touches the DB/Ollama (T16.2.1,
        k8s livenessProbe). A transient dependency outage must never trigger a container
        restart storm; ``/health/ready`` below is the one that checks dependencies, and only
        the k8s readinessProbe (never liveness) acts on it by pulling the pod out of the
        Service. Unauthenticated, no rate limit, same as every other probe here (cheap,
        process-only, meant to be hit every few seconds)."""
        return HealthResponse(status="ok")

    @app.get("/health/ready", response_model=HealthResponse, tags=["stack"])
    def health_ready(session: SessionDep) -> HealthResponse:
        """Readiness: the backend's one real dependency, Postgres, is reachable right now
        (T16.2.1, k8s readinessProbe). A failure here pulls the pod out of the Service
        (no new traffic routed to it) without restarting the process -- the process itself
        may well be fine, only its DB connection is not, and a restart would not fix that."""
        try:
            session.execute(text("SELECT 1"))
        except Exception as exc:  # noqa: BLE001 - any DB failure means "not ready", not a 500
            raise HTTPException(status_code=503, detail="database unreachable") from exc
        return HealthResponse(status="ok")

    # T15.21.5 (guardrail-fix-1, DEC-119): the legacy, non-streaming `POST /chat` route was
    # removed entirely here -- the web BFF already refused to proxy it (nothing in the
    # shipped frontend ever called it), it had no per-user daily token budget
    # (`token_budget.py`'s own "Deferred" note, guardrail-confirm item 4), and `/chat/stream`
    # is the only real, production chat entry point. `get_answerer`/`get_answer_reserver`/
    # `AnswerFn`/`ReserveFn` (`api/deps.py`) and `ChatRequest`/`ChatResponse` (`api/schemas.py`)
    # existed only to serve this route and were removed with it; every backend test that
    # exercised it now exercises `/chat/stream` instead (`test_api.py`/`test_daily_cap.py`/
    # `test_chat_stream.py`).

    return app


app = create_app()
