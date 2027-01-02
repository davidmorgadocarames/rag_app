"""Backend surface reduction (T12.2.4, E6): docs/redoc/openapi gated to ``ENV=dev``,
security headers on every API response. CORS -- narrowed in 12a to the old frontend's
rollback needs -- was removed ENTIRELY in T12.5.3: the BFF-based frontend is the only
caller and never triggers a browser CORS preflight (same-origin, server-to-server).

No DB, no LLM: ``TestClient(create_app())`` used WITHOUT the ``with`` context manager never
runs the lifespan (Starlette only starts it on ``__enter__``), so these tests do not need the
full set of ``ENV=prod`` secrets (``CSRF_SECRET``, ``CLIENT_IP_HMAC_KEYS``, ...) -- the same
pattern ``test_api.py`` already relies on.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.responses import PlainTextResponse
from fastapi.testclient import TestClient
from httpx import Response

from rag_app.api import app as app_module
from rag_app.api.app import API_CSP, DOCS_CSP, create_app
from rag_app.api.body_limit import CSP_REPORT_BODY_LIMIT, DEFAULT_BODY_LIMIT

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    # ENV defaults to "prod" (JobSettings): tests that want "dev" set it explicitly below.
    monkeypatch.delenv("ENV", raising=False)


# --- T12.2.4 / F7: /docs, /redoc, /openapi.json only with ENV=dev ---------------------------


def test_docs_routes_are_served_with_env_dev(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "dev")
    client = TestClient(create_app())
    assert client.get("/docs").status_code == 200
    assert client.get("/redoc").status_code == 200
    assert client.get("/openapi.json").status_code == 200


def test_docs_routes_are_404_with_env_prod(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "prod")
    client = TestClient(create_app())
    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    assert client.get("/openapi.json").status_code == 404


# --- T12.2.4 / E6: security headers on every API response -----------------------------------


EXPECTED_HEADERS = {
    "strict-transport-security": "max-age=63072000; includeSubDomains",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
    "content-security-policy": API_CSP,
    "cache-control": "no-store",
}


def assert_security_headers(response: Response, *, csp: str = API_CSP) -> None:
    """Every expected header present EXACTLY once with the exact value (a duplicated
    header -- e.g. a route's own Cache-Control plus the middleware's -- would leave a
    browser to pick one)."""
    for name, value in {**EXPECTED_HEADERS, "content-security-policy": csp}.items():
        assert response.headers.get_list(name) == [value], (name, response.headers.get_list(name))


def _app_with_probe_routes() -> FastAPI:
    """The real app plus three test-only routes: a typed query param (a 422 on bad input),
    an unhandled exception (a 500 produced OUTSIDE every user middleware), and a route
    that sets its own Cache-Control/CSP (the middleware must replace, not duplicate)."""
    app = create_app()

    async def typed(n: int) -> dict[str, int]:
        return {"n": n}

    async def boom() -> None:
        raise RuntimeError("probe-only unhandled error")

    async def own_headers() -> PlainTextResponse:
        return PlainTextResponse(
            "x",
            headers={"Cache-Control": "no-cache", "Content-Security-Policy": "default-src *"},
        )

    app.add_api_route("/probe-typed", typed)
    app.add_api_route("/probe-boom", boom)
    app.add_api_route("/probe-own-headers", own_headers)
    return app


def test_api_csp_is_restrictive() -> None:
    directives = {d.strip() for d in API_CSP.split(";")}
    assert {
        "default-src 'none'",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
    } <= directives
    assert "unsafe-inline" not in API_CSP


def test_security_headers_present_on_an_ordinary_response() -> None:
    client = TestClient(create_app())
    response = client.get("/health")
    assert response.status_code == 200
    assert_security_headers(response)


def test_security_headers_present_even_on_a_404() -> None:
    client = TestClient(create_app())
    response = client.get("/this-route-does-not-exist")
    assert response.status_code == 404
    assert_security_headers(response)


def test_security_headers_present_on_a_405() -> None:
    client = TestClient(create_app())
    response = client.delete("/health")
    assert response.status_code == 405
    assert_security_headers(response)


def test_security_headers_present_on_a_422() -> None:
    client = TestClient(_app_with_probe_routes())
    response = client.get("/probe-typed", params={"n": "not-a-number"})
    assert response.status_code == 422
    assert_security_headers(response)


def test_security_headers_present_on_an_unhandled_500() -> None:
    """Starlette's ServerErrorMiddleware builds this response OUTSIDE every user
    middleware -- without the dedicated exception handler it carried none of the headers."""
    client = TestClient(_app_with_probe_routes(), raise_server_exceptions=False)
    response = client.get("/probe-boom")
    assert response.status_code == 500
    assert response.text == "Internal Server Error"
    assert "probe-only" not in response.text
    assert_security_headers(response)


def test_security_headers_present_on_the_body_cap_413() -> None:
    """The body-size cap answers before any route runs; its 413 still gets the headers."""
    client = TestClient(create_app())
    response = client.post(
        "/auth/login",
        content=b"x" * (DEFAULT_BODY_LIMIT + 1),
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 413
    assert_security_headers(response)


def test_security_headers_present_on_the_silent_csp_report_reject() -> None:
    client = TestClient(create_app())
    response = client.post(
        "/csp-report",
        content=b"x" * (CSP_REPORT_BODY_LIMIT + 1),
        headers={"content-type": "application/csp-report"},
    )
    assert response.status_code == 204
    assert_security_headers(response)


def test_security_headers_present_on_an_ip_block_403(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(app_module, "request_ip_is_blocked", lambda _request: True)
    client = TestClient(create_app())
    response = client.get("/auth/me")
    assert response.status_code == 403
    assert_security_headers(response)


def test_a_routes_own_header_is_replaced_never_duplicated() -> None:
    client = TestClient(_app_with_probe_routes())
    response = client.get("/probe-own-headers")
    assert response.status_code == 200
    assert_security_headers(response)


def test_docs_pages_keep_only_the_anti_framing_csp_in_dev(monkeypatch: pytest.MonkeyPatch) -> None:
    """Swagger UI / ReDoc load from a CDN and run an inline bootstrap: the strict API policy
    would blank them, so only those dev-only pages keep frame-ancestors alone. Every other
    path -- the OpenAPI JSON included -- still gets the strict policy, even in dev."""
    monkeypatch.setenv("ENV", "dev")
    client = TestClient(create_app())
    for path in ("/docs", "/redoc"):
        response = client.get(path)
        assert response.status_code == 200
        assert_security_headers(response, csp=DOCS_CSP)
    assert_security_headers(client.get("/openapi.json"))
    assert_security_headers(client.get("/health"))


def test_docs_paths_get_the_strict_csp_when_docs_are_not_mounted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ENV", "prod")
    client = TestClient(create_app())
    response = client.get("/docs")
    assert response.status_code == 404
    assert_security_headers(response)


def test_backend_static_headers_match_the_frontends() -> None:
    """The BFF forwards these backend headers on every /api/... response, where the
    frontend's own static headers (frontend/lib/securityHeaders.mjs) also apply: the values
    must be identical, or one header name would carry two different policies."""
    mjs = (REPO_ROOT / "frontend" / "lib" / "securityHeaders.mjs").read_text(encoding="utf-8")
    frontend = dict(re.findall(r'\{ key: "([^"]+)", value: "([^"]+)" \}', mjs))
    assert frontend, "could not parse frontend/lib/securityHeaders.mjs"
    for name, value in frontend.items():
        assert EXPECTED_HEADERS[name.lower()] == value, name


# --- T12.5.3 / F8: CORS removed entirely ------------------------------------------------------


def test_cors_is_removed_entirely_even_for_the_frontends_own_origin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No ``CORSMiddleware`` at all any more (contrast with 12a's narrowed-but-present
    allow-list): an ``OPTIONS`` preflight, even from the frontend's own configured origin,
    gets back a plain response with NO ``access-control-*`` header at all -- there is no
    middleware left to add one. (The BFF-based frontend never sends this preflight for
    real: same-origin, server-to-server -- this just proves the surface is gone.)"""
    monkeypatch.setenv("FRONTEND_ORIGIN", "http://localhost:3000")
    client = TestClient(create_app())
    response = client.options(
        "/auth/login",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert not any(h.lower().startswith("access-control-") for h in response.headers)


def test_cors_is_removed_entirely_for_a_foreign_origin_too(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FRONTEND_ORIGIN", "http://localhost:3000")
    client = TestClient(create_app())
    response = client.options(
        "/auth/login",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert not any(h.lower().startswith("access-control-") for h in response.headers)
