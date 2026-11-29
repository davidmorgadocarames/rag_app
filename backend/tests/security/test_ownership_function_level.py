"""Generated function-level authorisation suite (T15.1.2, OWASP-A01 Broken Access Control /
API-5 Broken Function Level Authorization) for the routes the T12.3.6 bare-probe matrix
(``rag_app.authz.PROTECTED_ROUTES``, ``test_client_tampering.py``) cannot reach: a route
that is path-parametrised and/or needs CSRF, declared with ``matrix=False`` (the admin
erasure purge-now/retry actions, the defence-lab run-one action).

Every one of today's ``matrix=False`` admin routes already has a hand-written 403 test
(``test_admin_api.py::test_a_plain_user_gets_403_on_every_erasure_action`` and its MFA
sibling, ``test_lab_api.py::test_lab_run_one_refuses_a_plain_user`` and its MFA sibling) --
this suite adds the GENERATED safety net the ``matrix=True`` routes already have via the
T12.3.6 matrix: a FUTURE admin route declared with ``matrix=False`` that forgets its own
hand-written 403 test is still caught here automatically, generated from
``rag_app.authz.DECLARED_PERMISSION_ROUTES``/``DECLARED_ROUTE_REQUIRES_MFA``, with no new
test code.

**Scope boundary (documented, not fixed here):** ``_dummy_path`` below only substitutes a
syntactically valid UUID for every ``{param}`` path segment (every current ``matrix=False``
admin route's own path parameter IS a UUID) and no route needing a request body is probed
here (today's matrix=False admin routes take none). A future matrix=False admin route with
a non-UUID path parameter, or one needing a request body to pass validation before its
permission dependency runs, would need either its own hand-written 403 test (same as today)
or a small addition below -- never silently un-covered, since this suite's own sanity
assertion fails loudly if the registered-route set it discovers is empty.
"""

from __future__ import annotations

import re
import uuid

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from rag_app.admin import create_admin
from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.authz import (
    DECLARED_PERMISSION_ROUTES,
    DECLARED_ROUTE_REQUIRES_MFA,
    PROTECTED_ROUTES,
)
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.features import iter_routes
from rag_app.risk import SignupTracker

pytestmark = [pytest.mark.db, pytest.mark.security]

BASE_URL = "https://testserver"
_PATH_PARAM_RE = re.compile(r"\{[^}]+\}")


def _client() -> TestClient:
    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def _credentials() -> dict[str, str]:
    return {
        "email": f"bfla-{uuid.uuid4().hex[:10]}@example.test",
        "password": "correct horse battery staple " + uuid.uuid4().hex[:6],
    }


def _register_and_login(client: TestClient):  # noqa: ANN201
    creds = _credentials()
    register = client.post("/auth/register", json=creds)
    assert register.status_code == 202, register.text
    login = client.post("/auth/login", json=creds)
    assert login.status_code == 200, login.text
    return login


def _csrf_header(response) -> dict[str, str]:  # noqa: ANN001
    from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME

    token = response.cookies.get(CSRF_COOKIE_NAME)
    assert token
    return {CSRF_HEADER_NAME: token}


def _dummy_path(path: str) -> str:
    """Every ``{param}`` segment of every current ``matrix=False`` admin route is a UUID
    path parameter -- a syntactically valid random one lets the request reach the
    permission dependency instead of 404ing on route matching first (see module
    docstring's scope boundary)."""
    return _PATH_PARAM_RE.sub(lambda _match: str(uuid.uuid4()), path)


def _mounted_matrix_false_admin_routes() -> list[tuple[str, str, str, bool]]:
    """``(method, path, permission, requires_mfa)`` for every route this app mounts that
    declares an ``admin:*`` permission but is NOT in the bare-probe matrix -- the gap this
    suite closes."""
    mounted = {
        (method, route.path)
        for route in iter_routes(create_app())
        if isinstance(route, APIRoute)
        for method in route.methods or set()
    }
    bare_probed = {(route.method, route.path) for route in PROTECTED_ROUTES}
    out: list[tuple[str, str, str, bool]] = []
    for (method, path), permission in DECLARED_PERMISSION_ROUTES.items():
        if (method, path) not in mounted or (method, path) in bare_probed:
            continue
        if not permission.startswith("admin:"):
            continue
        requires_mfa = DECLARED_ROUTE_REQUIRES_MFA.get((method, path), False)
        out.append((method, path, permission, requires_mfa))
    return out


@pytest.fixture()
def api_env(db_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Engine:
    from cryptography.fernet import Fernet

    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")
    return db_engine


def test_every_matrix_false_admin_route_refuses_a_plain_user(api_env: Engine) -> None:
    routes = _mounted_matrix_false_admin_routes()
    assert routes, "no matrix=False admin route found -- did the registry change shape?"
    client = _client()
    login = _register_and_login(client)
    csrf = _csrf_header(login)
    for method, path, _permission, _requires_mfa in routes:
        response = client.request(method, _dummy_path(path), headers=csrf)
        assert response.status_code == 403, (method, path, response.status_code, response.text)


def test_every_matrix_false_mfa_gated_admin_route_refuses_an_admin_without_stepup(
    api_env: Engine, db_engine: Engine
) -> None:
    routes = [route for route in _mounted_matrix_false_admin_routes() if route[3]]
    assert routes, "no MFA-gated matrix=False admin route found"
    email = f"bfla-admin-{uuid.uuid4().hex[:10]}@example.test"
    password = "correct horse battery staple " + uuid.uuid4().hex[:6]
    with Session(db_engine) as session:
        create_admin(session, email, password)
    client = _client()
    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    csrf = _csrf_header(login)
    for method, path, _permission, _requires_mfa in routes:
        response = client.request(method, _dummy_path(path), headers=csrf)
        assert response.status_code == 403, (method, path, response.status_code, response.text)
