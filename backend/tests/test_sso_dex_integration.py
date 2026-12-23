"""Real Dex integration test: unlike ``test_api_sso.py`` (same routes, same
preview-all shape, but every OIDC network call monkeypatched -- see that file's own
docstring), this file makes NO such patch. Discovery, the authorization-code exchange and
the ID token's RS256 signature verification against the IdP's own published JWKS all go
over a real network connection to a real, disposable Dex instance -- the ``sso-test``
compose profile (``docker-compose.yml``, ``scripts/dex/config.yaml``).

Skipped unless ``SSO_DEX_TEST_URL`` is set (``backend/tests/conftest.py``'s ``dex`` marker
handling); ``SECRAG_REQUIRE_DEX_TESTS=1`` turns a missing/unreachable Dex into a hard
failure instead of a silent skip -- only ``scripts/gate.sh``'s ``sso-dex`` step sets either.

Drives Dex's ``mock`` connector (``scripts/dex/config.yaml``) by appending
``connector_id=mock`` to the SAME authorization URL this app's own ``sso_login`` route
builds -- the one connector-selection click a real deployment's IdP choice screen would
otherwise need (that screen is the IdP's own UI, out of this app's scope). Dex's mock
connector returns a FIXED identity (``kilgore@kilgore.trout``, ``email_verified: true``,
``groups: ["authors"]``) over a real, RS256-signed token."""

from __future__ import annotations

import os
import socket
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from rag_app import sessions as session_service
from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.api.sso import STATE_COOKIE_NAME, STATE_COOKIE_PATH
from rag_app.db.models import Department, SsoGroupDepartmentMap, UserDepartment
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.risk import SignupTracker

pytestmark = [pytest.mark.db, pytest.mark.dex]

# Fixed by scripts/dex/config.yaml's own `issuer:` -- OIDC Discovery requires every
# endpoint in the discovery document to stay consistent with this one value.
DEX_ISSUER = "http://dex:5556/dex"
DEX_CLIENT_ID = "secrag-local-test"
REDIRECT_URI = "http://localhost:3000/api/auth/sso/callback"


def _client() -> TestClient:
    app = create_app(preview_all=True)
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url="https://testserver")


@pytest.fixture()
def dex_env(db_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Engine:
    from cryptography.fernet import Fernet

    secret = os.environ.get("SSO_DEX_TEST_CLIENT_SECRET", "")
    assert (
        secret
    ), "SSO_DEX_TEST_CLIENT_SECRET not set -- only scripts/gate.sh's sso-dex step sets it"
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", "l" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")
    monkeypatch.setenv("PROMETHEUS_URL", "")
    monkeypatch.setenv("SSO_OIDC_ISSUER_URL", DEX_ISSUER)
    monkeypatch.setenv("SSO_OIDC_CLIENT_ID", DEX_CLIENT_ID)
    monkeypatch.setenv("SSO_OIDC_CLIENT_SECRET", secret)
    monkeypatch.setenv("SSO_OIDC_REDIRECT_URI", REDIRECT_URI)

    # "dex" only resolves inside Dex's own Docker network; the gate step publishes the
    # SAME port on loopback (`-p 127.0.0.1:5556:5556`) -- only the hostname needs
    # resolving, scoped to this one test process, never a system-wide /etc/hosts edit.
    real_getaddrinfo = socket.getaddrinfo

    def _resolve_dex(host: str, *args: object, **kwargs: object) -> object:
        return real_getaddrinfo("127.0.0.1" if host == "dex" else host, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(socket, "getaddrinfo", _resolve_dex)
    return db_engine


def _follow_to_code(authorization_url: str) -> tuple[str, str]:
    """Drives Dex's "mock" connector the same way a browser would click it, except the
    connector-selection click is skipped (see module docstring). Returns ``(code,
    returned_state)`` exactly as Dex would hand them to this app's own callback route."""
    url = authorization_url + "&connector_id=mock"
    # Every `location` Dex hands back below is an absolute PATH ("/dex/..."); joined
    # against the bare authority (never `DEX_ISSUER`'s own "/dex" path, which httpx would
    # otherwise prefix onto it a second time, "/dex/dex/...").
    dex_authority = f"{urlsplit(DEX_ISSUER).scheme}://{urlsplit(DEX_ISSUER).netloc}"
    with httpx.Client(follow_redirects=False, timeout=5.0, base_url=dex_authority) as http:
        step1 = http.get(url)
        assert step1.status_code == 302, step1.text
        step2 = http.get(step1.headers["location"])
        assert step2.status_code == 302, step2.text
        step3 = http.get(step2.headers["location"])
        assert step3.status_code in (302, 303), step3.text
        final = urlsplit(step3.headers["location"])
    params = parse_qs(final.query)
    return params["code"][0], params["state"][0]


def test_a_real_login_against_dex_resolves_the_group_claim_to_a_department(
    dex_env: Engine,
) -> None:
    with Session(dex_env) as session:
        department = Department(code="authors-dept", name="Authors", is_demo=False)
        session.add(department)
        session.flush()
        session.add(SsoGroupDepartmentMap(group_value="authors", department_id=department.id))
        session.commit()
        department_id = department.id

    client = _client()
    login_response = client.get("/auth/sso/login", follow_redirects=False)
    assert login_response.status_code == 302
    authorization_url = login_response.headers["location"]
    assert authorization_url.startswith(f"{DEX_ISSUER}/auth?")
    set_cookie = login_response.headers["set-cookie"]
    assert f"Path={STATE_COOKIE_PATH}" in set_cookie
    # Only the state cookie's VALUE is reused here (same pattern as test_api_sso.py's own
    # `client.cookies.set(...)`) -- the cookie's `Path` attribute itself is proven by the
    # assertion just above plus test_api_sso.py's own header check.
    cookie_value = set_cookie.split(f"{STATE_COOKIE_NAME}=", 1)[1].split(";", 1)[0]
    client.cookies.set(STATE_COOKIE_NAME, cookie_value)

    code, returned_state = _follow_to_code(authorization_url)

    callback_response = client.get(
        "/auth/sso/callback",
        params={"code": code, "state": returned_state},
        follow_redirects=False,
    )
    assert callback_response.status_code == 302, callback_response.text
    assert callback_response.headers["location"] == "/"
    assert session_service.SESSION_COOKIE_NAME in callback_response.headers.get("set-cookie", "")

    with Session(dex_env) as session:
        row = session.execute(select(UserDepartment.department_id)).first()
        assert row is not None and row[0] == department_id
