"""DEBT-104 (block ``block-ip-enforce``): an active ``accounts:block_ip:<hmac>`` switch
(set by ``/admin/requests``' "block IP" action or directly via ``/admin/switches``) is now
enforced in the request path -- a global middleware
(``rag_app.api.app._add_ip_block_enforcement``) refuses a blocked IP with a plain, generic
403 BEFORE authentication, rate limiting or any route handler runs, on every route
including ``/auth/*``, ``/chat/stream``, admin routes and the dormant ``/stream/v2/chat``.

**No DB needed for almost every test here.** The enforcement check
(``rag_app.api.deps.request_ip_is_blocked``) is a pure in-process cache read -- see that
module's own comment for why a DB hit per request would be both a real regression AND a
violation of this test suite's own global rule that a non-``db`` test never reaches a live
database (``backend/tests/conftest.py``'s ``_non_db_tests_never_reach_a_live_database``).
Tests below seed/clear the module-level cache directly, the same pattern
``test_wake.py``'s own ``_reset_wake_rate_limiter`` fixture already uses for a different
process-wide singleton in this same module."""

from __future__ import annotations

import datetime as dt
import uuid
from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from rag_app import audit
from rag_app.admin import create_admin
from rag_app.api import deps as deps_module
from rag_app.api.app import create_app
from rag_app.api.deps import get_session
from rag_app.client_ip import CLIENT_IP_HEADER, sign_client_ip
from rag_app.config import get_settings
from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, csrf_token
from rag_app.sessions import SESSION_COOKIE_NAME, create_session, set_mfa_verified

BASE_URL = "https://testserver"
CLIENT_IP_KEY = "k" * 36
LOCKOUT_SECRET = "l" * 40
BLOCKED_IP = "203.0.113.50"
OTHER_IP = "203.0.113.51"
TESTCLIENT_CONNECTION_ADDRESS = "testclient"  # Starlette TestClient's own default


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", LOCKOUT_SECRET)
    monkeypatch.setenv("CLIENT_IP_HMAC_KEYS", CLIENT_IP_KEY)


@pytest.fixture(autouse=True)
def _reset_block_ip_cache() -> None:
    """Process-wide singleton (same lazy shape as ``_wake_rate_limiter`` in this module) --
    reset before AND after every test so no leftover state survives into an unrelated
    later test file."""
    deps_module._block_ip_cache = None
    yield
    deps_module._block_ip_cache = None


def _seed(hmacs: dict[str, dt.datetime | None]) -> None:
    deps_module._block_ip_cache = hmacs


def _blocked_hmac(ip: str = BLOCKED_IP) -> str:
    return audit.ip_hmac(LOCKOUT_SECRET, ip)


def _signed(ip: str, method: str, path: str) -> dict[str, str]:
    return {CLIENT_IP_HEADER: sign_client_ip(CLIENT_IP_KEY, ip, method, path)}


def _client(*, preview_all: bool = False) -> TestClient:
    return TestClient(create_app(preview_all=preview_all), base_url=BASE_URL)


# --- blocked IP refused on representative routes, before auth/rate-limit/handlers ----------


@pytest.mark.parametrize(
    "method, path",
    [
        ("POST", "/auth/login"),
        ("POST", "/chat/stream"),
        ("GET", "/admin/switches"),
    ],
)
def test_blocked_ip_is_refused_on_representative_routes(method: str, path: str) -> None:
    """Fails on the old code (no enforcement at all): every one of these would otherwise
    answer its own normal unauthenticated status (401/422), never a 403 this early."""
    _seed({_blocked_hmac(): None})
    client = _client()
    response = client.request(method, path, headers=_signed(BLOCKED_IP, method, path), json={})
    assert response.status_code == 403
    assert response.json() == {"detail": "forbidden"}


def test_blocked_ip_is_refused_before_authentication_even_with_no_credentials_at_all() -> None:
    """``GET /admin/switches`` with no session cookie at all would normally answer 401
    (``CurrentUserDep``) -- getting 403 instead proves the block ran BEFORE that dependency,
    not merely that the request failed for some unrelated reason."""
    _seed({_blocked_hmac(): None})
    client = _client()
    response = client.get("/admin/switches", headers=_signed(BLOCKED_IP, "GET", "/admin/switches"))
    assert response.status_code == 403


def test_blocked_ip_is_refused_on_the_dormant_stream_v2_route_in_preview_all_shape() -> None:
    """The middleware runs before FastAPI routing even decides a route exists -- it covers a
    ``stage="dormant"`` feature's route too, with no per-router wiring."""
    _seed({_blocked_hmac(): None})
    client = _client(preview_all=True)
    response = client.post(
        "/stream/v2/chat", headers=_signed(BLOCKED_IP, "POST", "/stream/v2/chat"), json={}
    )
    assert response.status_code == 403


def test_unrelated_ip_is_not_refused_and_reaches_normal_routing() -> None:
    _seed({_blocked_hmac(): None})
    client = _client()
    path = "/this-route-does-not-exist"
    response = client.get(path, headers=_signed(OTHER_IP, "GET", path))
    assert response.status_code == 404  # reached real routing, not 403


def test_no_block_set_at_all_never_refuses_anything() -> None:
    client = _client()
    path = "/this-route-does-not-exist"
    response = client.get(path, headers=_signed(OTHER_IP, "GET", path))
    assert response.status_code == 404


# --- expiry: respected at lookup time, no extra cache refresh needed -----------------------


def test_expired_block_entry_is_not_treated_as_blocked() -> None:
    past = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=1)
    _seed({_blocked_hmac(): past})
    client = _client()
    path = "/this-route-does-not-exist"
    response = client.get(path, headers=_signed(BLOCKED_IP, "GET", path))
    assert response.status_code == 404


def test_not_yet_expired_block_entry_is_still_blocked() -> None:
    future = dt.datetime.now(dt.UTC) + dt.timedelta(hours=1)
    _seed({_blocked_hmac(): future})
    client = _client()
    path = "/this-route-does-not-exist"
    response = client.get(path, headers=_signed(BLOCKED_IP, "GET", path))
    assert response.status_code == 403


def test_no_expiry_means_blocked_forever_until_an_admin_clears_it() -> None:
    _seed({_blocked_hmac(): None})
    client = _client()
    path = "/this-route-does-not-exist"
    response = client.get(path, headers=_signed(BLOCKED_IP, "GET", path))
    assert response.status_code == 403


# --- health probes stay reachable regardless (T16.2.1) --------------------------------------


def test_health_stays_reachable_even_when_the_probes_own_address_is_blocked() -> None:
    """An unsigned request (no ``X-SecRAG-Client-IP``, the probe's own shape) resolves to
    the plain connection address -- block exactly that and ``/health`` must still answer."""
    _seed({_blocked_hmac(TESTCLIENT_CONNECTION_ADDRESS): None})
    client = _client()
    response = client.get("/health")
    assert response.status_code == 200


def test_health_ready_stays_reachable_even_when_blocked() -> None:
    app = create_app()
    app.dependency_overrides[get_session] = lambda: SimpleNamespace(execute=lambda *a, **k: None)
    deps_module._block_ip_cache = {_blocked_hmac(TESTCLIENT_CONNECTION_ADDRESS): None}
    client = TestClient(app, base_url=BASE_URL)
    response = client.get("/health/ready")
    assert response.status_code == 200


# --- a spoofed X-Forwarded-For from an untrusted hop cannot evade or frame another IP ------


def test_spoofed_x_forwarded_for_cannot_evade_a_real_block() -> None:
    """No valid signed ``X-SecRAG-Client-IP`` -> the real client IP resolves to the plain
    connection address ("testclient"), never to whatever ``X-Forwarded-For`` claims. Blocking
    "testclient" and sending a forged ``X-Forwarded-For`` claiming to be some unblocked IP
    must NOT let the request through -- this backend never reads that header at all."""
    _seed({_blocked_hmac(TESTCLIENT_CONNECTION_ADDRESS): None})
    client = _client()
    response = client.get("/this-route-does-not-exist", headers={"X-Forwarded-For": OTHER_IP})
    assert response.status_code == 403


def test_spoofed_x_forwarded_for_cannot_frame_another_ip() -> None:
    """Reverse direction: the real (unsigned) caller is NOT blocked; forging
    ``X-Forwarded-For`` to claim to be a genuinely-blocked victim IP must not get this
    innocent request refused either."""
    _seed({_blocked_hmac(): None})
    client = _client()
    response = client.get("/this-route-does-not-exist", headers={"X-Forwarded-For": BLOCKED_IP})
    assert response.status_code == 404


# --- cache internals: refresh on change, fail-open on a read failure, startup load ----------


def test_refresh_block_ip_cache_updates_the_module_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(deps_module, "active_blocked_ip_hmacs", lambda session: {"abc": None})
    deps_module.refresh_block_ip_cache(session=object())  # type: ignore[arg-type]
    assert deps_module._block_ip_cache == {"abc": None}


def test_refresh_block_ip_cache_failure_keeps_the_last_known_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on a naive implementation that lets the DB exception propagate and turn the
    caller's (admin action) response into a 500 just because the refresh itself failed."""
    deps_module._block_ip_cache = {"already-known": None}

    def _boom(session: object) -> dict[str, dt.datetime | None]:
        raise RuntimeError("could not connect to server")

    monkeypatch.setattr(deps_module, "active_blocked_ip_hmacs", _boom)
    deps_module.refresh_block_ip_cache(session=object())  # type: ignore[arg-type]
    assert deps_module._block_ip_cache == {"already-known": None}


def test_load_block_ip_cache_at_startup_populates_the_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FakeSession:
        def __enter__(self) -> _FakeSession:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

    monkeypatch.setattr(deps_module, "get_session_factory", lambda: _FakeSession)
    monkeypatch.setattr(deps_module, "active_blocked_ip_hmacs", lambda session: {"xyz": None})
    deps_module.load_block_ip_cache_at_startup()
    assert deps_module._block_ip_cache == {"xyz": None}


def test_load_block_ip_cache_at_startup_never_raises_even_on_total_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _boom() -> None:
        raise RuntimeError("database unreachable")

    monkeypatch.setattr(deps_module, "get_session_factory", _boom)
    deps_module.load_block_ip_cache_at_startup()  # must not raise
    assert deps_module._block_ip_cache is None


# --- end-to-end against a real DB: an admin can block AND unblock for real -----------------


def _admin_headers(db_engine: Engine, *, stepped_up: bool) -> dict[str, str]:
    """Same test-harness convention as ``test_switches_api.py``'s own helper of the same
    name: a session's ``mfa_verified_at`` is set DIRECTLY, no TOTP round trip.

    T15.24.1: ``ensure_mfa_enrolled`` is unconditional -- ``get_current_user``'s login-MFA
    gate now refuses EVERY route for an account with no enabled ``UserMfa`` record at all,
    regardless of ``stepped_up``. ``stepped_up=False`` stamps ``mfa_verified_at`` in the
    PAST (decayed past ``MFA_STEP_UP_TTL_MINUTES``) rather than never -- this session still
    satisfies the (non-decaying) login-MFA gate, so the 403 this helper's callers expect
    keeps coming from the ADMIN step-up check this test actually exercises, not from the
    broader login gate."""
    from conftest import ensure_mfa_enrolled

    creds_email = f"block-ip-admin-{uuid.uuid4().hex[:10]}@example.test"
    with Session(db_engine) as session:
        user = create_admin(session, creds_email, "correct horse battery staple 9")
        raw = create_session(session, user)
        ensure_mfa_enrolled(session, user.id)
        if stepped_up:
            set_mfa_verified(session, raw)
        else:
            set_mfa_verified(session, raw, now=dt.datetime.now(dt.UTC) - dt.timedelta(minutes=20))
        session.commit()
    csrf = csrf_token(get_settings().csrf_secret, raw)
    return {
        "Cookie": f"{SESSION_COOKIE_NAME}={raw}; {CSRF_COOKIE_NAME}={csrf}",
        CSRF_HEADER_NAME: csrf,
    }


@pytest.mark.db
def test_admin_can_block_then_unblock_an_ip_for_real(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """End-to-end against a real database, no manual cache seeding anywhere: setting
    ``accounts:block_ip:<hmac>`` through the generic ``/admin/switches`` API really refuses
    the victim's next request, and clearing it through that SAME generic API (never a
    special-case "unblock" action) really restores access -- proving
    ``refresh_block_ip_cache`` actually reads the DB correctly and that an admin is never
    locked into a block they set themselves on someone else's IP."""
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    victim_ip = "203.0.113.77"
    victim_hmac = audit.ip_hmac(get_settings().lockout_hmac_secret, victim_ip)
    switch_id = f"accounts:block_ip:{victim_hmac}"

    admin_client = TestClient(create_app(), base_url=BASE_URL)
    victim_client = TestClient(create_app(), base_url=BASE_URL)
    headers = _admin_headers(db_engine, stepped_up=True)
    probe_path = "/this-route-does-not-exist"
    victim_headers = _signed(victim_ip, "GET", probe_path)

    # Not blocked yet.
    assert victim_client.get(probe_path, headers=victim_headers).status_code == 404

    set_response = admin_client.post(
        "/admin/switches",
        headers=headers,
        json={"switch_id": switch_id, "category": "accounts", "mode": "on"},
    )
    assert set_response.status_code == 200, set_response.text
    assert set_response.json()["switch"]["enforced"] is True

    # Blocked for real now.
    blocked_response = victim_client.get(probe_path, headers=victim_headers)
    assert blocked_response.status_code == 403
    assert blocked_response.json() == {"detail": "forbidden"}

    # Admin can still unblock (same generic clear route every other switch uses).
    clear_response = admin_client.delete(f"/admin/switches/{switch_id}", headers=headers)
    assert clear_response.status_code == 200, clear_response.text

    # Unblocked for real again.
    assert victim_client.get(probe_path, headers=victim_headers).status_code == 404
