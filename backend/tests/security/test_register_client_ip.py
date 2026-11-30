"""DEBT-074 (high, production): ``register()`` used to score signup velocity on the raw
connection address (``http.client.host``) instead of the signed client IP
(``rag_app.api.deps._client_ip``). On Azure the backend has internal ingress only, so every
registration arrives from the BFF's single shared address: before this fix, any 5 sign-ups in
an hour -- by anyone, trivially scriptable -- blocked ALL registrations for up to an hour,
making the per-IP anti-Sybil check in ``rag_app.risk`` meaningless.

These tests exercise the real ``/auth/register`` route end to end (not just ``rag_app.risk``/
``_client_ip`` in isolation, which ``test_risk.py``/``test_client_ip.py`` already cover) through
a signed ``X-SecRAG-Client-IP`` header, so a regression back to the raw connection address
fails here, not just in a unit test of a function nobody calls from the route any more."""

from __future__ import annotations

import uuid

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from httpx import Response
from sqlalchemy import Engine

from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.client_ip import CLIENT_IP_HEADER, sign_client_ip
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.risk import SignupTracker

pytestmark = [pytest.mark.db, pytest.mark.security]

BASE_URL = "https://testserver"
KEY = "k" * 36
PATH = "/auth/register"


@pytest.fixture()
def api_env(db_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Engine:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", "l" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")  # best-effort emailer: no real network, no jitter
    monkeypatch.setenv("CLIENT_IP_HMAC_KEYS", KEY)
    return db_engine


def _client() -> TestClient:
    """A dedicated app per test, with its OWN ``SignupTracker`` **instance** that persists
    across every call this one test makes (unlike ``test_register_timing.py``'s/
    ``test_client_tampering.py``'s override, which hands FastAPI the *class* itself --
    FastAPI then calls it fresh on every single request, so velocity never accumulates at
    all; that is the right choice THERE, to deliberately disable the check their own many
    repeated calls would otherwise trip, but it is the opposite of what DEBT-074 needs
    tested). Also isolates each test from every OTHER register-calling test in the same
    `security-suite` run: `register()`'s own fallback path (no signed header) resolves to
    the SAME TestClient default connection address every time, and the real, process-wide
    `_signup_tracker` singleton would otherwise accumulate across files."""
    app = create_app()
    tracker = SignupTracker()
    app.dependency_overrides[get_signup_tracker] = lambda: tracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def _password() -> str:
    return "correct horse battery staple " + uuid.uuid4().hex[:6]


def _register(client: TestClient, header_value: str | None) -> Response:
    email = f"debt074-{uuid.uuid4().hex[:12]}@example.test"
    headers = {CLIENT_IP_HEADER: header_value} if header_value is not None else {}
    return client.post(PATH, json={"email": email, "password": _password()}, headers=headers)


def test_two_signed_client_ips_get_separate_signup_buckets(api_env: Engine) -> None:
    """DEBT-074 Done-when: 5 sign-ups from one signed client IP block further sign-ups from
    THAT ip, but a DIFFERENT signed client IP still has its own, untouched bucket -- separate
    buckets per real client, not one shared global one."""
    client = _client()
    ip_a = "203.0.113.10"
    ip_b = "203.0.113.20"

    for _ in range(5):
        response = _register(client, sign_client_ip(KEY, ip_a, "POST", PATH))
        assert response.status_code == 202, response.text

    blocked = _register(client, sign_client_ip(KEY, ip_a, "POST", PATH))
    assert blocked.status_code == 403

    # A DIFFERENT real client IP: its own bucket, still full -- proves the block above was
    # per-client, not a global one that would also have caught this request.
    still_allowed = _register(client, sign_client_ip(KEY, ip_b, "POST", PATH))
    assert still_allowed.status_code == 202, still_allowed.text


def test_an_unsigned_header_falls_back_to_the_connection_address(api_env: Engine) -> None:
    """No ``X-SecRAG-Client-IP`` header at all: ``_client_ip`` falls back to the connection
    address (here, the TestClient's own fixed address) -- proves ``register()`` really calls
    ``_client_ip`` (which falls back + records a security event), not a private copy, and that
    5 unsigned calls from "the same" (fallback) address still share one bucket."""
    client = _client()
    for _ in range(5):
        response = _register(client, None)
        assert response.status_code == 202, response.text
    blocked = _register(client, None)
    assert blocked.status_code == 403


def test_a_forged_header_does_not_let_an_attacker_claim_an_arbitrary_bucket(
    api_env: Engine,
) -> None:
    """A garbled/forged ``X-SecRAG-Client-IP`` must not let an attacker pick an arbitrary IP
    to dodge the real connection-address fallback bucket -- it is rejected by
    ``classify_client_ip_header`` and still resolves to the same fallback address as the
    unsigned case above (same bucket, still blocked after 5)."""
    client = _client()
    forged = "9.9.9.9|0|not-a-real-signature"
    for _ in range(5):
        response = _register(client, forged)
        assert response.status_code == 202, response.text
    blocked = _register(client, forged)
    assert blocked.status_code == 403


def test_the_block_applies_per_real_client_not_globally(api_env: Engine) -> None:
    """The actual DEBT-074 scenario: interleaving sign-ups from two different signed clients
    never makes one client's velocity count against the other's bucket."""
    client = _client()
    ip_a = "203.0.113.30"
    ip_b = "203.0.113.40"

    for _ in range(4):
        assert _register(client, sign_client_ip(KEY, ip_a, "POST", PATH)).status_code == 202
        assert _register(client, sign_client_ip(KEY, ip_b, "POST", PATH)).status_code == 202

    # Both clients are now at 4 recorded sign-ups each -- one more each still succeeds...
    assert _register(client, sign_client_ip(KEY, ip_a, "POST", PATH)).status_code == 202
    assert _register(client, sign_client_ip(KEY, ip_b, "POST", PATH)).status_code == 202
    # ...and the 6th from EITHER is blocked, independently.
    assert _register(client, sign_client_ip(KEY, ip_a, "POST", PATH)).status_code == 403
    assert _register(client, sign_client_ip(KEY, ip_b, "POST", PATH)).status_code == 403
