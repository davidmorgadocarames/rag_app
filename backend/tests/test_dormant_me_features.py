"""`GET /me/features` (T15.10.6, DEC-076): authenticated-only, lists only `stage ==
"launched"` features -- a dormant one is never in the response, not even as a placeholder
(the "no public feature list" rule applies to a logged-in caller too -- only LAUNCHED
features are the caller's business)."""

from __future__ import annotations

import uuid

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.api.me_features import ROUTE_PATH
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.features import REGISTRY
from rag_app.risk import SignupTracker

pytestmark = [pytest.mark.db, pytest.mark.security]

BASE_URL = "https://testserver"


@pytest.fixture()
def api_env(db_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Engine:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")
    # This file lives at backend/tests/ (root), not backend/tests/security/, so the
    # AUTH_ALLOW_OPEN_SIGNUP=true autouse fixture scoped to security/ does not apply here.
    # Same convention as test_log_hygiene.py / test_risk.py / test_erasure.py: a root-level
    # file that calls /auth/register sets its own override (DA-15-dormant-0).
    monkeypatch.setenv("AUTH_ALLOW_OPEN_SIGNUP", "true")
    return db_engine


def _client() -> TestClient:
    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def _register_and_login(client: TestClient, engine: Engine):  # noqa: ANN201
    """T15.24.1: every caller here just wants a plain, WORKING authenticated session (this
    file tests dormant-feature filtering, not MFA) -- MFA is satisfied directly in the DB
    (``ensure_mfa_enrolled`` + ``set_mfa_verified``, same test-harness convention as
    ``conftest.cookie_auth_headers``)."""
    from sqlalchemy.orm import Session

    from conftest import ensure_mfa_enrolled
    from rag_app.db.models import User
    from rag_app.sessions import SESSION_COOKIE_NAME, set_mfa_verified

    creds = {
        "email": f"me-features-{uuid.uuid4().hex[:10]}@example.test",
        "password": "correct horse battery staple " + uuid.uuid4().hex[:6],
    }
    register = client.post("/auth/register", json=creds)
    assert register.status_code == 202, register.text
    login = client.post("/auth/login", json=creds)
    assert login.status_code == 200, login.text
    raw = login.cookies.get(SESSION_COOKIE_NAME)
    assert raw
    with Session(engine) as session:
        user = session.query(User).filter_by(email=creds["email"]).one()
        ensure_mfa_enrolled(session, user.id)
        set_mfa_verified(session, raw)
        session.commit()
    return creds


def test_me_features_requires_authentication() -> None:
    client = _client()
    response = client.get(ROUTE_PATH)
    assert response.status_code == 401


def test_me_features_lists_only_launched_entries(api_env: Engine) -> None:
    client = _client()
    _register_and_login(client, api_env)
    response = client.get(ROUTE_PATH)
    assert response.status_code == 200
    body = response.json()
    returned_ids = {f["id"] for f in body["features"]}

    launched_ids = {e.id for e in REGISTRY if e.stage == "launched"}
    dormant_ids = {e.id for e in REGISTRY if e.stage == "dormant"}

    assert launched_ids, "no launched entry in the registry -- test is vacuous"
    assert dormant_ids, "no dormant entry in the registry -- test is vacuous"
    assert returned_ids == launched_ids
    assert not (returned_ids & dormant_ids)
    assert "rag-answer-cache" not in returned_ids  # the one real dormant feature today


def test_me_features_rows_carry_a_rollout_state(api_env: Engine) -> None:
    client = _client()
    _register_and_login(client, api_env)
    response = client.get(ROUTE_PATH)
    body = response.json()
    assert body["features"]
    for row in body["features"]:
        assert row["rollout"] in ("off", "percentage", "groups", "on")
