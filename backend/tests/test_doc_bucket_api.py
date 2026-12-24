"""``/admin/doc-bucket/*`` HTTP surface (T17.3b.6, block docgen-bucket, dormant/X13): dormant-
by-default proof (same "two shapes" discipline as ``test_registry_dummy_feature.py``/
``test_data_export_api.py``), MFA step-up gate, CSRF gate, and the admin-override round
trip + audit -- all through the real routes, ``preview_all=True`` (the normal shape has
neither route at all, proved first below). Same test-harness conventions as
``test_switches_api.py``'s own ``_admin_headers`` (a session's ``mfa_verified_at`` is set
DIRECTLY, no TOTP round trip)."""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from rag_app.admin import create_admin
from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.config import get_settings
from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, csrf_token
from rag_app.db.models import User
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.quota import doc_bucket
from rag_app.risk import SignupTracker
from rag_app.security import hash_password
from rag_app.sessions import SESSION_COOKIE_NAME, create_session, set_mfa_verified

pytestmark = [pytest.mark.db, pytest.mark.security]

BASE_URL = "https://testserver"


@pytest.fixture(autouse=True)
def _master_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())


def _client(*, preview_all: bool = False) -> TestClient:
    app = create_app(preview_all=preview_all)
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def _admin_headers(db_engine: Engine, *, stepped_up: bool) -> dict[str, str]:
    """T15.24.1: ``ensure_mfa_enrolled`` is unconditional; ``stepped_up=False`` decays
    ``mfa_verified_at`` into the past rather than never setting it, so the login-MFA gate
    still passes and only the admin step-up check is exercised."""
    from conftest import ensure_mfa_enrolled

    creds_email = f"doc-bucket-admin-{uuid.uuid4().hex[:10]}@example.test"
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


def _make_target_user(db_engine: Engine) -> uuid.UUID:
    with Session(db_engine) as session:
        user = User(
            email=f"doc-bucket-target-{uuid.uuid4().hex[:10]}@example.test",
            password_hash=hash_password("correct horse battery staple"),
        )
        session.add(user)
        session.commit()
        return user.id


# --- dormant by default (X13) ------------------------------------------------------------------


def test_doc_bucket_routes_do_not_exist_in_the_normal_shape(db_engine: Engine) -> None:
    client = _client(preview_all=False)
    headers = _admin_headers(db_engine, stepped_up=True)
    target = _make_target_user(db_engine)
    get_res = client.get(f"/admin/doc-bucket/{target}", headers=headers)
    put_res = client.put(
        f"/admin/doc-bucket/{target}/web",
        headers=headers,
        json={"capacity": 5, "refill_seconds": 60},
    )
    assert get_res.status_code == 404
    assert put_res.status_code == 404


# --- GET (admin:read + MFA) ---------------------------------------------------------------------


def test_admin_doc_bucket_get_requires_mfa_step_up(db_engine: Engine) -> None:
    client = _client(preview_all=True)
    headers = _admin_headers(db_engine, stepped_up=False)
    target = _make_target_user(db_engine)
    response = client.get(f"/admin/doc-bucket/{target}", headers=headers)
    assert response.status_code == 403


def test_admin_doc_bucket_get_404_for_unknown_user(db_engine: Engine) -> None:
    client = _client(preview_all=True)
    headers = _admin_headers(db_engine, stepped_up=True)
    response = client.get(f"/admin/doc-bucket/{uuid.uuid4()}", headers=headers)
    assert response.status_code == 404


def test_admin_doc_bucket_get_returns_both_channels_with_defaults_when_unused(
    db_engine: Engine,
) -> None:
    client = _client(preview_all=True)
    headers = _admin_headers(db_engine, stepped_up=True)
    target = _make_target_user(db_engine)
    response = client.get(f"/admin/doc-bucket/{target}", headers=headers)
    assert response.status_code == 200, response.text
    body = response.json()
    by_channel = {b["channel"]: b for b in body["buckets"]}
    assert set(by_channel) == {"web", "mcp"}
    assert by_channel["web"]["exists"] is False
    assert by_channel["web"]["capacity"] == doc_bucket.DEFAULTS["normal"].capacity
    assert by_channel["mcp"]["capacity"] == doc_bucket.DEFAULTS["normal"].capacity


# --- PUT (admin:users + MFA + CSRF) --------------------------------------------------------------


def test_admin_doc_bucket_set_requires_csrf(db_engine: Engine) -> None:
    client = _client(preview_all=True)
    headers = _admin_headers(db_engine, stepped_up=True)
    no_csrf = {"Cookie": headers["Cookie"]}
    target = _make_target_user(db_engine)
    response = client.put(
        f"/admin/doc-bucket/{target}/web",
        headers=no_csrf,
        json={"capacity": 5, "refill_seconds": 60},
    )
    assert response.status_code == 403


def test_admin_doc_bucket_set_requires_mfa_step_up(db_engine: Engine) -> None:
    client = _client(preview_all=True)
    headers = _admin_headers(db_engine, stepped_up=False)
    target = _make_target_user(db_engine)
    response = client.put(
        f"/admin/doc-bucket/{target}/web",
        headers=headers,
        json={"capacity": 5, "refill_seconds": 60},
    )
    assert response.status_code == 403


def test_admin_doc_bucket_set_404_for_unknown_channel(db_engine: Engine) -> None:
    client = _client(preview_all=True)
    headers = _admin_headers(db_engine, stepped_up=True)
    target = _make_target_user(db_engine)
    response = client.put(
        f"/admin/doc-bucket/{target}/carrier-pigeon",
        headers=headers,
        json={"capacity": 5, "refill_seconds": 60},
    )
    assert response.status_code == 404


def test_admin_doc_bucket_set_rejects_invalid_limits(db_engine: Engine) -> None:
    client = _client(preview_all=True)
    headers = _admin_headers(db_engine, stepped_up=True)
    target = _make_target_user(db_engine)
    response = client.put(
        f"/admin/doc-bucket/{target}/web",
        headers=headers,
        json={"capacity": -1, "refill_seconds": 60},
    )
    assert response.status_code == 400


def test_admin_doc_bucket_set_rejects_unknown_fields(db_engine: Engine) -> None:
    """T12.3.6 mass-assignment defence (StrictModel): an unexpected field is rejected, never
    silently dropped."""
    client = _client(preview_all=True)
    headers = _admin_headers(db_engine, stepped_up=True)
    target = _make_target_user(db_engine)
    response = client.put(
        f"/admin/doc-bucket/{target}/web",
        headers=headers,
        json={"capacity": 5, "refill_seconds": 60, "tokens": 999},
    )
    assert response.status_code == 422


def test_admin_doc_bucket_set_then_get_round_trips_and_is_audited(db_engine: Engine) -> None:
    client = _client(preview_all=True)
    headers = _admin_headers(db_engine, stepped_up=True)
    target = _make_target_user(db_engine)

    set_response = client.put(
        f"/admin/doc-bucket/{target}/mcp",
        headers=headers,
        json={"capacity": 9, "refill_seconds": 120},
    )
    assert set_response.status_code == 200, set_response.text
    bucket = set_response.json()["bucket"]
    assert bucket["channel"] == "mcp"
    assert bucket["capacity"] == 9
    assert bucket["refill_seconds"] == 120
    assert bucket["tokens_available"] == 9  # freshly created, full

    get_response = client.get(f"/admin/doc-bucket/{target}", headers=headers)
    by_channel = {b["channel"]: b for b in get_response.json()["buckets"]}
    assert by_channel["mcp"]["capacity"] == 9
    assert by_channel["web"]["exists"] is False  # independent, untouched

    audit_response = client.get("/admin/audit/events", headers=headers)
    assert audit_response.status_code == 200, audit_response.text
    targets = [e["target"] for e in audit_response.json()["events"]]
    assert any(t is not None and t.startswith(f"doc_bucket_set:{target}:mcp") for t in targets)
