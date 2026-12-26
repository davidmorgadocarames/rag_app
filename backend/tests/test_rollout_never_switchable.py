"""A pinned, reviewed contract -- no registry entry whose
id starts with one of these prefixes, or is in this explicit pinned set, may EVER set
``FeatureEntry.switchable = True``. ``FeatureEntry.switchable`` defaults to ``False``
(fail-closed) -- this test exists to catch the moment someone widens it for a
security/privacy/stack/admin/quality control, or one of the explicitly pinned ids, by
mistake (never derived from any OTHER code -- a genuinely independent, hand-reviewed list)."""

from __future__ import annotations

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from rag_app.admin import create_admin
from rag_app.api.app import create_app
from rag_app.config import get_settings
from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, csrf_token
from rag_app.features import REGISTRY
from rag_app.sessions import SESSION_COOKIE_NAME, create_session, set_mfa_verified

pytestmark = pytest.mark.db

BASE_URL = "https://testserver"

NEVER_SWITCHABLE_PREFIXES: tuple[str, ...] = (
    "identity-",
    "privacy-",
    "abuse-",
    "browser-",
    "stack-",
    "admin-",
    "auth-",
    "azure-",
    "quality-",
)

# ids that do NOT fall under one of the prefixes above but are pinned individually, same
# "security control / never a product rollout target" reasoning (``data-export`` has no
# REGISTRY entry at all today -- pinned anyway so adding one later cannot quietly set
# ``switchable=True`` without a reviewer noticing this test).
NEVER_SWITCHABLE_PINNED_IDS: frozenset[str] = frozenset(
    {
        "rag-abstention",
        "rag-generation-groundedness",
        "assistant-conversational-core",
        "inactive-accounts",
        "data-export",
    }
)


@pytest.fixture(autouse=True)
def _master_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())


def _client() -> TestClient:
    app = create_app()
    return TestClient(app, base_url=BASE_URL)


def _admin_headers(db_engine: Engine) -> dict[str, str]:
    import uuid

    from sqlalchemy.orm import Session

    from conftest import ensure_mfa_enrolled

    creds_email = f"rollout-never-switchable-{uuid.uuid4().hex[:10]}@example.test"
    with Session(db_engine) as session:
        user = create_admin(session, creds_email, "correct horse battery staple 9")
        raw = create_session(session, user)
        ensure_mfa_enrolled(session, user.id)
        set_mfa_verified(session, raw)
        session.commit()
    csrf = csrf_token(get_settings().csrf_secret, raw)
    return {
        "Cookie": f"{SESSION_COOKIE_NAME}={raw}; {CSRF_COOKIE_NAME}={csrf}",
        CSRF_HEADER_NAME: csrf,
    }


def test_no_registry_entry_with_a_never_switchable_prefix_is_switchable() -> None:
    offenders = [
        entry.id
        for entry in REGISTRY
        if entry.switchable and entry.id.startswith(NEVER_SWITCHABLE_PREFIXES)
    ]
    assert offenders == []


def test_no_pinned_registry_entry_is_switchable() -> None:
    offenders = [
        entry.id
        for entry in REGISTRY
        if entry.switchable and entry.id in NEVER_SWITCHABLE_PINNED_IDS
    ]
    assert offenders == []


def test_pinned_ids_that_exist_today_are_still_real_registry_entries() -> None:
    """A canary against the pinned set silently going vacuous: at least the two ids this
    block's own brief names as "verified 5510fde" must still exist in the real registry."""
    registry_ids = {entry.id for entry in REGISTRY}
    assert "rag-abstention" in registry_ids
    assert "assistant-conversational-core" in registry_ids


def test_switchable_defaults_to_false_for_every_entry_that_does_not_opt_in() -> None:
    """Fail-closed by construction -- every entry added before this change (every
    entry today) stays non-switchable with zero code change."""
    assert all(not entry.switchable for entry in REGISTRY)


@pytest.mark.parametrize(
    "feature_id",
    ["identity-mfa", "privacy-asynchronous-erasure", "admin-api"],
)
def test_admin_post_rollout_for_a_security_control_returns_422(
    db_engine: Engine, feature_id: str
) -> None:
    """An admin must never be able to turn off MFA, erasure or the
    admin API itself through a rollout row."""
    client = _client()
    headers = _admin_headers(db_engine)
    response = client.post(
        "/admin/switches",
        headers=headers,
        json={"switch_id": f"rollout:{feature_id}", "category": "rollout", "mode": "off"},
    )
    assert response.status_code == 422, response.text


def test_rollout_eligible_feature_ids_never_includes_a_never_switchable_entry(
    db_engine: Engine,
) -> None:
    client = _client()
    headers = _admin_headers(db_engine)
    body = client.get("/admin/switches", headers=headers).json()
    eligible = set(body["rollout_eligible_feature_ids"])
    assert not (eligible & {"identity-mfa", "privacy-asynchronous-erasure", "admin-api"})
    for feature_id in eligible:
        assert not feature_id.startswith(NEVER_SWITCHABLE_PREFIXES)
        assert feature_id not in NEVER_SWITCHABLE_PINNED_IDS
