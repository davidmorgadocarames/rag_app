"""Fixtures scoped to ``backend/tests/security/`` only (never the root suite -- see this
fixture's own docstring for why that scoping matters)."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _auth_allow_open_signup_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """T15.9.1 (DEC-072 = E1 + D1): closed signup is now AUTH_MODE's default behaviour --
    without this, every pre-existing security-suite test that registers a real account
    through ``POST /auth/register`` (directly, or indirectly through a login/MFA/session
    helper that calls it first) would need an individual edit. One autouse default
    instead: every test under THIS directory gets ``AUTH_ALLOW_OPEN_SIGNUP=true`` (the
    dev/test-only escape hatch, ``rag_app.config``) unless it explicitly overrides the env
    var itself -- which ``test_auth_modes.py`` does, for its own closed-signup assertions.

    **Deliberately scoped to ``backend/tests/security/`` only, NOT the root
    ``backend/tests/conftest.py``**: an earlier version of this fixture lived at the root
    and broke several UNRELATED tests that construct a bare, ``ENV=prod`` ``Settings()``
    directly for their own purposes (``test_env_guard.py``'s dev-only-flag registry tests,
    ``test_daily_cap.py``, ``test_embed_timeout.py``) -- pydantic-settings reads the
    (now ambient) ``AUTH_ALLOW_OPEN_SIGNUP`` env var for ANY field those tests did not
    explicitly override, tripping ``check_dev_only_flags``'s ``ENV=prod`` refusal on a
    flag those tests never meant to touch at all. The handful of root-level files outside
    ``security/`` that DO call ``/auth/register`` (``test_log_hygiene.py``,
    ``test_risk.py``, ``test_erasure.py``) get their own local, narrowly-scoped override
    instead."""
    monkeypatch.setenv("AUTH_ALLOW_OPEN_SIGNUP", "true")
