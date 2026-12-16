"""Mid-rotation write guard wiring (gaps-sec fix, 2026-12-15;
``docs/adr/adr_phase15_security_advanced.md`` ~865-870): every write path that can insert
(or, for MFA re-enrolment, update) a ``user_keys``/``user_mfa`` row must refuse (503) while
``rag_app.keyrewrap_guard.rotation_in_progress`` reports a rotation running, BEFORE touching
the database for its own business logic. These are direct, no-DB unit tests of the route
FUNCTIONS (not full HTTP calls -- `register`/`admin_create_user`/`mfa_enroll` all need real
auth/CSRF/DB plumbing that is irrelevant here): the guard check is the route's own FIRST
statement, so a ``None`` placeholder for every other parameter never gets touched once
``rotation_in_progress`` is monkeypatched to ``True``.

Each of these fails on the pre-fix code two ways: (a) `monkeypatch.setattr` itself raises
``AttributeError`` because the module being patched never imported `rotation_in_progress` at
all, and (b) even patched in by hand, the OLD function bodies never called it, so they would
proceed into their real logic and raise some OTHER error (or succeed) instead of the
expected ``HTTPException(503)``.

DA-gaps-sec-3 (2026-12-16): the operator CLI ``rag_app.admin.create_verified_user`` (used by
``admin create``/``demo-account``) gets the SAME probe -- see
``test_create_verified_user_refuses_during_a_rotation`` below. Unlike the HTTP routes it
raises ``rag_app.admin.RotationInProgressError`` (a plain Python exception, not an
``HTTPException`` -- this module has no HTTP layer), still before touching the database for
its own ``existing email`` check.
"""

from __future__ import annotations

import pytest
from cryptography.fernet import Fernet
from fastapi import HTTPException


def _register_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """T13.0.6's own "no DB" invariant means `register` must reach the rotation guard
    WITHOUT a live database -- open signup (skips the invite reservation, which needs a
    real session) and a risk check forced to pass (`is_high_risk` stubbed) get there using
    only in-memory settings."""
    from rag_app.api import auth

    monkeypatch.setattr(auth, "is_high_risk", lambda score: False)
    monkeypatch.setattr(auth, "_client_ip", lambda http: "203.0.113.1")
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("AUTH_ALLOW_OPEN_SIGNUP", "true")


class _FakeRegisterRequest:
    email = "someone@example.test"
    invite = None


class _FakeTracker:
    def count(self, ip: str) -> int:  # noqa: ARG002
        return 0


def test_register_refuses_during_a_rotation(monkeypatch: pytest.MonkeyPatch) -> None:
    from rag_app.api import auth

    _register_env(monkeypatch)
    monkeypatch.setattr(auth, "rotation_in_progress", lambda session: True)
    with pytest.raises(HTTPException) as exc_info:
        auth.register(
            request=_FakeRegisterRequest(),  # type: ignore[arg-type]
            http=None,  # type: ignore[arg-type]
            session=None,  # type: ignore[arg-type]
            tracker=_FakeTracker(),  # type: ignore[arg-type]
        )
    assert exc_info.value.status_code == 503


def test_admin_create_user_refuses_during_a_rotation(monkeypatch: pytest.MonkeyPatch) -> None:
    from rag_app.api import admin

    monkeypatch.setattr(admin, "rotation_in_progress", lambda session: True)
    with pytest.raises(HTTPException) as exc_info:
        admin.admin_create_user(request=None, admin=None, session=None)  # type: ignore[arg-type]
    assert exc_info.value.status_code == 503


def test_mfa_enroll_refuses_during_a_rotation(monkeypatch: pytest.MonkeyPatch) -> None:
    from rag_app.api import admin

    monkeypatch.setattr(admin, "rotation_in_progress", lambda session: True)
    with pytest.raises(HTTPException) as exc_info:
        admin.mfa_enroll(user=None, http=None, session=None, request=None)  # type: ignore[arg-type]
    assert exc_info.value.status_code == 503


def test_register_proceeds_normally_when_no_rotation_is_running(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sanity check the other way: a ``False`` probe must NOT short-circuit -- `register`
    must reach its NEXT real check instead of stopping at the guard (proves the guard does
    not over-block). Here `is_high_risk` is left UNSTUBBED and the email is a disposable one
    (DEC-023-era `rag_app.risk`), so a real, natural 403 from the risk check -- not a mocked
    one -- is the convenient DB-free second checkpoint to observe."""
    from rag_app.api import auth

    # Deliberately NOT `_register_env` -- `is_high_risk` stays the REAL function here, so a
    # genuinely disposable email produces its own, natural 403.
    monkeypatch.setattr(auth, "rotation_in_progress", lambda session: False)
    monkeypatch.setattr(auth, "_client_ip", lambda http: "203.0.113.1")
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("AUTH_ALLOW_OPEN_SIGNUP", "true")

    class _FakeDisposableRequest:
        email = "attacker@mailinator.com"  # a real disposable domain -- a genuine 403
        invite = None

    with pytest.raises(HTTPException) as exc_info:
        auth.register(
            request=_FakeDisposableRequest(),  # type: ignore[arg-type]
            http=None,  # type: ignore[arg-type]
            session=None,  # type: ignore[arg-type]
            tracker=_FakeTracker(),  # type: ignore[arg-type]
        )
    # 403 (signup blocked by risk check), never 503 -- the guard let it through.
    assert exc_info.value.status_code == 403


def test_create_verified_user_refuses_during_a_rotation(monkeypatch: pytest.MonkeyPatch) -> None:
    """DA-gaps-sec-3: fails on old code -- ``create_verified_user`` never called
    ``rotation_in_progress`` at all, so it would proceed straight into
    ``session.scalar(...)`` (the existing-email check) and blow up on the ``None`` session
    placeholder instead of raising ``RotationInProgressError`` first."""
    from rag_app import admin

    monkeypatch.setattr(admin, "rotation_in_progress", lambda session: True)
    with pytest.raises(admin.RotationInProgressError):
        admin.create_verified_user(
            session=None,  # type: ignore[arg-type]
            email="someone@example.test",
            password="correct horse battery staple",
            role="user",
        )
