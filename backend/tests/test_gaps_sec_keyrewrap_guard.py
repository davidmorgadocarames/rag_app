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
"""

from __future__ import annotations

import pytest
from cryptography.fernet import Fernet
from fastapi import HTTPException


def test_register_refuses_during_a_rotation(monkeypatch: pytest.MonkeyPatch) -> None:
    from rag_app.api import auth

    monkeypatch.setattr(auth, "rotation_in_progress", lambda session: True)
    with pytest.raises(HTTPException) as exc_info:
        auth.register(request=None, http=None, session=None, tracker=None)  # type: ignore[arg-type]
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
    not over-block, using the "no open public signup" refusal as a convenient, DB-free
    second checkpoint to observe)."""
    from rag_app.api import auth

    monkeypatch.setattr(auth, "rotation_in_progress", lambda session: False)
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.delenv("AUTH_ALLOW_OPEN_SIGNUP", raising=False)

    class _FakeRequest:
        invite = None

    with pytest.raises(HTTPException) as exc_info:
        auth.register(request=_FakeRequest(), http=None, session=None, tracker=None)  # type: ignore[arg-type]
    # 403 (signup blocked by risk check), never 503 -- the guard let it through.
    assert exc_info.value.status_code == 403
