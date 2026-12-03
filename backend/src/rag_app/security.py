"""Password hashing (argon2) and token/hash helpers.

T15.2.5: ``create_token``/``decode_token`` (JWT) are REMOVED -- they had not been called
anywhere in the API since T12.5.3 removed the legacy Bearer path
(``rag_app.api.auth.get_current_user`` is cookie-only), and ``JWT_SECRET`` is no longer a
setting at all (``rag_app.config``). The Azure secret itself is left in place until the
promotion that ships this change is confirmed (TF28 — removing it from the environment
would break a rollback to the previous image, which still reads it)."""

from __future__ import annotations

import hashlib
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

_hasher = PasswordHasher()

_dummy_password_hash: str | None = None


def dummy_password_hash() -> str:
    """T12.4.1: a REAL argon2 hash of a fixed, never-issued password -- computed once per
    process (lazily, not at import time) and cached. ``login`` verifies against this hash
    when no account matches the submitted email, so the argon2 cost is paid on exactly the
    same code path whether the email exists or not: an attacker cannot time-distinguish
    "no such account" from "wrong password" (F3, user enumeration via timing, OWASP-A07).
    The random suffix only has to be stable within one process; it is never a real secret
    and never compared against a real password."""
    global _dummy_password_hash
    if _dummy_password_hash is None:
        _dummy_password_hash = _hasher.hash("not-a-real-account-" + secrets.token_hex(16))
    return _dummy_password_hash


def generate_verification_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    """SHA-256 hex of a token (store the hash, not the raw token)."""
    return hashlib.sha256(token.encode()).hexdigest()


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except VerifyMismatchError:
        return False
