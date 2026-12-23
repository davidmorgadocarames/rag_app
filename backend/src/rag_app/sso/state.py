"""Short-lived login-attempt state: the PKCE verifier, OIDC nonce and the
CSRF-style ``state`` value for one in-flight login, carried in a signed, HttpOnly cookie
between ``GET /auth/sso/login`` and ``GET /auth/sso/callback`` -- no server-side storage.
The HMAC key is DERIVED from ``DATA_MASTER_KEY`` (fixed domain-separation label), never a
new raw secret setting -- same "a proven primitive, no new secret" posture as the rest of
this package."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

STATE_TTL_SECONDS = 600
_DOMAIN_LABEL = b"secrag-sso-state-v1"


class InvalidStateError(RuntimeError):
    """The login-attempt cookie is missing, expired, tampered with, or does not match the
    ``state`` the IdP echoed back. The message is shown to the caller, never the token."""


def _key(data_master_key: str) -> bytes:
    return hashlib.sha256(data_master_key.encode("utf-8") + _DOMAIN_LABEL).digest()


def pack(data_master_key: str, *, state: str, verifier: str, nonce: str) -> str:
    payload = {"s": state, "v": verifier, "n": nonce, "t": int(time.time())}
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    body = base64.urlsafe_b64encode(raw).decode("ascii")
    sig = hmac.new(_key(data_master_key), body.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def unpack(data_master_key: str, token: str, *, expected_state: str) -> tuple[str, str]:
    """Returns ``(verifier, nonce)`` once ``token`` verifies, is not expired, and
    ``expected_state`` matches -- otherwise raises :class:`InvalidStateError`."""
    try:
        body, sig = token.split(".", 1)
    except ValueError:
        raise InvalidStateError("malformed login-attempt state") from None
    expected_sig = hmac.new(_key(data_master_key), body.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        raise InvalidStateError("login-attempt state failed verification")
    try:
        payload = json.loads(base64.urlsafe_b64decode(body.encode("ascii")))
    except (ValueError, UnicodeDecodeError) as exc:
        raise InvalidStateError("malformed login-attempt state") from exc
    if time.time() - payload.get("t", 0) > STATE_TTL_SECONDS:
        raise InvalidStateError("login attempt expired -- start again")
    if not hmac.compare_digest(str(payload.get("s", "")), expected_state):
        raise InvalidStateError("state mismatch")
    return payload["v"], payload["n"]
