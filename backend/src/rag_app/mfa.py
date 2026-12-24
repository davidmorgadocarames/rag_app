"""TOTP admin MFA (T12.3.4/T12.3.5): secret generation/verification (RFC 6238, via
``pyotp``) and single-use recovery codes. No network call, no QR rendering here -- the
frontend renders the QR client-side from the ``otpauth://`` provisioning URI this module
builds (the secret itself never needs to touch a third-party service).

The TOTP secret is encrypted at rest with the master key (``rag_app.crypto.wrap_key`` /
``unwrap_key`` -- the SAME wrapping as a user's data key) before it is ever written to
``user_mfa.secret_encrypted``; it is never logged.

**Per-account lockout (T15.11.1, 12-attack review req C1).** The one exception to "no
network call" above: :func:`record_mfa_failure`/:func:`mfa_locked_until`/
:func:`clear_mfa_lockout` are a Postgres-backed counter, the SAME role for
``rag_app.api.admin``'s MFA verification routes that ``rag_app.lockout`` already plays for
``rag_app.api.auth.login`` -- X10 no-TOCTOU (one atomic ``INSERT ... ON CONFLICT DO
UPDATE``, never a SELECT then a separate UPDATE), same exponential back-off shape. Keyed
DIRECTLY by ``user_id`` (unlike ``rag_app.lockout``'s email-HMAC key): the caller is
already an AUTHENTICATED session (every MFA verification route requires one), so there is
no unregistered-address enumeration-safety reason to hash anything, and the row is bounded
one-per-user (``user_id`` is the primary key) -- it cascades away with the account
(``ON DELETE CASCADE``, migration 0016) and never needs its own retention sweep, unlike
``login_lockouts``' unbounded, HMAC-keyed table.

**"Finite MFA request budget" is this SAME mechanism**, not a second, separate budget:
the first ``MFA_LOCKOUT_THRESHOLD`` failures cost nothing (the account's finite free
budget, same wording as ``rag_app.lockout``'s own ``LOCKOUT_THRESHOLD`` docstring); the
next one locks, growing exponentially. Shared, PER ACCOUNT, by ``/account/mfa/step-up``
(``rag_app.api.admin.mfa_step_up``), ``/auth/login/mfa`` (``rag_app.api.auth.login_mfa``)
and ``DELETE /account``'s re-authentication (``rag_app.api.auth.delete_account``) -- a
deliberate choice, not an oversight: an attacker cannot dodge or reset the budget by
alternating between these routes against the same account. ``/account/mfa/confirm`` and
``/account/mfa/enroll``'s re-enrolment proof stay on the existing time-windowed
``_rate_limit_mfa`` token bucket only (self-reported boundary, unchanged from before this
block -- see the ADR)."""

from __future__ import annotations

import datetime as dt
import secrets
import uuid
from dataclasses import dataclass

import pyotp
from pyotp import utils as _pyotp_utils
from sqlalchemy import exists, or_, select, text, update
from sqlalchemy.orm import Session

from rag_app.db.models import MfaRecoveryCode, UserMfa
from rag_app.security import hash_token

ISSUER = "SecRAG"

# --- per-account MFA lockout (T15.11.1) ----------------------------------------------------

MFA_LOCKOUT_THRESHOLD = 5  # free attempts before any lock is applied (the "budget")
MFA_LOCKOUT_BASE_SECONDS = 30
MFA_LOCKOUT_MAX_SECONDS = 900  # 15 minutes, same cap as rag_app.lockout
MFA_LOCKOUT_RESET_AFTER_SECONDS = 3600  # an hour of silence resets the counter to zero


@dataclass(frozen=True)
class MfaLockoutState:
    failed_count: int
    locked_until: dt.datetime | None


# The atomic upsert (X10): every branch is a CASE inside the SAME statement, keyed on the
# CURRENT row's own `updated_at`/`failed_count` -- no SELECT anywhere in this function.
# Same template as `rag_app.lockout._RECORD_FAILURE_SQL`, keyed by `user_id` directly
# instead of an email HMAC (see the module docstring for why that is safe here).
_RECORD_MFA_FAILURE_SQL = """
    INSERT INTO mfa_lockouts (user_id, failed_count, locked_until, updated_at)
    VALUES (:user_id, 1, NULL, now())
    ON CONFLICT (user_id) DO UPDATE SET
        failed_count = CASE
            WHEN mfa_lockouts.updated_at < now() - make_interval(secs => :reset_after)
                THEN 1
            ELSE mfa_lockouts.failed_count + 1
        END,
        locked_until = CASE
            WHEN mfa_lockouts.updated_at < now() - make_interval(secs => :reset_after)
                THEN NULL
            WHEN mfa_lockouts.failed_count + 1 > :threshold THEN
                now() + make_interval(secs => LEAST(
                    :max_lock,
                    :base_lock * (2.0 ^ (mfa_lockouts.failed_count + 1 - :threshold))
                ))
            ELSE mfa_lockouts.locked_until
        END,
        updated_at = now()
    RETURNING failed_count, locked_until
"""


def record_mfa_failure(session: Session, user_id: uuid.UUID) -> MfaLockoutState:
    """Atomically count one more failed MFA-verification attempt against ``user_id`` and
    return the resulting state (X10 -- see the module docstring). Caller commits.

    Same alert-on-lock-only shape as ``rag_app.lockout.record_failed_login``: when this
    call is the one that SETS ``locked_until`` (never on every mere failure), it also
    records ONE ``rag_app.alerts.record_security_event_safe`` occurrence under the
    literal, storm-wide ``dedup_key="mfa_lockout"`` (never per-account -- no PII in the
    alert table) -- many different accounts' MFA lockouts in the same burst collapse into
    one deduped mail. The import is deferred (not at module level) for the same reason
    ``rag_app.lockout`` defers it: this module stays importable with no
    ``rag_app.alerts`` -> ``rag_app.emailer`` -> ``rag_app.metrics`` -> ``prometheus_client``
    chain for any caller that only needs the pure TOTP helpers above.

    ``record_security_event_safe`` (not the raw ``record_security_event``): the alert
    write runs in its own SAVEPOINT and never raises, so a problem on the
    ``security_alerts`` table can never roll back this call's own just-recorded counter
    upsert (ABOVE, same session, already executed) or turn the caller's own HTTP outcome
    into an unhandled 500."""
    row = session.execute(
        text(_RECORD_MFA_FAILURE_SQL),
        {
            "user_id": user_id,
            "reset_after": MFA_LOCKOUT_RESET_AFTER_SECONDS,
            "threshold": MFA_LOCKOUT_THRESHOLD,
            "max_lock": MFA_LOCKOUT_MAX_SECONDS,
            "base_lock": MFA_LOCKOUT_BASE_SECONDS,
        },
    ).one()
    state = MfaLockoutState(failed_count=row[0], locked_until=row[1])
    if state.locked_until is not None:
        from rag_app.alerts import record_security_event_safe

        record_security_event_safe(session, kind="mfa_lockout", dedup_key="mfa_lockout")
    return state


def mfa_locked_until(session: Session, user_id: uuid.UUID) -> dt.datetime | None:
    """A cheap read: is ``user_id`` currently MFA-locked? Not itself TOCTOU-sensitive --
    nothing here is mutated based on this read; same reasoning as ``rag_app.lockout.
    locked_until``."""
    return session.execute(
        text("SELECT locked_until FROM mfa_lockouts WHERE user_id = :user_id"),
        {"user_id": user_id},
    ).scalar()


def clear_mfa_lockout(session: Session, user_id: uuid.UUID) -> None:
    """A successful MFA verification resets the counter to zero (the next failure starts
    fresh at 1) -- an UPDATE, not a DELETE: ``secrag_app`` has no ``DELETE`` grant on
    ``mfa_lockouts`` (migration 0016 revokes it, least privilege -- the app only ever
    records/clears its own counter, it never needs to remove the row entirely)."""
    session.execute(
        text(
            "UPDATE mfa_lockouts SET failed_count = 0, locked_until = NULL, updated_at = now()"
            " WHERE user_id = :user_id"
        ),
        {"user_id": user_id},
    )


# Recovery codes: readable-but-not-ambiguous alphabet (no 0/O, 1/I/l) grouped for typing,
# e.g. "7KPQ-9XRT-4MNB". 10 bytes of entropy per code (comfortably more than a TOTP code).
_RECOVERY_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
RECOVERY_CODE_COUNT = 10
_RECOVERY_GROUP_LEN = 4
_RECOVERY_GROUPS = 3


def generate_totp_secret() -> str:
    """A fresh base32 TOTP secret (``pyotp.random_base32``, 160 bits)."""
    return pyotp.random_base32()


_dummy_totp_secret: str | None = None


def dummy_totp_secret() -> str:
    """A REAL, well-formed base32 secret -- never any account's own -- computed once per
    process (lazily) and cached, same precedent as ``rag_app.security.dummy_password_hash``.
    A caller that must verify a submitted code against an account with NO enabled MFA record
    (defensive-only today -- every account is expected to enrol MFA) runs the SAME
    ``verify_totp_code_with_step`` computation against this secret instead of skipping the
    call outright -- so
    "was there a real record to check against" never becomes a timing/branch signal of its
    own, the same discipline ``dummy_password_hash`` already applies to a missing account."""
    global _dummy_totp_secret
    if _dummy_totp_secret is None:
        _dummy_totp_secret = pyotp.random_base32()
    return _dummy_totp_secret


def provisioning_uri(secret: str, email: str) -> str:
    """``otpauth://totp/...`` URI for a client-side QR code (``pyotp``'s own builder --
    never hand-rolled string formatting, so the encoding of the email/issuer is correct)."""
    return pyotp.totp.TOTP(secret).provisioning_uri(name=email, issuer_name=ISSUER)


def verify_totp_code(secret: str, code: str) -> bool:
    """A code valid for the current 30 s step, with ``valid_window=1`` (one step either
    side) -- the usual small clock-skew tolerance; still well inside the code's own 30-90 s
    life, nothing like the request-signature windows elsewhere in this codebase.

    Thin wrapper over ``verify_totp_code_with_step`` for callers that only need the
    yes/no answer (e.g. a future caller outside the three anti-replay-protected routes)."""
    return verify_totp_code_with_step(secret, code) is not None


def verify_totp_code_with_step(
    secret: str, code: str, *, for_time: dt.datetime | None = None
) -> int | None:
    """Same check as ``verify_totp_code`` (``valid_window=1``), but also returns WHICH
    absolute time-step the code matched (``None`` if no step in the window matches) --
    callers (T15.2.12/DEBT-052) feed that step into ``rag_app.api.admin.claim_totp_step``'s
    atomic UPDATE so the exact same step can never be accepted twice for one account.

    Reimplements ``pyotp.totp.TOTP.verify``'s own window loop instead of calling it, because
    ``verify`` only ever returns ``True``/``False`` -- it already knows which counter value
    matched inside its loop, but never gives that back to the caller. Uses pyotp's own
    ``timecode``/``generate_otp``/``strings_equal`` building blocks (never a hand-rolled
    HMAC or a non-constant-time compare), so this is exactly pyotp's matching logic with one
    extra return value, not a parallel reimplementation that could drift from it."""
    code = code.strip()
    if not code.isdigit():
        return None
    totp = pyotp.totp.TOTP(secret)
    base_step = totp.timecode(for_time or dt.datetime.now())
    for offset in (0, -1, 1):  # current step first, then the usual +/-1 skew tolerance
        candidate_step = base_step + offset
        if _pyotp_utils.strings_equal(code, totp.generate_otp(candidate_step)):
            return candidate_step
    return None


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    """``count`` fresh plaintext recovery codes, grouped for readability. Caller is
    responsible for hashing them (``hash_recovery_code``) before storage and showing the
    plaintext to the user exactly once -- never logged, never stored."""
    codes = []
    length = _RECOVERY_GROUP_LEN * _RECOVERY_GROUPS
    for _ in range(count):
        raw = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(length))
        groups = [raw[i : i + _RECOVERY_GROUP_LEN] for i in range(0, len(raw), _RECOVERY_GROUP_LEN)]
        codes.append("-".join(groups))
    return codes


def hash_recovery_code(code: str) -> str:
    """SHA-256 of the code, normalised (upper-case, dashes stripped) so a user retyping it
    with different casing/spacing still matches -- same convention as every other token in
    this codebase (``rag_app.security.hash_token``)."""
    return hash_token(code.strip().upper().replace("-", ""))


# --- anti-replay claims (T15.2.12/DEBT-052) ------------------------------------------------
# T15.24.1 (asvs-auth-mfa): moved here from ``rag_app.api.admin`` (body unchanged) so
# ``rag_app.api.auth``'s new ``/auth/login/mfa`` route can reuse the SAME atomic claims --
# ``rag_app.api.admin`` imports ``CurrentUserDep``/``set_session_cookie``/``set_csrf_cookie``
# from ``rag_app.api.auth``, so the reverse import (``auth.py`` -> ``admin.py``) would be
# circular. This module imports neither, so both can import from here.


def claim_recovery_code(session: Session, user_id: uuid.UUID, code: str) -> bool:
    """X10 (no TOCTOU, DA-12bA-2/DEBT: see ``docs/security/THREAT_MODEL.md`` X10): claims
    ONE unused recovery code in a SINGLE ``UPDATE ... WHERE used_at IS NULL`` statement --
    never a SELECT to check ``used_at`` followed by a separate UPDATE. Under READ COMMITTED
    (Postgres' default), a second concurrent UPDATE targeting the same row blocks on the
    first's row lock, then re-evaluates its own ``WHERE`` against the row the first call
    already committed -- so at most one caller's ``UPDATE`` ever matches a row, whatever the
    scheduling. A SELECT-then-UPDATE shape would instead let two transactions both read
    ``used_at IS NULL`` before either writes, and both then "claim" the same code.

    Returns whether THIS call is the one that claimed it (``rowcount > 0``). Caller commits
    -- extracted out of the route handler so a concurrency test
    (``test_mfa.py::test_concurrent_claims_of_the_same_recovery_code_let_exactly_one_through``)
    exercises the EXACT statement production uses, not a re-typed copy of it. This is the
    template 12b-B's lockout counters and 12b-C's reset/verify token consume should follow.
    """
    claimed = session.execute(
        update(MfaRecoveryCode)
        .where(
            MfaRecoveryCode.user_id == user_id,
            MfaRecoveryCode.code_hash == hash_recovery_code(code),
            MfaRecoveryCode.used_at.is_(None),
        )
        .values(used_at=dt.datetime.now(dt.UTC))
    )
    return claimed.rowcount > 0


def recovery_code_valid(session: Session, user_id: uuid.UUID, code: str) -> bool:
    """Read-only counterpart of :func:`claim_recovery_code` -- a plain ``EXISTS``, never a
    write. Callers that must evaluate the password AND the code together before deciding
    anything (``rag_app.api.auth.delete_account``: a password failure must never skip the
    code work, or its absence becomes its own oracle) check validity with this function
    FIRST and only call the atomic, stateful
    :func:`claim_recovery_code` once every other proof (password, lockout) has ALSO passed --
    this function alone never consumes/burns the code, so a request that fails for an
    unrelated reason (e.g. the wrong password) never costs the user their one-time code.
    A TOCTOU race between this read and the later claim is harmless: the claim's own atomic
    ``UPDATE`` is still the single source of truth and simply returns ``False`` (treated as
    any other failure) if a concurrent caller claimed the code in between."""
    return bool(
        session.scalar(
            select(
                exists().where(
                    MfaRecoveryCode.user_id == user_id,
                    MfaRecoveryCode.code_hash == hash_recovery_code(code),
                    MfaRecoveryCode.used_at.is_(None),
                )
            )
        )
    )


def claim_totp_step(session: Session, user_id: uuid.UUID, step: int) -> bool:
    """X10 (no TOCTOU, T15.2.12/DEBT-052): atomically accepts TOTP time-step ``step`` for
    this account only if it is strictly newer than the last one accepted -- ONE
    ``UPDATE ... WHERE user_id = :uid AND (last_totp_step IS NULL OR last_totp_step <
    :step)`` statement, never a SELECT-then-UPDATE (same shape as ``claim_recovery_code``
    above). Under READ COMMITTED, a second concurrent call for the SAME step blocks on the
    first's row lock, then re-evaluates its own ``WHERE`` against the row the first call
    already committed (``last_totp_step`` now equals ``step``, so ``last_totp_step < step``
    is false) -- at most one caller's ``UPDATE`` ever matches, whatever the scheduling. This
    makes the SAME 6-digit code (same time-step) unacceptable a second time, for
    ``/account/mfa/confirm``, ``/account/mfa/step-up``, ``/account/mfa/enroll``'s
    re-enrolment proof and ``/auth/login/mfa`` alike -- all four call this with the step
    ``rag_app.mfa.verify_totp_code_with_step`` returns, never a re-derived one.

    Returns whether THIS call is the one that claimed it (``rowcount > 0``). Caller commits
    -- extracted out of the route handlers for the same reason as ``claim_recovery_code``:
    a concurrency test exercises the EXACT statement production uses."""
    claimed = session.execute(
        update(UserMfa)
        .where(
            UserMfa.user_id == user_id,
            or_(UserMfa.last_totp_step.is_(None), UserMfa.last_totp_step < step),
        )
        .values(last_totp_step=step)
    )
    return claimed.rowcount > 0
