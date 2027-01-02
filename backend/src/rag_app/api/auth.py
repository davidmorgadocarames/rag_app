"""Authentication routes and the current-user dependency."""

from __future__ import annotations

import datetime as dt
import logging
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from rag_app import audit, lockout, metrics, spray_guard, warmup
from rag_app import mfa as mfa_service
from rag_app import sessions as session_service
from rag_app.api.deps import (
    SessionDep,
    SignupTrackerDep,
    _client_ip,
    rate_limit_account,
    rate_limit_email,
    rate_limit_login,
)
from rag_app.api.schemas import (
    AccountSessionOut,
    AccountSessionsResponse,
    ChangePasswordRequest,
    DeleteAccountRequest,
    ForgotPasswordRequest,
    LoginMfaRequest,
    LoginRequest,
    LoginResponse,
    MessageResponse,
    RegisterRequest,
    ResendVerificationRequest,
    ResendVerificationResponse,
    ResetPasswordRequest,
    UserOut,
    VerifyEmailRequest,
)
from rag_app.config import get_settings
from rag_app.crypto import generate_user_key, unwrap_key, wrap_key
from rag_app.csrf import CSRF_COOKIE_NAME, csrf_token, require_csrf, require_origin
from rag_app.db.models import EmailVerificationToken, PasswordResetToken, User, UserKey, UserMfa
from rag_app.emailer import (
    send_already_registered_email,
    send_password_reset_email,
    send_password_reset_unknown_account_email,
    send_verification_email,
)
from rag_app.erasure import (
    ERASURE_ACCEPTED_MESSAGE,
    ERASURE_RETRY_AFTER_SECONDS,
    ERASURE_RETRYABLE_SQLSTATES,
    request_erasure,
)
from rag_app.invites import redeem_invite
from rag_app.keyrewrap_guard import acquire_writer_lock, rotation_in_progress
from rag_app.mfa import claim_recovery_code, claim_totp_step
from rag_app.password_policy import validate_password
from rag_app.request_log.store import record_request_safe
from rag_app.risk import is_disposable, is_high_risk, signup_risk_score
from rag_app.security import (
    dummy_password_hash,
    generate_verification_token,
    hash_password,
    hash_token,
    maybe_rehash_password,
    verify_password,
)
from rag_app.signup_cap import release_new_account, reserve_new_account
from rag_app.switches.store import (
    LastActiveAdminError,
    guard_last_live_admin,
    is_general_lockdown_active,
    is_user_suspended,
)

logger = logging.getLogger("rag_app.api.auth")

# T12.4.4: the SAME response, worded the same way, whatever happened server-side (a brand
# new account, an address that already has one, or a race between two registrations of the
# same address) -- the only way the caller ever learns an address already has an account is
# by actually owning its inbox (send_already_registered_email), never from this response.
GENERIC_REGISTER_MESSAGE = "If that address can be used to register, you'll receive an email."
GENERIC_RESEND_MESSAGE = "If that address needs verifying, you'll receive an email."
# T12.4.6: the forgot-password request is enumeration-safe the same way (F3/F11) -- whether
# the address has an account, is unverified, or does not exist, the caller sees this SAME
# message; only the real owner of the address, by its inbox, learns anything (or nothing, if
# they never asked).
GENERIC_FORGOT_PASSWORD_MESSAGE = (
    "If that address has an account, you'll receive a password reset email."
)
EMAIL_VERIFICATION_TOKEN_TTL = dt.timedelta(hours=24)
PASSWORD_RESET_TOKEN_TTL = dt.timedelta(minutes=30)

# T12.4.6 DA re-check: the `users_email_key` unique constraint on `users.email` (0002,
# `email varchar NOT NULL UNIQUE`) -- Postgres' own default name for an inline `UNIQUE`
# constraint on that column. This is the ONLY `IntegrityError` register's `except` clause
# below treats as "this address already has an account"; the DB driver (psycopg 3) exposes
# both the SQLSTATE and the violated constraint's name on `exc.orig`.
_DUPLICATE_EMAIL_SQLSTATE = "23505"  # unique_violation
_DUPLICATE_EMAIL_CONSTRAINT = "users_email_key"

router = APIRouter()


def _is_duplicate_email_conflict(exc: IntegrityError) -> bool:
    """T12.4.6 DA re-check: register's three inserts (``User``, ``UserKey``,
    ``EmailVerificationToken``) used to treat ANY ``IntegrityError`` from any one of them as
    "this email already has an account" -- a NOT NULL/FK violation on ``user_keys`` or
    ``email_verification_tokens`` would have silently looked exactly like a normal
    registration race and returned the generic 202, hiding a real bug behind the
    enumeration-safe response. Only the `users.email` unique-constraint violation (this exact
    SQLSTATE AND constraint name) is that case -- see
    ``test_register_reraises_an_integrity_error_that_is_not_the_email_conflict``."""
    orig = exc.orig
    sqlstate = getattr(orig, "sqlstate", None)
    diag = getattr(orig, "diag", None)
    constraint = getattr(diag, "constraint_name", None) if diag is not None else None
    return sqlstate == _DUPLICATE_EMAIL_SQLSTATE and constraint == _DUPLICATE_EMAIL_CONSTRAINT


# __Host- cookie attributes (T12.1.3): Secure + Path=/ + no Domain (required by the prefix),
# HttpOnly (never readable by page script) and SameSite=Lax (P12-D2's CSRF layer, 12a-C,
# covers the state-changing routes it still allows cross-site).
def set_session_cookie(response: Response, raw_session: str) -> None:
    response.set_cookie(
        session_service.SESSION_COOKIE_NAME,
        raw_session,
        path=session_service.COOKIE_PATH,
        httponly=True,
        secure=True,
        samesite="lax",
    )


def _clear_session_cookie(response: Response) -> None:
    response.delete_cookie(
        session_service.SESSION_COOKIE_NAME,
        path=session_service.COOKIE_PATH,
        httponly=True,
        secure=True,
        samesite="lax",
    )


# CSRF double-submit cookie (T12.1.4, P12-D2): readable (NOT HttpOnly) so client-side
# JavaScript can echo its value in the X-CSRF-Token header; still __Host- (Secure + Path=/ +
# no Domain). Issued/rotated together with the session cookie — register and login in 12a;
# the MFA step-up's session rotation (``rag_app.api.admin``, T12.3.5) also reissues both.
def set_csrf_cookie(response: Response, raw_session: str) -> None:
    settings = get_settings()
    response.set_cookie(
        CSRF_COOKIE_NAME,
        csrf_token(settings.csrf_secret, raw_session),
        path=session_service.COOKIE_PATH,
        httponly=False,
        secure=True,
        samesite="lax",
    )


def _clear_csrf_cookie(response: Response) -> None:
    response.delete_cookie(
        CSRF_COOKIE_NAME,
        path=session_service.COOKIE_PATH,
        httponly=False,
        secure=True,
        samesite="lax",
    )


# T15.9.2 (DEC-072 = E1): while an account's `must_change_password` is set, every
# authenticated route is refused EXCEPT this short, closed allow-list -- a route-walker
# style test (backend/tests/security/test_auth_modes.py) proves it over every registered
# route. "MFA-enrol" covers both the start and the confirm step (enrolment is useless
# without confirming); `/auth/logout` stays reachable so a forced-change session is never
# unable to sign out.
FORCED_CHANGE_ALLOWED_ROUTES: frozenset[tuple[str, str]] = frozenset(
    {
        ("POST", "/auth/logout"),
        ("POST", "/auth/change-password"),
        ("POST", "/account/mfa/enroll"),
        ("POST", "/account/mfa/confirm"),
    }
)

# T15.24.1 (ASVS V6.3.3, DEC-156 Q1): while an account has no ENABLED UserMfa record, every
# authenticated route is refused except this short allow-list -- same shape, and same
# "forced-change-style" allow-list idea, as FORCED_CHANGE_ALLOWED_ROUTES above. "MFA-enrol"
# again covers start + confirm; `/auth/me` is here because the enrolment screen (reused
# verbatim from frontend/app/account/security, DEC-157) reads its own mfa_enabled flag from
# it; `/auth/change-password` is here too so an admin-created account can do both forced
# steps (password, then MFA) in either order without being blocked out of this one.
MFA_ENROLL_ALLOWED_ROUTES: frozenset[tuple[str, str]] = frozenset(
    {
        ("GET", "/auth/me"),
        ("POST", "/auth/logout"),
        ("POST", "/auth/change-password"),
        ("POST", "/account/mfa/enroll"),
        ("POST", "/account/mfa/confirm"),
    }
)

# T15.24.1: while an account HAS MFA enabled but THIS session has not yet completed its
# login-time proof (`session_service.login_mfa_verified`, never decays -- see its own
# docstring), every authenticated route is refused except this allow-list. Deliberately
# narrower than MFA_ENROLL_ALLOWED_ROUTES above: a session that already knows the account is
# MFA-enabled gets no password-change shortcut here (unlike the enrolment-pending case,
# there is no forced-setup step to interleave with).
LOGIN_MFA_ALLOWED_ROUTES: frozenset[tuple[str, str]] = frozenset(
    {
        ("GET", "/auth/me"),
        ("POST", "/auth/logout"),
        ("POST", "/auth/login/mfa"),
    }
)


def require_fresh_reauth(user: User, current_password: str | None) -> None:
    """T15.24.2 (ASVS V7.5.1): the account's CURRENT password, proved again on THIS
    request -- a session cookie + CSRF token alone must never be enough to enrol/confirm a
    second factor (a stolen cookie should not be able to lock the real owner out by
    enrolling the attacker's own authenticator). Same constant-time discipline as
    ``login()``'s own password check (``dummy_password_hash`` runs even when
    ``current_password`` is missing, so a missing-vs-wrong field costs the same argon2 work
    and takes the same code path -- no timing or branch difference an attacker could use to
    tell "no password sent" from "wrong password sent" apart).

    Deliberately password-ONLY: it does not also re-check a TOTP/recovery code, even when
    the account already has MFA enabled (e.g. re-enrolling an already-enabled record,
    DEC-041). ``claim_totp_step``/``claim_recovery_code`` are each a single-use atomic claim
    (X10) -- calling them a second time here, on the SAME code the caller's own surrounding
    logic already claims, would always fail (the first claim already advanced
    ``last_totp_step``/marked the recovery code used), breaking re-enrolment outright. Every
    call site that also needs a fresh code (today: only the re-enrolment branch of
    ``rag_app.api.admin.mfa_enroll``) keeps that check as its own, separate step, exactly as
    it already did before this function existed -- this function only ever adds the password
    half. Documented here and in the ADR (self-reported boundary, not a gap: a hypothetical
    future caller that needs BOTH checks from one place would have to claim the code itself
    and pass nothing further to this function)."""
    password_hash = user.password_hash if user.password_hash is not None else dummy_password_hash()
    valid = current_password is not None and verify_password(current_password, password_hash)
    if user.password_hash is None or not valid:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "re-authentication required")


def get_current_user(session: SessionDep, http: Request) -> User:
    """T12.1.3 + T12.5.3: the ``__Host-secrag_session`` cookie is the ONLY way to
    authenticate -- the legacy Bearer JWT path (the pre-BFF frontend's 12a rollback, TF10)
    is gone; ``/auth/login`` no longer issues or returns a token at all, and the JWT
    infrastructure itself (``create_token``/``decode_token``, ``JWT_SECRET``) is fully
    removed (T15.2.5).

    No cookie at all, or one that does not resolve (unknown, idle-expired, absolute-expired
    or revoked -- ``rag_app.sessions.authenticate`` does not distinguish which, by design) —
    both are rejected the same way, a plain 401.

    T15.9.2: a session whose account still has ``must_change_password`` set is refused on
    every route outside ``FORCED_CHANGE_ALLOWED_ROUTES`` -- a plain 403 (the caller IS
    authenticated; it is simply not allowed to do anything else yet).

    T15.14.1 fix round 1 (DA-15-switches-be-1): ``login()`` already refused a suspended
    account at sign-in, but sessions here are DB-backed with idle/absolute timeouts up to
    hours (no JWT, T15.2.5) -- a session created BEFORE an admin suspends the account kept
    full access until it expired on its own. The same per-request check ``login()`` does is
    repeated here, next to ``must_change_password`` (same pattern, same file); a DB error
    during the check propagates (fails closed -- ``is_user_suspended``/``is_engaged`` have no
    ``except``), unlike the non-security ``email:pause_sends`` check which fails open.

    T15.14.1 (block 15-switches-wire): ``general:lockdown`` -- CurrentUserDep is the single
    choke point every authenticated route goes through (DA-15-switches-be-1-r1's re-check
    found no bypass: no websocket/SSE route, no refresh-token endpoint, every route incl. the
    chat stream and every admin route resolves this same dependency) -- an admin role is
    exempt (so the admin switches API itself, and every other admin route, stays reachable to
    lift the lockdown), every other role is refused a plain 403 while the switch is engaged.
    Same fail-closed contract as the suspend check right above (no ``except`` around
    ``is_general_lockdown_active``, a store read error propagates as a 500, never silently
    lets a locked-down caller through)."""
    cookie_raw = http.cookies.get(session_service.SESSION_COOKIE_NAME)
    if cookie_raw is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated")
    user = session_service.authenticate(session, cookie_raw)
    session.commit()
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid or expired session")
    if is_user_suspended(session, user.id):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "account suspended")
    if user.role != "admin" and is_general_lockdown_active(session):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "general lockdown is active")
    if (
        user.must_change_password
        and (http.method, http.url.path) not in FORCED_CHANGE_ALLOWED_ROUTES
    ):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "password change required")
    # T15.24.1 (ASVS V6.3.3, DEC-156 Q1): MFA is required at login for EVERY account,
    # including demo/showcase accounts -- no exemption. Checked AFTER must_change_password
    # on purpose (an admin-created account sets its own password first; both forced steps
    # stay reachable together via the two allow-lists' shared routes). A session whose
    # account has no ENABLED UserMfa record is forced through enrolment; one that DOES have
    # MFA enabled but has not yet completed ITS OWN login-time proof on this exact session
    # is forced through POST /auth/login/mfa instead. This cookie was issued by `login()`
    # the moment the password/lockout/suspension/lockdown checks passed, same as before --
    # it just never becomes a fully-usable session until one of these two gates clears, so
    # it can never be used to reach any OTHER route in the meantime (verified directly by
    # backend/tests/security/test_mfa_login.py: a stolen pre-MFA cookie gets 403 everywhere
    # outside the allow-list, never a 200).
    route = (http.method, http.url.path)
    mfa_record = session.get(UserMfa, user.id)
    if mfa_record is None or not mfa_record.enabled:
        if route not in MFA_ENROLL_ALLOWED_ROUTES:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "MFA enrolment required")
    elif not session_service.login_mfa_verified(session, cookie_raw):
        if route not in LOGIN_MFA_ALLOWED_ROUTES:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "MFA verification required")
    http.state.user_id = user.id  # T12.1.6: rate_limit_chat keys on this, not just the IP
    # T12.3.5: admin-grade routes (rag_app.authz.require_permission_and_mfa) read this.
    http.state.mfa_verified_at = session_service.mfa_verified_at(session, cookie_raw)
    return user


CurrentUserDep = Annotated[User, Depends(get_current_user)]


@router.post(
    "/auth/register",
    response_model=MessageResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["identity"],
    dependencies=[Depends(require_origin), Depends(rate_limit_email("register"))],
)
def register(
    request: RegisterRequest,
    http: Request,
    session: SessionDep,
    tracker: SignupTrackerDep,
) -> MessageResponse:
    """T12.4.4: a generic 202 whatever the outcome (new account, an address that already
    has one, or a race between two registrations of the same address) -- never a 409, and
    NO session/token on success any more (F3/F11, user enumeration): the account must be
    verified by email before it can do anything, so there is nothing useful to log in as
    yet. See GENERIC_REGISTER_MESSAGE.

    DA-12bB-1 (F3/OWASP-A07, the TIMING half of user enumeration): the "already registered"
    and "brand new account" outcomes must cost the same, not just look the same. There is no
    upfront "does this email exist" SELECT any more -- every call pays the argon2 hash
    unconditionally and ALWAYS attempts the same three inserts + flush + commit; an address
    that already has an account only differs in that the unique index on ``users.email``
    rejects the insert (``IntegrityError``, same branch a genuine registration race already
    used), discarded by a rollback rather than detected in advance by a cheaper read. The two
    outcomes are now the literal same code path up to that point, never a cheaper one for an
    attacker to time against (``test_register_timing_does_not_distinguish_an_existing_account_
    from_a_new_one``).

    **gaps-sec fix (2026-12-15, DEBT/ADR ~865-870, closed for real in DA-gaps-sec-2,
    2026-12-16):** refused (503) while a ``rag_app.keyrewrap`` rotation currently holds the
    maintenance advisory lock, and the actual `UserKey` insert runs under a SHARED advisory
    lock on the same key for the rest of this transaction (``keyrewrap_guard.
    acquire_writer_lock``) -- Postgres serialises the two for real, not just a narrowed
    window (see that module's docstring). Both checked right before the actual `UserKey`
    insert (NOT at the very top of this function): the invite/risk-check work above can
    refuse a request (disposable email, signup velocity, a closed-signup mode) WITHOUT ever
    touching the database (T13.0.6's own "first lines, no DB" invariant, ``test_register_
    with_a_disposable_email_is_blocked_and_counted``) -- checking this early would have made
    every one of those DB-free refusals need a live database too."""
    # T15.9.1 (DEC-072 = E1 + D1): no open public signup in either mode -- checked BEFORE
    # the risk check below, and with the SAME generic 202 the risk check already returns as
    # a 403 (no enumeration -- there is nothing to distinguish; every caller is refused
    # identically regardless of whether the email is real). `auth_allow_open_signup` is the
    # dev/test-only escape hatch (changes-since-plan item (d)) the pre-existing test suite,
    # scripts/gate.sh's e2e native backend and docker-compose.yml's dev stack set while
    # 15-G3 builds the real admin "Accounts" UI -- `dev_only_flag()` makes it impossible to
    # set with ENV=prod (rag_app.config.check_dev_only_flags).
    #
    # T15.9.4 (DEC-072 = D1, changes-since-plan item (b)): in `invite` mode ONLY (T15.10.3/
    # DEC-078: renamed from `demo`), a request that carries an `invite` field is the one and
    # only other way in -- enterprise mode refuses even with a token (never even attempts to
    # redeem it: no DB round trip, no timing difference to leak between the two modes a single
    # deployment can never be both of anyway). Every closed-signup outcome (no token, an
    # unknown/expired/revoked/already-redeemed token, wrong mode, or the daily cap) reuses the
    # exact SAME atomic-consume shape every other X10 token in this codebase already relies on
    # for parity (`_consume_password_reset_token` etc. never special-case "expired" vs
    # "unknown" either) and the SAME generic 403 wording -- reusing 15-FP's timing-parity
    # principle: whatever the exact reason an invite-mode caller is refused, it must look and
    # cost the same.
    settings = get_settings()
    invite_claimed = False
    invite_id: uuid.UUID | None = None
    if not settings.auth_allow_open_signup:
        if settings.auth_mode == "invite" and request.invite:
            if not reserve_new_account(session, settings.new_account_daily_cap):
                metrics.SIGNUP_BLOCKED_TOTAL.labels(reason="new_account_cap").inc()
                # Telemetry-only: `reserve_new_account` already committed its own cap check
                # above, so a failure writing just this audit row must never turn the
                # already-decided 429 into an unrelated 500.
                audit.record_event_safe(session, audit.EVENT_NEW_ACCOUNT_CAP_HIT, result="blocked")
                session.commit()
                raise HTTPException(
                    status.HTTP_429_TOO_MANY_REQUESTS, "daily new-account limit reached"
                )
            invite_id = redeem_invite(session, request.invite)
            if invite_id is None:
                # Not yet committed (X10: the redeem attempt matched zero rows, nothing to
                # undo) -- only the ALREADY-COMMITTED cap reservation above needs giving back.
                release_new_account(session, settings.new_account_daily_cap)
                metrics.SIGNUP_BLOCKED_TOTAL.labels(reason="auth_mode_invite").inc()
                raise HTTPException(status.HTTP_403_FORBIDDEN, "signup blocked by risk check")
            invite_claimed = True
        else:
            reason = (
                "auth_mode_invite" if settings.auth_mode == "invite" else "auth_mode_enterprise"
            )
            metrics.SIGNUP_BLOCKED_TOTAL.labels(reason=reason).inc()
            raise HTTPException(status.HTTP_403_FORBIDDEN, "signup blocked by risk check")

    # DEBT-074 (fix block 15-F): the raw connection address used to be scored here directly
    # (``http.client.host``), which on Azure is the BFF's own single internal address for
    # EVERY caller (internal ingress only) -- any 5 sign-ups in an hour, by anyone, blocked
    # ALL registrations for up to an hour, making the per-IP anti-Sybil check meaningless.
    # ``_client_ip`` (``api/deps.py``, T12.1.6) resolves the signed, BFF-derived real client
    # address when ``CLIENT_IP_HMAC_KEYS`` is configured, and only falls back to the raw
    # connection address (recorded as a security event) when the signature is missing, stale
    # or forged -- the same resolution every other unauthenticated rate limit in this module
    # already uses (``rate_limit_login``, ``rate_limit_email``).
    ip = _client_ip(http)
    if is_high_risk(signup_risk_score(request.email, tracker.count(ip))):
        if invite_claimed:
            # DA-15-G2-1: the redeem above is an UNCOMMITTED UPDATE on this SAME session --
            # it is NOT rolled back for free by the request ending, because
            # release_new_account below ends with its own session.commit() on that same
            # session, which would also commit the pending redeem. Explicit rollback first
            # (mirroring the IntegrityError branch below) so a refused registration never
            # burns the invite; only the ALREADY-COMMITTED cap reservation then needs giving
            # back explicitly.
            session.rollback()
            release_new_account(session, settings.new_account_daily_cap)
        # T13.0.6: "reason" is a 2-value bounded vocabulary, never the address/IP itself
        # (log hygiene) -- disposable-domain is checked first since it alone is enough to
        # block regardless of velocity.
        reason = "disposable_email" if is_disposable(request.email) else "signup_velocity"
        metrics.SIGNUP_BLOCKED_TOTAL.labels(reason=reason).inc()
        raise HTTPException(status.HTTP_403_FORBIDDEN, "signup blocked by risk check")

    if rotation_in_progress(session):
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "maintenance: key rotation in progress"
        )
    # DA-gaps-sec-2: the probe above is only the fast path (fails closed in the common case
    # without blocking); this is what actually closes the race -- nothing commits between
    # here and this function's own `session.commit()` below, so the SHARED lock is held for
    # the whole of the real write.
    acquire_writer_lock(session)

    # Paid on EVERY call, whatever the outcome turns out to be below -- same reasoning as
    # login's dummy_password_hash (T12.4.1): an attacker must not be able to time-distinguish
    # "already registered" from "new account" by the presence/absence of this argon2 call.
    password_hash = hash_password(request.password)
    raw_token = generate_verification_token()
    try:
        user = User(email=request.email, password_hash=password_hash)
        session.add(user)
        session.flush()
        session.add(UserKey(user_id=user.id, wrapped_key=wrap_key(generate_user_key())))
        session.add(
            EmailVerificationToken(
                user_id=user.id,
                token_hash=hash_token(raw_token),
                expires_at=dt.datetime.now(dt.UTC) + EMAIL_VERIFICATION_TOKEN_TTL,
            )
        )
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        if invite_claimed:
            # T15.9.4 (changes-since-plan item (d)): the rollback above already undid the
            # UNCOMMITTED invite redeem in the SAME transaction as the failed insert -- a
            # failed user insert never burns the invite. Only the cap reservation (its own,
            # already-committed transaction) needs giving back explicitly.
            release_new_account(session, settings.new_account_daily_cap)
        if not _is_duplicate_email_conflict(exc):
            # T12.4.6 DA re-check: anything OTHER than the users.email unique-constraint
            # violation (e.g. a NOT NULL/FK problem on user_keys or
            # email_verification_tokens) is a real bug, not a registration race -- it must
            # surface as a 500, never be swallowed into the enumeration-safe generic
            # response. The exception type name only (never str(exc), which could echo the
            # address back via Postgres' DETAIL line, DA-G2-1) -- no PII in this log record.
            logger.error(
                "register: unexpected integrity error, not the email-conflict case (%s)",
                type(exc).__name__,
            )
            raise
        # The address already has an account, OR a concurrent registration of it just won
        # the race (double click) -- either way the unique index said no, discovered only
        # now (never by a cheaper upfront read), and the response plus the email sent are
        # the same as the race case always used. Nothing is logged (the driver's message
        # carries the address in Postgres' DETAIL line, DA-G2-1).
        tracker.record(ip)
        send_already_registered_email(request.email)
        return MessageResponse(detail=GENERIC_REGISTER_MESSAGE)

    if invite_claimed:
        # T15.9.4: the redeem (above, in the SAME now-committed transaction as the new user
        # row) and this audit write are deliberately not the same statement -- recorded only
        # once the account is known to exist for real, keyed by the NEW account's own
        # user_id (never the admin who created the invite, never the token).
        audit.record_event(
            session,
            audit.EVENT_INVITE_REDEEMED,
            user_id=user.id,
            target=str(invite_id),
            result="success",
        )
        session.commit()

    send_verification_email(request.email, raw_token)
    tracker.record(ip)
    return MessageResponse(detail=GENERIC_REGISTER_MESSAGE)


def _consume_email_verification_token(
    session: Session, raw_token: str, now: dt.datetime
) -> uuid.UUID | None:
    """X10 (no TOCTOU, docs/security/THREAT_MODEL.md "X10", REC-04/REC-05 template): ONE
    atomic ``UPDATE ... WHERE used_at IS NULL AND expires_at > :now`` statement, never a
    SELECT to check ``used_at``/``expires_at`` followed by a separate UPDATE. The owning
    account must also still be live (not erased) -- checked IN THE SAME statement via a
    correlated subquery against ``users.deleted_at``, so an erased account's leftover token
    row (kept until the purger's next pass) can never be "verified" by a race with the
    purge. Returns the claimed ``user_id``, or ``None`` if nothing matched."""
    return session.execute(
        update(EmailVerificationToken)
        .where(
            EmailVerificationToken.token_hash == hash_token(raw_token),
            EmailVerificationToken.used_at.is_(None),
            EmailVerificationToken.expires_at > now,
            EmailVerificationToken.user_id.in_(select(User.id).where(User.deleted_at.is_(None))),
        )
        .values(used_at=now)
        .returning(EmailVerificationToken.user_id)
    ).scalar()


@router.post(
    "/auth/verify",
    response_model=MessageResponse,
    tags=["identity"],
    dependencies=[Depends(require_origin), Depends(rate_limit_email("verify"))],
)
def verify_email(request: VerifyEmailRequest, session: SessionDep) -> MessageResponse:
    """T12.4.5: POST, not a GET query param -- the frontend's `/verify?token=...` page (a
    plain GET, safe to pre-fetch) only renders; this is the request its own button click
    issues. A mail scanner that pre-fetches the GET link can never consume the token.

    T12.4.6 (X10): the token consume is now the SAME atomic-UPDATE shape as the reset token
    below and ``rag_app.api.admin.claim_recovery_code`` -- see
    ``_consume_email_verification_token``.

    **DEBT-089(1) fix (gaps-sec, 2026-12-15).** Previously only ``require_origin`` -- a
    256-bit token makes the token itself unguessable, but the DB lookup it triggers was
    otherwise unthrottled, same gap `/auth/login`/`/auth/forgot-password` already closed for
    their own tokens/credentials. Reuses `rate_limit_email` (the SAME factory
    `/auth/resend-verification`/`/auth/forgot-password` already use).

    **DA-gaps-sec-1 fix (2026-12-16).** `VerifyEmailRequest` carries only `token`, no
    `email`; `rate_limit_email` now keys the recipient/recipient-IP buckets by that `token`
    instead of a shared literal -- each token belongs to one account, so this is "per
    account" throttling, the same intent the `email`-keyed routes already have, not a
    route-wide cap shared by every caller (see that function's docstring for the exact
    scenario this closes)."""
    now = dt.datetime.now(dt.UTC)
    user_id = _consume_email_verification_token(session, request.token, now)
    if user_id is None:
        session.rollback()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid or expired token")
    session.execute(update(User).where(User.id == user_id).values(email_verified=True))
    session.commit()
    return MessageResponse(detail="Email verified. You can now log in.")


@router.post(
    "/auth/resend-verification",
    response_model=ResendVerificationResponse,
    tags=["identity"],
    dependencies=[Depends(require_origin), Depends(rate_limit_email("resend"))],
)
def resend_verification(
    request: ResendVerificationRequest, session: SessionDep
) -> ResendVerificationResponse:
    """T12.4.4: reached by email, not by an authenticated session -- a freshly registered
    (unverified) account has no session any more (no session on register), so it could
    never call an authenticated resend. Same generic response whatever the outcome (no
    account, already verified, or a fresh token actually issued): see GENERIC_RESEND_MESSAGE.
    The link never travels in this response, in any environment (T12.1.11) -- only by email
    (Mailpit locally, DA-G2-5): without SMTP anyone could otherwise verify an address they do
    not own."""
    user = session.scalar(
        select(User).where(User.email == request.email, User.deleted_at.is_(None))
    )
    if user is not None and not user.email_verified and user.email is not None:
        raw_token = generate_verification_token()
        session.add(
            EmailVerificationToken(
                user_id=user.id,
                token_hash=hash_token(raw_token),
                expires_at=dt.datetime.now(dt.UTC) + EMAIL_VERIFICATION_TOKEN_TTL,
            )
        )
        session.commit()
        send_verification_email(user.email, raw_token)
    return ResendVerificationResponse(detail=GENERIC_RESEND_MESSAGE)


def _consume_password_reset_token(
    session: Session, raw_token: str, now: dt.datetime
) -> uuid.UUID | None:
    """X10 (no TOCTOU): the exact same shape as ``_consume_email_verification_token``
    above, for ``password_reset_tokens`` (0007 "part 3", T12.4.6) -- ONE atomic
    ``UPDATE ... WHERE used_at IS NULL AND expires_at > :now`` (plus the live-account
    subquery), never a SELECT-then-UPDATE. See
    ``test_concurrent_resets_with_the_same_token_let_exactly_one_through`` and
    ``test_consume_password_reset_token_is_a_single_atomic_statement``."""
    return session.execute(
        update(PasswordResetToken)
        .where(
            PasswordResetToken.token_hash == hash_token(raw_token),
            PasswordResetToken.used_at.is_(None),
            PasswordResetToken.expires_at > now,
            PasswordResetToken.user_id.in_(select(User.id).where(User.deleted_at.is_(None))),
        )
        .values(used_at=now)
        .returning(PasswordResetToken.user_id)
    ).scalar()


@router.post(
    "/auth/forgot-password",
    response_model=MessageResponse,
    tags=["identity"],
    dependencies=[Depends(require_origin), Depends(rate_limit_email("forgot"))],
)
def forgot_password(request: ForgotPasswordRequest, session: SessionDep) -> MessageResponse:
    """T12.4.6: a generic response whatever the outcome (no account, an unverified/erased
    account, or a fresh reset token actually issued) -- the SAME enumeration-safe discipline
    as register (F3/F11, GENERIC_FORGOT_PASSWORD_MESSAGE). Unlike register, there is no
    unique-index trick to make the DB write itself unconditional (a reset token needs a
    REAL user_id to satisfy its foreign key) -- cost parity instead comes from BOTH branches
    paying one INSERT + commit, not just a shared email call: the real-account branch
    inserts the actual ``PasswordResetToken``; the unknown/unverified branch instead writes
    an audit event (``audit.EVENT_PASSWORD_RESET``, ``result="unknown_account"``, no
    ``user_id`` and deliberately no ``target`` either -- unlike ``login()``'s
    ``EVENT_LOGIN_FAILURE``, this event carries nothing keyed by the submitted email, so it
    needs no entry in ``erasure._AUDIT_EMAIL_KEYED_EVENT_TYPES``/``X3_NONOBVIOUS_COVERED``;
    it is a plain count signal, not a per-address correlation). Both branches then send
    exactly one email via the same ``_send`` call: the real reset link to the real owner, or
    a harmless "no account uses this address" notice otherwise.

    (15-FP, DA-15-C-fix7-1: before this fix, the real-account branch paid one extra
    INSERT+commit the unknown branch did not, a real and consistent ~1.3-1.46x timing
    asymmetry (confirmed over 20 runs, tolerated but not removed by the then-2.0x test
    floor). This fix equalises the DB work itself instead of relying on a loose floor; see
    test_forgot_password_timing_does_not_distinguish_an_existing_account_from_an_unknown_one
    for the before/after measurement and the new, tighter floor.)"""
    user = session.scalar(
        select(User).where(User.email == request.email, User.deleted_at.is_(None))
    )
    if user is not None and user.email_verified and user.email is not None:
        raw_token = generate_verification_token()
        session.add(
            PasswordResetToken(
                user_id=user.id,
                token_hash=hash_token(raw_token),
                expires_at=dt.datetime.now(dt.UTC) + PASSWORD_RESET_TOKEN_TTL,
            )
        )
        session.commit()
        send_password_reset_email(user.email, raw_token)
    else:
        audit.record_event(session, audit.EVENT_PASSWORD_RESET, result="unknown_account")
        session.commit()
        send_password_reset_unknown_account_email(request.email)
    return MessageResponse(detail=GENERIC_FORGOT_PASSWORD_MESSAGE)


@router.post(
    "/auth/reset",
    response_model=MessageResponse,
    tags=["identity"],
    dependencies=[Depends(require_origin)],
)
def reset_password(request: ResetPasswordRequest, session: SessionDep) -> MessageResponse:
    """T12.4.6: POST with the token in the body (same discipline as ``/auth/verify``) --
    atomic consume (X10, ``_consume_password_reset_token``). Success sets the new password,
    revokes EVERY session of the account (logout-everywhere: a password reset is at least as
    strong a signal as a fresh login, and must invalidate any session an attacker who had the
    OLD password might already be holding) and clears any login lockout (proving account
    ownership this way is as good as a correct login, T12.4.2's ``clear_lockout``)."""
    now = dt.datetime.now(dt.UTC)
    token_hash = hash_token(request.token)
    # A read-only lookup first (NOT the claim -- that is the atomic consume below, which
    # re-checks used_at/expires_at itself): finds which live account this token belongs to,
    # so the full password policy (T12.4.3, including "must not contain the email local
    # part", not knowable at the schema layer before the token resolves to a user) can
    # reject a bad password WITHOUT burning the single-use token on a request that would
    # fail anyway. Not TOCTOU-sensitive (nothing is mutated based on this read) -- same
    # reasoning as rag_app.lockout.locked_until's own cheap read.
    pending = session.execute(
        select(User.email)
        .join(PasswordResetToken, PasswordResetToken.user_id == User.id)
        .where(
            PasswordResetToken.token_hash == token_hash,
            PasswordResetToken.used_at.is_(None),
            PasswordResetToken.expires_at > now,
            User.deleted_at.is_(None),
        )
    ).scalar_one_or_none()
    if pending is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid or expired token")
    problems = validate_password(request.password, pending or "")
    if problems:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "; ".join(problems))

    user_id = _consume_password_reset_token(session, request.token, now)
    if user_id is None:
        session.rollback()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid or expired token")
    user = session.scalar(select(User).where(User.id == user_id, User.deleted_at.is_(None)))
    if user is None:  # erased in the brief window between the two statements above (rare)
        session.rollback()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid token")
    user.password_hash = hash_password(request.password)
    # T15.9.2: setting a real, user-chosen password here IS "changing the password" --
    # clears must_change_password whether or not it was set (a no-op otherwise). Lets an
    # admin-created account (no usable password until this consume) reach a normal,
    # unblocked session the first time it logs in.
    user.must_change_password = False
    session_service.revoke_all(session, user.id)
    if user.email is not None:
        lockout.clear_lockout(session, get_settings().lockout_hmac_secret, user.email)
    audit.record_event(session, audit.EVENT_PASSWORD_RESET, user_id=user.id, result="success")
    session.commit()
    return MessageResponse(detail="Password has been reset. Please log in again.")


@router.post(
    "/auth/login",
    response_model=LoginResponse,
    tags=["identity"],
    dependencies=[Depends(require_origin), Depends(rate_limit_login)],
)
def login(
    request: LoginRequest, http: Request, session: SessionDep, response: Response
) -> LoginResponse:
    """T12.4.1 (constant-time, F3 user enumeration via timing) + T12.4.2 (lockout, F5/API-6).

    A dummy argon2 verify runs on EVERY failing path (no such email, no password hash, or a
    real but wrong one) so the argon2 cost is paid identically whether the email exists or
    not (``rag_app.security.dummy_password_hash``). The lockout counter (X10, one atomic
    statement, ``rag_app.lockout``) is kept BEFORE the email-verification gate so a correct
    password always clears it, but only incremented on an actually wrong credential --
    never on a correct-password-but-unverified attempt, which proves nothing malicious.

    T15.24.1 (ASVS V6.3.3, DEC-156 Q1): a correct password alone no longer finishes a login
    for ANY account, including demo/showcase ones -- see ``get_current_user``'s own MFA gate
    just above this file's ``FORCED_CHANGE_ALLOWED_ROUTES``. The session + cookies below are
    still issued on every successful password check exactly as before (needed to reach the
    enrolment/verification routes at all), but that gate refuses every OTHER route until the
    caller clears it -- this route's own ``LoginResponse`` tells the caller which of the two
    paths it is on."""
    settings = get_settings()
    lock = lockout.locked_until(session, settings.lockout_hmac_secret, request.email)
    if lock is not None and lock > dt.datetime.now(dt.UTC):
        retry_after = max(1, int((lock - dt.datetime.now(dt.UTC)).total_seconds()))
        metrics.LOCKOUT_HITS_TOTAL.inc()
        # T15.3.2 (redesigned 15-C-fix2, DA-15-C-fix-1): no user LOOKUP here on purpose --
        # the lock is keyed by email HMAC, not a user id, and adding a user_id would cost an
        # extra query on every blocked attempt plus a new enumeration surface this route does
        # not have today. But `lockout.lockout_key` (the SAME deterministic, one-way HMAC the
        # lock itself is already keyed by) is free -- no extra query, no new information
        # (it reveals only "repeat activity against the same address", exactly what the lock
        # mechanism already signals by existing at all) -- and gives this event a REAL
        # identity key instead of collapsing every locked-out address into one shared
        # 'unscoped' bucket (_AUDIT_ANOMALY_COUNT_SQL's COALESCE fallback).
        audit.record_event(
            session,
            audit.EVENT_LOCKOUT,
            target=lockout.lockout_key(settings.lockout_hmac_secret, request.email),
            result="blocked",
        )
        session.commit()
        # T15.15.3 (DEC-129): `suspicion_reason="repeated_failures"` ONLY here -- the
        # lockout guard above has already decided this address crossed its own threshold;
        # a single ordinary wrong-password attempt below never gets this label.
        record_request_safe(
            kind="login",
            result="locked",
            suspicion_reason="repeated_failures",
            ip_hmac=audit.ip_hmac(settings.lockout_hmac_secret, _client_ip(http)),
        )
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "too many failed attempts; account temporarily locked",
            headers={"Retry-After": str(retry_after)},
        )

    user = session.scalar(
        select(User).where(User.email == request.email, User.deleted_at.is_(None))
    )
    password_hash = (
        user.password_hash
        if user is not None and user.password_hash is not None
        else dummy_password_hash()
    )
    valid = verify_password(request.password, password_hash)
    if user is None or user.password_hash is None or not valid:
        lockout.record_failed_login(session, settings.lockout_hmac_secret, request.email)
        # T15.3.2 (redesigned 15-C-fix2, DA-15-C-fix-1): user_id only when a real account
        # exists (never guessed from the email) -- an unknown email still logs the failure,
        # with no user_id (same enumeration-safe collapse as the rest of this route).
        # `target` is ALWAYS set to `lockout.lockout_key(email)` -- the SAME free,
        # deterministic, one-way per-address HMAC the lockout counter itself is already keyed
        # by (no extra query, no new enumeration surface: see the EVENT_LOCKOUT comment
        # above). `_AUDIT_ANOMALY_COUNT_SQL`'s COALESCE picks `user_id` over `target` when
        # both are present, so this only changes anything for the unknown-email branch, which
        # is exactly DA-15-C-fix-1's gap: previously EVERY unknown-email failure collapsed
        # into the single, literal 'unscoped' bucket together with EVERY OTHER unrelated
        # unknown-email failure from any other source; now each distinct GUESSED address gets
        # its own bucket -- deliberately NOT the submitter's IP (`audit.ip_hmac`): grouping by
        # the TARGETED address catches a credential-stuffing burst against one account/address
        # regardless of how many source IPs it comes from (the realistic botnet shape), which
        # an IP-keyed bucket would instead split up and under-count. It also happens to be the
        # key that is actually source-distinguishing inside this repo's own test harness
        # (`scripts/gate.sh`'s pytest/e2e clients all share one fixed connection identity, so
        # an IP-keyed bucket would still have collapsed every unrelated test's unknown-email
        # failures together -- see the ADR's "Dashboard" section).
        audit.record_event(
            session,
            audit.EVENT_LOGIN_FAILURE,
            user_id=user.id if user is not None else None,
            target=lockout.lockout_key(settings.lockout_hmac_secret, request.email),
            result="invalid_credentials",
        )
        session.commit()
        # T15.11.1 (12-attack review req C1): per-IP spraying guard -- bucketed by the
        # client IP ALONE, across every DIFFERENT account this address has tried, never by
        # email+ip like `rate_limit_login` above (which a spraying attacker defeats simply
        # by rotating the target email). Raises its OWN 429 once this IP's shared failure
        # budget is exhausted; the ordinary 401 below is reached only while it still has
        # budget left.
        #
        # Fix round 1 (DA-reqpanel-wire-2): the `request_log` row is written AFTER this call,
        # never before -- `result` stays "invalid_credentials" (the password really was
        # wrong), but `suspicion_reason="ip_spray_blocked"` is added exactly when the guard's
        # own 429 fires, same "a guard that already decided gets to label the row" convention
        # as the `locked` branch's own `suspicion_reason="repeated_failures"` above. Before
        # this fix the row was written BEFORE the guard ran, so a spray-blocked attempt (the
        # panel's own headline use case) looked identical to an ordinary wrong password.
        try:
            spray_guard.record_spray_failure(http, "login")
        except HTTPException:
            record_request_safe(
                kind="login",
                result="invalid_credentials",
                user_id=user.id if user is not None else None,
                suspicion_reason="ip_spray_blocked",
                ip_hmac=audit.ip_hmac(settings.lockout_hmac_secret, _client_ip(http)),
            )
            raise
        record_request_safe(
            kind="login",
            result="invalid_credentials",
            user_id=user.id if user is not None else None,
            ip_hmac=audit.ip_hmac(settings.lockout_hmac_secret, _client_ip(http)),
        )
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")
    if settings.require_email_verification and not user.email_verified:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "email not verified")
    # T15.14.1 (block 15-switches-be): a correct password for a SUSPENDED account still
    # never gets a session -- checked only after the password/verification gates above (an
    # attacker guessing passwords against a suspended account learns nothing new: the 403
    # here is identical whether the account is suspended or merely unverified).
    if is_user_suspended(session, user.id):
        audit.record_event(
            session, audit.EVENT_LOGIN_FAILURE, user_id=user.id, result="account_suspended"
        )
        session.commit()
        record_request_safe(
            kind="login",
            result="account_suspended",
            user_id=user.id,
            ip_hmac=audit.ip_hmac(settings.lockout_hmac_secret, _client_ip(http)),
        )
        raise HTTPException(status.HTTP_403_FORBIDDEN, "account suspended")
    # T15.14.1 (block 15-switches-wire): ``general:lockdown`` -- a non-admin credential that
    # is otherwise perfectly correct still never gets a session while the switch is engaged
    # (an admin logging in to LIFT the lockdown must still be able to); same per-request
    # check as ``get_current_user`` above, repeated here so a lockdown started before this
    # attempt also refuses a brand-new login, not only an already-open session.
    if user.role != "admin" and is_general_lockdown_active(session):
        audit.record_event(
            session, audit.EVENT_LOGIN_FAILURE, user_id=user.id, result="general_lockdown"
        )
        session.commit()
        record_request_safe(
            kind="login",
            result="general_lockdown",
            user_id=user.id,
            ip_hmac=audit.ip_hmac(settings.lockout_hmac_secret, _client_ip(http)),
        )
        raise HTTPException(status.HTTP_403_FORBIDDEN, "general lockdown is active")

    lockout.clear_lockout(session, settings.lockout_hmac_secret, request.email)
    # ASVS V11.2.2 (block asvs-crypto): re-hash on a genuine success only (`valid` is
    # already True and every other gate above has already passed), in the SAME
    # transaction as the session-creation commit below -- never on a failure path, so this
    # cannot become a new enumeration signal (T12.4.1).
    maybe_rehash_password(user, request.password)
    # T12.5.3: login no longer returns a JWT -- only the session + CSRF cookies.
    # T15.2.1: a coarse device hint for /account/sessions, derived once at creation (never
    # re-derived or updated later -- the hint is a label for THIS session's own lifetime).
    device_hint = session_service.device_hint_from_user_agent(http.headers.get("user-agent"))
    raw_session = session_service.create_session(session, user, device_hint=device_hint)
    audit.record_event(session, audit.EVENT_LOGIN_SUCCESS, user_id=user.id, result="success")
    session.commit()
    record_request_safe(
        kind="login",
        result="success",
        user_id=user.id,
        ip_hmac=audit.ip_hmac(settings.lockout_hmac_secret, _client_ip(http)),
    )
    set_session_cookie(response, raw_session)
    set_csrf_cookie(response, raw_session)
    # DEC-050 (T13.J4-fix, DA-13-J3J4-5): a SUCCESSFUL login triggers the Ollama warm-up
    # (rag_app.warmup's single-flight guard, same one the API lifespan uses at start-up) --
    # never an unauthenticated /wake ping any more. Non-blocking, failure-tolerant (see that
    # module's own contract); never delays or fails a login response either way. T15.24.1:
    # fired HERE, on the password check alone, regardless of whether an MFA step is still
    # pending below -- the account is about to use the app either way (enrolment/
    # verification first), so there is no reason to delay pre-warming the LLM pipeline.
    warmup.trigger_warm_up()
    # T15.24.1: the cookie above is NOT a fully-usable session yet while either MFA gate is
    # still pending -- `get_current_user` refuses every route outside MFA_ENROLL_ALLOWED_
    # ROUTES/LOGIN_MFA_ALLOWED_ROUTES until one of them clears. Checked in the SAME order as
    # that gate (no enabled record -> enrolment; enabled but not yet proven THIS session ->
    # the login-mfa step) so the response always matches what the very next request would
    # see.
    mfa_record = session.get(UserMfa, user.id)
    if mfa_record is None or not mfa_record.enabled:
        return LoginResponse(detail="MFA enrolment required.", mfa_enrollment_required=True)
    if not session_service.login_mfa_verified(session, raw_session):
        return LoginResponse(detail="MFA verification required.", mfa_required=True)
    return LoginResponse(detail="Logged in.")


@router.post(
    "/auth/login/mfa",
    response_model=MessageResponse,
    tags=["identity"],
    # No `require_permission` dependency here (unlike the other MFA routes in
    # rag_app.api.admin) -- `rag_app.authz` itself imports `CurrentUserDep` from THIS
    # module, so the reverse import would be circular. `CurrentUserDep` below already
    # requires a live, authenticated session, and `get_current_user`'s own
    # LOGIN_MFA_ALLOWED_ROUTES gate is what actually decides who may reach this route at
    # all (every role has `user:base` regardless, so a permission check here would never
    # refuse anyone `get_current_user` had not already refused first).
    dependencies=[Depends(require_csrf), Depends(rate_limit_login)],
)
def login_mfa(
    request: LoginMfaRequest, http: Request, user: CurrentUserDep, session: SessionDep
) -> MessageResponse:
    """T15.24.1: the second step of a login for an account that already has MFA enabled --
    reached only through the cookie the SAME ``/auth/login`` call just issued
    (``get_current_user``'s gate lets exactly this route through while the login-time proof
    is still pending, see ``LOGIN_MFA_ALLOWED_ROUTES``). A valid TOTP code OR an unused
    recovery code marks THIS session's own ``mfa_verified_at`` (``session_service.
    set_mfa_verified`` -- the SAME writer ``mfa_step_up`` uses). Deliberately does NOT
    rotate the session id the way ``mfa_step_up`` does: that rotation protects an
    ALREADY-ESTABLISHED session from fixation across a mid-session trust elevation: here the
    session was created by this exact login a moment earlier and has not been used for
    anything else yet, so there is nothing a rotation would protect that the fresh
    ``raw_session`` from ``login()`` does not already provide. Same per-account MFA lockout
    (``rag_app.mfa.mfa_locked_until``/``record_mfa_failure``) as ``mfa_step_up``, reusing the
    SAME atomic anti-replay claims (``rag_app.mfa.claim_totp_step``/``claim_recovery_code``)
    -- a code already used on ``mfa_step_up``/``mfa_confirm``/``mfa_enroll`` cannot replay
    here either, and vice versa (all four share ``user_mfa.last_totp_step``)."""
    record = session.get(UserMfa, user.id)
    if record is None or not record.enabled:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "MFA is not enabled on this account")
    cookie_raw = http.cookies.get(session_service.SESSION_COOKIE_NAME)
    if not cookie_raw:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated")

    lock = mfa_service.mfa_locked_until(session, user.id)
    if lock is not None and lock > dt.datetime.now(dt.UTC):
        retry_after = max(1, int((lock - dt.datetime.now(dt.UTC)).total_seconds()))
        metrics.MFA_LOCKOUT_HITS_TOTAL.inc()
        audit.record_event(session, audit.EVENT_MFA_LOCKOUT, user_id=user.id, result="blocked")
        session.commit()
        record_request_safe(
            kind="mfa",
            result="locked",
            user_id=user.id,
            suspicion_reason="repeated_failures",
            ip_hmac=audit.ip_hmac(get_settings().lockout_hmac_secret, _client_ip(http)),
        )
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "too many failed attempts; MFA temporarily locked",
            headers={"Retry-After": str(retry_after)},
        )

    secret = unwrap_key(record.secret_encrypted).decode()
    step = mfa_service.verify_totp_code_with_step(secret, request.code)
    verified = step is not None and claim_totp_step(session, user.id, step)
    if not verified:
        verified = claim_recovery_code(session, user.id, request.code)

    if not verified:
        audit.record_event(
            session, audit.EVENT_MFA_STEPUP_FAILURE, user_id=user.id, result="failure"
        )
        mfa_service.record_mfa_failure(session, user.id)
        session.commit()
        record_request_safe(
            kind="mfa",
            result="failure",
            user_id=user.id,
            ip_hmac=audit.ip_hmac(get_settings().lockout_hmac_secret, _client_ip(http)),
        )
        spray_guard.record_spray_failure(http, "mfa")
        detail = "code already used" if step is not None else "invalid code"
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail)

    session_service.set_mfa_verified(session, cookie_raw)
    audit.record_event(session, audit.EVENT_MFA_STEPUP_SUCCESS, user_id=user.id, result="success")
    mfa_service.clear_mfa_lockout(session, user.id)
    session.commit()
    record_request_safe(
        kind="mfa",
        result="success",
        user_id=user.id,
        ip_hmac=audit.ip_hmac(get_settings().lockout_hmac_secret, _client_ip(http)),
    )
    warmup.trigger_warm_up()
    return MessageResponse(detail="Logged in.")


@router.post(
    "/auth/logout",
    response_model=MessageResponse,
    tags=["identity"],
    dependencies=[Depends(require_csrf)],
)
def logout(http: Request, session: SessionDep, response: Response) -> MessageResponse:
    """T12.1.3/T12.1.4: deletes the session row named by the cookie (a no-op if there is none,
    or if it does not name a live session — logout is idempotent) and always clears both
    cookies. CSRF-protected since 12a-C (``require_csrf``) — a call with no session cookie at
    all (already logged out, or never logged in) is exempt: there is nothing to protect, the
    cookie path needs a matching ``X-CSRF-Token``."""
    cookie_raw = http.cookies.get(session_service.SESSION_COOKIE_NAME)
    if cookie_raw:
        session_service.revoke(session, cookie_raw)
        session.commit()
    _clear_session_cookie(response)
    _clear_csrf_cookie(response)
    return MessageResponse(detail="Logged out.")


@router.post(
    "/auth/change-password",
    response_model=MessageResponse,
    tags=["identity"],
    dependencies=[Depends(require_csrf), Depends(rate_limit_account("change_password"))],
)
def change_password(
    request: ChangePasswordRequest, user: CurrentUserDep, response: Response, session: SessionDep
) -> MessageResponse:
    """T15.9.2: the authenticated counterpart of ``reset_password`` -- no token to consume
    (the session cookie + CSRF token together are the proof, same standard as every other
    CSRF-protected account route), but the SAME effect: a new password, EVERY session
    revoked including this one (same "logout everywhere" semantics as ``logout_everywhere``
    -- a deliberate password change is as strong a signal as a reset), and
    ``must_change_password`` cleared. The one route a forced-change session can always reach
    (``FORCED_CHANGE_ALLOWED_ROUTES``) to get itself unblocked."""
    problems = validate_password(request.password, user.email or "")
    if problems:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "; ".join(problems))
    user.password_hash = hash_password(request.password)
    user.must_change_password = False
    session_service.revoke_all(session, user.id)
    audit.record_event(session, audit.EVENT_PASSWORD_RESET, user_id=user.id, result="success")
    session.commit()
    _clear_session_cookie(response)
    _clear_csrf_cookie(response)
    return MessageResponse(detail="Password changed. Please log in again.")


@router.get(
    "/account/sessions",
    response_model=AccountSessionsResponse,
    tags=["identity"],
    dependencies=[Depends(rate_limit_account("account_sessions"))],
)
def account_sessions(
    user: CurrentUserDep, http: Request, session: SessionDep
) -> AccountSessionsResponse:
    """T15.2.1: the caller's OWN live sessions only (``CurrentUserDep`` already scopes
    everything to ``user.id`` -- there is no "list someone else's sessions" code path to
    even guard against). ``current`` is computed from the CURRENT request's own cookie
    (the frontend can never read it itself, HttpOnly) so the UI can mark "this device"
    without the backend ever handing back anything the raw cookie value could be
    reconstructed from -- the row's own hashed ``id`` is already a one-way digest."""
    cookie_raw = http.cookies.get(session_service.SESSION_COOKIE_NAME)
    current_id = hash_token(cookie_raw) if cookie_raw else None
    rows = session_service.list_sessions(session, user.id)
    return AccountSessionsResponse(
        sessions=[
            AccountSessionOut(
                id=row.id,
                device_hint=row.device_hint,
                created_at=row.created_at,
                last_seen_at=row.last_seen_at,
                current=row.id == current_id,
            )
            for row in rows
        ]
    )


@router.post(
    "/account/sessions/logout-everywhere",
    response_model=MessageResponse,
    tags=["identity"],
    dependencies=[Depends(require_csrf), Depends(rate_limit_account("logout_everywhere"))],
)
def logout_everywhere(
    user: CurrentUserDep, response: Response, session: SessionDep
) -> MessageResponse:
    """T15.2.2: revokes EVERY session of the account, including the one making this call
    (same "you are signed out everywhere, including here" semantics as a password reset's
    own ``revoke_all`` -- unlike the MFA-reset trust change, T15.2.3, there is no follow-up
    call on THIS session that still needs to work afterwards)."""
    session_service.revoke_all(session, user.id)
    session.commit()
    _clear_session_cookie(response)
    _clear_csrf_cookie(response)
    return MessageResponse(detail="Logged out everywhere.")


@router.get(
    "/auth/me",
    response_model=UserOut,
    tags=["identity"],
    dependencies=[Depends(rate_limit_account("auth_me"))],
)
def me(user: CurrentUserDep, session: SessionDep) -> UserOut:
    # T13.7.4: self-only MFA status (never a role) -- see UserOut.mfa_enabled's docstring.
    record = session.get(UserMfa, user.id)
    return UserOut(
        id=str(user.id),
        email=user.email,
        email_verified=user.email_verified,
        mfa_enabled=record is not None and record.enabled,
    )


@router.delete(
    "/account",
    response_model=MessageResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["privacy"],
    dependencies=[Depends(require_csrf), Depends(rate_limit_account("delete_account"))],
)
def delete_account(
    request: DeleteAccountRequest, http: Request, user: CurrentUserDep, session: SessionDep
) -> MessageResponse:
    """GDPR erasure, asynchronous (D-ER, T11.2b.2): one short transaction deletes the data key
    (crypto-shred), scrubs the email and password hash, marks the account deleted and queues
    the tombstone; the batched purger removes the remaining rows within 24 h. 202 Accepted.

    Security review 2026-12-22 M1: a session cookie + CSRF token alone is no longer enough --
    the caller proves the account's CURRENT password AND a one-time TOTP/recovery code, in
    this SAME call. Every failure (missing/wrong password, missing/wrong/replayed code)
    returns the SAME 403 body -- no oracle that tells an attacker which half was wrong, and
    specifically NOT ``require_fresh_reauth``: that helper raises on a bad password alone,
    before anything about the code is even looked at,
    which is itself a status-code AND timing oracle once an MFA lockout is in play (a correct
    password would additionally hit the lockout read + decrypt + TOTP computation an
    already-raised 403 never reaches). The lockout state is read FIRST and, if locked,
    answered with the SAME 429 regardless of the password (nothing about the account is
    checked at all in that branch, so there is nothing left for a password to leak). Once NOT
    locked, the password check and the code check BOTH always run, in full, before any
    branch: ``verify_password`` against a dummy hash when the account somehow has none
    (mirrors ``dummy_password_hash``'s own reasoning), and ``verify_totp_code_with_step``
    against a dummy secret (``rag_app.mfa.dummy_totp_secret``) when there is no enabled
    ``UserMfa`` record, falling back to a read-only recovery-code check
    (``rag_app.mfa.recovery_code_valid``) -- never the atomic, STATEFUL
    ``claim_totp_step``/``claim_recovery_code`` at this stage, so a wrong password can never
    burn a code that was otherwise right.

    **Lockout semantics (documented, not incidental; fix round 2).** The per-account
    MFA-lockout counter (``rag_app.mfa.record_mfa_failure``/``mfa_locked_until``) counts
    EVERY failed attempt uniformly -- wrong password, wrong code, or both -- never only code
    failures: counting code failures alone let an attacker holding ONE still-valid code
    brute-force the password at the generic per-route rate limiter's throughput with no
    account-level lockout at all (the code is never consumed on ANY failure path, so it
    never ran out). A single counter, incremented the same way whatever failed, is itself no
    oracle (unlike splitting it by proof, which would let the lockout's OWN onset time leak
    which half was wrong). A wrong password still never burns a valid code -- only a
    SUCCESSFUL attempt reaches the atomic claim below. A genuine success clears this SAME
    counter (``clear_mfa_lockout``), the same reset rule every other MFA route already
    follows.

    Only once BOTH proofs are confirmed right does the code's atomic anti-replay claim
    (``claim_totp_step``/``claim_recovery_code``) actually run -- on THIS session, with no
    commit of its own, so it shares the SAME transaction as ``request_erasure`` below: a 503
    (lock/statement timeout) rolls the claim back together with the erasure's own partial
    writes, a busy row never burns the user's one-time code, and a lost race against a
    concurrent claim of the SAME code (both proofs genuinely right, just unlucky timing --
    not a guess) is treated as an ordinary re-auth failure (403), never counted toward the
    lockout, and never a 500.

    **Security review 2026-12-22 M2:** refuses (409, clear message) when the caller is an
    admin AND the only remaining live admin account -- same ``FOR UPDATE`` row-lock count
    shape as ``rag_app.api.admin.admin_erase_user``'s DEC-033 guard
    (``rag_app.switches.store.guard_last_live_admin``), so self-erase stays allowed whenever
    at least one OTHER live admin remains, exactly like that admin-triggered route already
    does.

    See docs/adr/adr_phase06_gdpr_erasure.md and docs/adr/adr_phase11_stability.md.
    """
    lock = mfa_service.mfa_locked_until(session, user.id)
    if lock is not None and lock > dt.datetime.now(dt.UTC):
        retry_after = max(1, int((lock - dt.datetime.now(dt.UTC)).total_seconds()))
        metrics.MFA_LOCKOUT_HITS_TOTAL.inc()
        audit.record_event(session, audit.EVENT_MFA_LOCKOUT, user_id=user.id, result="blocked")
        session.commit()
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "too many failed attempts; MFA temporarily locked",
            headers={"Retry-After": str(retry_after)},
        )

    # Password check -- ALWAYS run (constant-time, dummy hash when there is none), never
    # short-circuited by -- or ahead of -- the code check below.
    password_hash = user.password_hash if user.password_hash is not None else dummy_password_hash()
    password_ok = user.password_hash is not None and verify_password(
        request.current_password, password_hash
    )

    # Code check -- ALWAYS run too, regardless of the password result above: a dummy secret
    # keeps the same decrypt+TOTP computation on the no-MFA-record path, and this is a
    # READ-ONLY check (never the stateful claim) so a password failure below can never burn
    # an otherwise-valid code.
    record = session.get(UserMfa, user.id)
    if record is not None and record.enabled:
        secret = unwrap_key(record.secret_encrypted).decode()
    else:
        secret = mfa_service.dummy_totp_secret()
    step = mfa_service.verify_totp_code_with_step(secret, request.code)
    code_ok = step is not None
    if not code_ok:
        code_ok = (
            record is not None
            and record.enabled
            and (mfa_service.recovery_code_valid(session, user.id, request.code))
        )

    if not (password_ok and code_ok):
        # Every failed attempt counts toward the SAME lockout, whichever proof was wrong --
        # a wrong password with an otherwise-valid code must NOT get a free pass to brute-
        # force the password at the generic rate limiter's throughput alone (a still-valid
        # code would otherwise never cost the attacker anything, since the code itself is
        # never consumed here either way -- the claim only runs in the success branch
        # below). One uniform counter for every failure kind is itself no oracle.
        audit.record_event(
            session, audit.EVENT_MFA_STEPUP_FAILURE, user_id=user.id, result="failure"
        )
        mfa_service.record_mfa_failure(session, user.id)
        session.commit()
        spray_guard.record_spray_failure(http, "mfa")
        raise HTTPException(status.HTTP_403_FORBIDDEN, "re-authentication required")

    # Both proofs confirmed right -- NOW, and only now, actually claim the code atomically.
    verified = (step is not None and claim_totp_step(session, user.id, step)) or (
        step is None and claim_recovery_code(session, user.id, request.code)
    )
    if not verified:
        # Lost a race against a concurrent claim of the SAME code (X10): both proofs were
        # genuinely right, just unlucky timing -- not a guess, so it does not count toward
        # the lockout above. An ordinary re-auth failure, never a 500; nothing erased.
        session.rollback()
        raise HTTPException(status.HTTP_403_FORBIDDEN, "re-authentication required")

    # A genuine success resets the SAME counter the failures above increment -- the existing
    # rule every other MFA route already follows (`mfa_step_up`/`login_mfa`).
    mfa_service.clear_mfa_lockout(session, user.id)

    try:
        if user.role == "admin":
            try:
                guard_last_live_admin(session, user.id)
            except LastActiveAdminError as exc:
                session.rollback()
                raise HTTPException(
                    status.HTTP_409_CONFLICT, "cannot erase the only remaining admin account"
                ) from exc
        request_erasure(session, user.id)
    except OperationalError as exc:
        # The short transaction (or the last-admin guard's FOR UPDATE) hit its lock/statement
        # timeout (another transaction holds the row): nothing was changed (rolled back) — a
        # retryable 503, not a 500 (DA-G1-4; DA-sec-last-admin-3 for the guard).
        # Rolls back the TOTP/recovery claim above too (never committed on its own) -- the
        # user's code is not burned, a retry with a fresh one works.
        session.rollback()
        if getattr(exc.orig, "sqlstate", None) in ERASURE_RETRYABLE_SQLSTATES:
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "The account is busy right now; nothing was deleted. Please try again.",
                headers={"Retry-After": str(ERASURE_RETRY_AFTER_SECONDS)},
            ) from exc
        raise
    return MessageResponse(detail=ERASURE_ACCEPTED_MESSAGE)
