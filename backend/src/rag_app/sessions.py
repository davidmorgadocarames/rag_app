"""Server-side sessions (T12.1.2; P12-D3): a 256-bit random ID (``secrets.token_urlsafe(32)``)
carried by the ``__Host-secrag_session`` cookie — only its SHA-256 hash (``rag_app.security.
hash_token``, already used for e-mail verification tokens) is the primary key of the
``sessions`` table (0006), so a stolen row never yields a usable session on its own.

Idle timeout is refreshed on every throttled touch (``last_seen_at`` is written at most once
per ``LAST_SEEN_THROTTLE_SECONDS``); the absolute timeout is fixed at creation and never
extended, however active the session stays. Admin timeouts (shorter) are read from
``user.role`` — not available before 12b (T12.3.3), but the policy already applies to the
default ``'user'`` role today. These are code constants on purpose (B6): a session lifetime is
a security policy, not an Azure configuration value.

``authenticate`` is the single entry point ``get_current_user`` (``rag_app.api.auth``) uses
for the cookie path: an unknown, idle-expired, absolute-expired or already-revoked (row
missing) session all resolve to ``None`` — the caller cannot tell which, by design (DA-G2-1
style: no information disclosure through the rejection reason).
"""

from __future__ import annotations

import datetime as dt
import re
import secrets
import uuid

from sqlalchemy import delete, select, text, update
from sqlalchemy.orm import Session

from rag_app import audit
from rag_app.config import get_settings
from rag_app.db.models import User, UserSession
from rag_app.security import hash_token

# Cookie name: the `__Host-` prefix (RFC 6265bis) requires `Secure`, `Path=/` and no `Domain`
# attribute — the browser then refuses to accept it from anything but this exact origin over
# HTTPS, which is why httpx/TestClient needs an `https://` base_url to keep it in tests (B7).
SESSION_COOKIE_NAME = "__Host-secrag_session"

# secrets.token_urlsafe(n) draws n random bytes: 32 = 256 bits (B6).
SESSION_ID_BYTES = 32

# P12-D3 (T15.2.9/DEBT-055d unified the idle figure, 2026-11-29: was 30 min for ordinary
# users, 15 for admins -- a short idle window is now the SAME for everyone; the absolute
# ceiling still differs, admins keep the shorter one). 15 min idle / 12 h absolute for
# ordinary users; admins 15 min / 8 h.
IDLE_TIMEOUT_MINUTES = 15
ABSOLUTE_TIMEOUT_HOURS = 12
ADMIN_IDLE_TIMEOUT_MINUTES = 15
ADMIN_ABSOLUTE_TIMEOUT_HOURS = 8
ADMIN_ROLE = "admin"

# T15.2.7 (DEBT-055b, DA-13-C-5): a step-up decays on its own after this many minutes, not
# only on logout/rotation/a fresh session -- the low end of the plan's 15-30 min range
# (value fixed at T15.0's scoping step). `mfa_verified_at` below applies this to EVERY
# reader (require_permission_and_mfa, the admin SSE stream's recheck) in one place.
MFA_STEP_UP_TTL_MINUTES = 15

# last_seen_at (and the idle timeout it drives) is only written this often — never on every
# authenticated request — to keep the common path a read-only lookup.
LAST_SEEN_THROTTLE_SECONDS = 60

COOKIE_PATH = "/"

# T15.2.1: a short, coarse device/browser hint from `User-Agent`, never the raw header or
# an IP. Deliberately coarse (a handful of named browsers/OSes, "Unknown device" otherwise)
# -- this is a recognition aid for the account owner on /account/sessions, not a
# fingerprinting feature; it must never grow precise enough to narrow down a real device
# among many (same spirit as rag_app.client_ip's "signed, never raw" IP handling).
_BROWSER_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"Edg/", "Edge"),
    (r"OPR/|Opera", "Opera"),
    (r"Firefox/", "Firefox"),
    (r"Chrome/", "Chrome"),
    (r"Version/.*Safari/", "Safari"),  # checked after Chrome: Chrome's UA also says "Safari"
)
_OS_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"Windows", "Windows"),
    # Checked BEFORE "Mac OS X": iOS's own UA literally contains the substring "like Mac OS
    # X" (Apple's historical compatibility quirk), so the narrower iPhone/iPad check must
    # win first or every iOS session would be mislabelled "macOS".
    (r"iPhone|iPad", "iOS"),
    (r"Mac OS X", "macOS"),
    (r"Android", "Android"),
    (r"Linux", "Linux"),
)


def device_hint_from_user_agent(user_agent: str | None) -> str | None:
    """A ``None``/blank header hints nothing (``None``, not a placeholder string -- the
    caller/UI decides how to render that). Otherwise ``"<Browser> on <OS>"``, falling back
    to whichever half actually matched (just the browser, just the OS, or the fixed string
    below when neither pattern matched at all)."""
    if not user_agent or not user_agent.strip():
        return None
    browser = next((name for pat, name in _BROWSER_PATTERNS if re.search(pat, user_agent)), None)
    os_name = next((name for pat, name in _OS_PATTERNS if re.search(pat, user_agent)), None)
    if browser and os_name:
        return f"{browser} on {os_name}"
    if browser:
        return browser
    if os_name:
        return os_name
    return "Unknown device"


def _idle_timeout(role: str) -> dt.timedelta:
    minutes = ADMIN_IDLE_TIMEOUT_MINUTES if role == ADMIN_ROLE else IDLE_TIMEOUT_MINUTES
    return dt.timedelta(minutes=minutes)


def _absolute_timeout(role: str) -> dt.timedelta:
    hours = ADMIN_ABSOLUTE_TIMEOUT_HOURS if role == ADMIN_ROLE else ABSOLUTE_TIMEOUT_HOURS
    return dt.timedelta(hours=hours)


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def create_session(
    session: Session,
    user: User,
    *,
    now: dt.datetime | None = None,
    device_hint: str | None = None,
) -> str:
    """Insert a new session row for ``user``; return the RAW token (never stored — only its
    hash is). ``device_hint`` (T15.2.1) is the caller's already-derived, coarse label (see
    ``device_hint_from_user_agent``) -- this function never looks at a request itself, to
    stay testable without one. Caller commits.

    T15.19.2 (block inactive-accounts): a new session IS a login -- the one call site every
    successful ``rag_app.api.auth.login`` already goes through, so ``users.last_login_at``
    is stamped HERE rather than duplicating the write in the login route itself (also keeps
    ``rag_app.accounts.inactivity``'s read/write of this column off ``rag_app.api.auth``,
    which a concurrently-running block owned at the time this was written). Raw SQL, not
    ``user.last_login_at = moment`` -- the same reason: the ORM ``User`` model (``rag_app.
    db.models``) is owned by that same concurrently-running block, so this column is never
    declared as a mapped attribute, only read/written through ``text()`` (the purger/erasure
    modules already do most of their own work this way).

    ASVS V7.1.2 (block asvs-auth-recovery): evicts the OLDEST live session first when
    ``user`` already has ``Settings.max_sessions_per_account`` of them -- the NEW session
    below is always still created (an 11th login always succeeds; only an OLD one is
    evicted)."""
    moment = now if now is not None else _now()
    evicted = _evict_oldest_session_over_cap(session, user.id)
    raw = secrets.token_urlsafe(SESSION_ID_BYTES)
    role = user.role or "user"
    session.add(
        UserSession(
            id=hash_token(raw),
            user_id=user.id,
            created_at=moment,
            last_seen_at=moment,
            idle_expires_at=moment + _idle_timeout(role),
            absolute_expires_at=moment + _absolute_timeout(role),
            device_hint=device_hint,
            evicted_other_on_create=evicted,
        )
    )
    session.execute(
        text("UPDATE users SET last_login_at = :moment WHERE id = :uid"),
        {"moment": moment, "uid": user.id},
    )
    return raw


def _evict_oldest_session_over_cap(session: Session, user_id: uuid.UUID) -> bool:
    """ASVS V7.1.2 (block asvs-auth-recovery): row-locks every LIVE session of ``user_id``
    (DEC-033 shape, same "lock before counting" pattern ``rag_app.api.admin.
    admin_erase_user``'s last-admin guard uses) and, once the count already reaches
    ``Settings.max_sessions_per_account``, deletes the single OLDEST one (by ``created_at``
    -- a deliberately creation-time, not ``last_seen_at``, ordering: the brief's own wording
    is "the OLDEST is closed", and ordering by ``last_seen_at`` would let an attacker keep
    their own session "freshest" to force a legitimate, older one out instead, or vice
    versa). Returns whether a row was actually evicted (``create_session`` stores this on
    the NEW row so ``GET /account/sessions`` can show a one-time notice).

    Locking every row of this user (not just a candidate oldest one) means a second,
    concurrent login for the SAME user blocks on this same lock; by the time it is granted
    it re-reads the (by then already evicted-and-inserted) current state, so two logins
    landing together evict two DIFFERENT rows rather than racing over the same one or
    leaving the account over/under the cap (same reasoning the admin last-admin guard's own
    docstring gives for locking the whole set before deciding)."""
    cap = get_settings().max_sessions_per_account
    rows = session.scalars(
        select(UserSession)
        .where(UserSession.user_id == user_id)
        .order_by(UserSession.created_at.asc(), UserSession.id.asc())
        .with_for_update()
    ).all()
    if len(rows) < cap:
        return False
    oldest = rows[0]
    _delete_row(session, oldest.id)
    audit.record_event(
        session, audit.EVENT_SESSION_REVOKED, user_id=user_id, result="session_cap_overflow"
    )
    return True


def _row(session: Session, raw: str) -> UserSession | None:
    return session.scalar(select(UserSession).where(UserSession.id == hash_token(raw)))


def _delete_row(session: Session, session_id: str) -> None:
    session.execute(delete(UserSession).where(UserSession.id == session_id))


def authenticate(session: Session, raw: str, *, now: dt.datetime | None = None) -> User | None:
    """Unknown / idle-expired / absolute-expired / revoked (row missing) -> ``None``, and an
    expired row found along the way is deleted (lazy cleanup — the purger would get it later
    anyway). A still-valid session gets its ``last_seen_at``/``idle_expires_at`` touched,
    throttled to at most once per ``LAST_SEEN_THROTTLE_SECONDS``. Caller commits."""
    moment = now if now is not None else _now()
    row = _row(session, raw)
    if row is None:
        return None
    if moment >= row.idle_expires_at or moment >= row.absolute_expires_at:
        _delete_row(session, row.id)
        return None
    user = session.scalar(select(User).where(User.id == row.user_id, User.deleted_at.is_(None)))
    if user is None:  # erased since the session was created
        _delete_row(session, row.id)
        return None
    if (moment - row.last_seen_at) >= dt.timedelta(seconds=LAST_SEEN_THROTTLE_SECONDS):
        row.last_seen_at = moment
        row.idle_expires_at = moment + _idle_timeout(user.role or "user")
    return user


def check_still_valid(session: Session, raw: str, *, now: dt.datetime | None = None) -> User | None:
    """Read-only twin of ``authenticate`` (T13.4.1): the admin SSE stream re-checks auth on
    every tick WITHOUT extending the session's idle timeout just because the stream is still
    open in a background tab -- a stream a user walked away from must still idle-expire on
    schedule. Same unknown / idle-expired / absolute-expired / revoked(row missing) / erased
    -> ``None`` collapse as ``authenticate``, but never writes ``last_seen_at``/
    ``idle_expires_at`` and never deletes an expired row (no side effects at all; the lazy
    cleanup ``authenticate`` does is still reachable through a real request or the purger)."""
    moment = now if now is not None else _now()
    row = _row(session, raw)
    if row is None:
        return None
    if moment >= row.idle_expires_at or moment >= row.absolute_expires_at:
        return None
    return session.scalar(select(User).where(User.id == row.user_id, User.deleted_at.is_(None)))


def mfa_verified_at(
    session: Session, raw: str, *, now: dt.datetime | None = None
) -> dt.datetime | None:
    """The live session's ``mfa_verified_at`` (T12.3.5): ``None`` when the session never
    stepped up, does not name a live row, OR the step-up has DECAYED past
    ``MFA_STEP_UP_TTL_MINUTES`` (T15.2.7/DEBT-055b, DA-13-C-5's gap) -- the caller cannot
    tell which, by design, same reasoning as ``authenticate``'s own collapsed ``None``. The
    underlying row/column is left untouched either way (a decayed step-up does not revoke
    the session itself, only the elevated privilege it granted); a fresh step-up
    (``set_mfa_verified``) is the only way to clear it. A read-only lookup -- ``get_current_
    user`` exposes the result on ``request.state`` for ``rag_app.authz.
    require_permission_and_mfa``; it does not throttle/touch ``last_seen_at`` (``authenticate``
    already does that for the same request)."""
    moment = now if now is not None else _now()
    row = _row(session, raw)
    if row is None or row.mfa_verified_at is None:
        return None
    if moment - row.mfa_verified_at >= dt.timedelta(minutes=MFA_STEP_UP_TTL_MINUTES):
        return None
    return row.mfa_verified_at


def login_mfa_verified(session: Session, raw: str) -> bool:
    """T15.24.1 (ASVS V6.3.3, DEC-156 Q1): has THIS session ever completed its login-time
    MFA proof? Unlike ``mfa_verified_at`` above, this NEVER decays -- a login-time proof
    (``rag_app.api.auth.login_mfa``) or an equivalent first-enrolment confirm (``rag_app.
    api.admin.mfa_confirm``, which already demands a current code) must satisfy the login
    gate for the session's WHOLE lifetime, not just ``MFA_STEP_UP_TTL_MINUTES`` -- an
    ordinary user would otherwise be asked for a fresh code again every 15 idle minutes just
    to keep using the app, which is the step-up TTL's job for ADMIN-grade actions, not this
    one. Reads the SAME raw column ``set_mfa_verified`` already writes -- no new
    session-table column, no migration (the design this block's brief preferred). ``False``
    for an unknown/already-revoked raw id, same fail-closed collapse as ``authenticate``."""
    row = _row(session, raw)
    return row is not None and row.mfa_verified_at is not None


def set_mfa_verified(session: Session, raw: str, *, now: dt.datetime | None = None) -> None:
    """Mark the live session named by ``raw`` as having completed MFA step-up (T12.3.5) at
    ``now``. A no-op if ``raw`` does not name a live session. Caller commits.

    Called right after ``rotate`` on the NEW raw id -- ``create_session``/``rotate`` never
    set ``mfa_verified_at`` themselves (it stays NULL until a real step-up), so this is the
    only writer."""
    moment = now if now is not None else _now()
    session.execute(
        update(UserSession).where(UserSession.id == hash_token(raw)).values(mfa_verified_at=moment)
    )


def revoke(session: Session, raw: str) -> None:
    """Delete the session named by ``raw``; a no-op if it does not exist. Caller commits."""
    session.execute(delete(UserSession).where(UserSession.id == hash_token(raw)))


def revoke_all(session: Session, user_id: uuid.UUID) -> None:
    """Delete every session of ``user_id`` (logout-everywhere, erasure, password reset).
    Caller commits. T15.3.2: logs a single ``session_revoked`` audit event per call, not one
    per deleted row -- the trust-change event is what matters, not the row count."""
    session.execute(delete(UserSession).where(UserSession.user_id == user_id))
    audit.record_event(session, audit.EVENT_SESSION_REVOKED, user_id=user_id, result="all")


def revoke_all_except(session: Session, user_id: uuid.UUID, keep_raw: str) -> None:
    """T15.2.3 (DEBT-055 bundle's "revoke on trust change", the MFA-reset case): delete
    every OTHER session of ``user_id`` -- ``keep_raw``'s own row survives. Used by
    ``rag_app.api.admin.mfa_enroll``'s re-enrolment branch: swapping the second factor is a
    strong-enough trust change to end every other device, but the CURRENT request is mid-
    flow (it still needs its session alive to reach ``/account/mfa/confirm`` next) -- unlike
    a password reset (``revoke_all``, no session context at that point) there IS a "this
    one" to keep. Caller commits. T15.3.2: same single audit event per call as ``revoke_all``."""
    session.execute(
        delete(UserSession).where(
            UserSession.user_id == user_id, UserSession.id != hash_token(keep_raw)
        )
    )
    audit.record_event(
        session, audit.EVENT_SESSION_REVOKED, user_id=user_id, result="all_except_current"
    )


def list_sessions(session: Session, user_id: uuid.UUID) -> list[UserSession]:
    """T15.2.1: every live row for ``user_id``, most-recently-active first --
    ``/account/sessions``'s own data. Read-only; a purely informational list (``device_hint``,
    ``created_at``, ``last_seen_at`` — never a raw IP, T15.2.1's own Done-when)."""
    return list(
        session.scalars(
            select(UserSession)
            .where(UserSession.user_id == user_id)
            .order_by(UserSession.last_seen_at.desc())
        )
    )


def clear_session_cap_notice(session: Session, raw: str) -> bool:
    """ASVS V7.1.2 (block asvs-auth-recovery): atomically reads-and-clears the ONE-TIME
    ``evicted_other_on_create`` flag of the live session named by ``raw`` -- ``True`` iff it
    WAS set (the caller, ``rag_app.api.auth.account_sessions``, only shows the notice when
    this returns ``True``). One ``UPDATE ... WHERE evicted_other_on_create`` statement, not
    a SELECT-then-UPDATE (X10): a page refreshed twice at once can never both see the
    notice. Caller commits; a no-op (``False``) for an unknown/already-revoked raw id."""
    cleared = session.execute(
        update(UserSession)
        .where(UserSession.id == hash_token(raw), UserSession.evicted_other_on_create)
        .values(evicted_other_on_create=False)
    )
    return cleared.rowcount > 0


def rotate(session: Session, raw: str, *, now: dt.datetime | None = None) -> str | None:
    """Delete the session named by ``raw`` and create a fresh one (new ID) for the same
    user; ``None`` when ``raw`` does not name a live session (the old ID is still gone,
    whatever the reason — never silently kept). The new row keeps the OLD one's
    ``device_hint`` (T15.2.1) -- a step-up rotation is the same physical device, not a new
    one to re-derive a hint for (no ``Request`` is threaded through rotate at all). Caller
    commits."""
    moment = now if now is not None else _now()
    row = _row(session, raw)
    if row is None:
        return None
    user = session.scalar(select(User).where(User.id == row.user_id))
    device_hint = row.device_hint
    _delete_row(session, row.id)
    if user is None:
        return None
    return create_session(session, user, now=moment, device_hint=device_hint)
