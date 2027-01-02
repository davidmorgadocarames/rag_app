"""The security audit log (0010, T15.3.1-5, DEBT-007).

``record_event`` is the single writer every call site in this codebase uses
(``rag_app.admin_audit.record_admin_action``, ``rag_app.api.auth``, ``rag_app.api.admin``,
``rag_app.api.deps``, ``rag_app.csp_report``, ``rag_app.erasure``, ``rag_app.sessions``,
``rag_app.admin``'s offline CLI) -- never a direct ``session.add(AuditEvent(...))`` anywhere
else, so the event-type vocabulary (``EVENT_TYPES``) stays the single source of truth a test
can pin.

**No PII (X4/T15.3.2).** ``target`` is always an opaque identifier (an id, a bucket/action
name) -- never an email or any other raw value a caller submitted, same convention as
``rag_app.admin_audit.record_admin_action``'s own docstring. An IP, where one is available
and worth recording at all, is only ever ``ip_hmac(...)`` below -- the keyed digest, never
the raw address (same "signed/hashed, never raw" rule as ``rag_app.client_ip``). Reusing
``LOCKOUT_HMAC_SECRET`` for this hash (rather than a brand-new dedicated secret) is a
deliberate, disclosed simplification (see the 15-C block report): it is already a
non-reversible keyed digest used elsewhere in this codebase for a similar purpose
(correlating repeat activity from one source without storing the raw value), never a
signing/authentication key, so reusing it here creates no forgery surface.

**Append-only (T15.3.3).** The restricted app role (``secrag_app``) has ``INSERT, SELECT``
only on ``audit_events`` (0010's migration revokes ``UPDATE``/``DELETE`` right after the
broad grant every other table gets) -- enforced at the database level, not just by this
module never calling ``UPDATE``/``DELETE`` itself.

**Erasure (T15.3.5).** ``rag_app.erasure.PURGE_STEPS`` carries the ``audit_events``
pseudonymisation step (nulls ``user_id``, row kept) -- see that module.

**Retention (T15.3.4).** ``retention_sweep`` below is the daily audit-retention Job's own
query (``secrag_retention``, ``DELETE`` only) -- age-based, same shape as
``rag_app.lockout.purge_expired_lockouts``.

**Dedup (T15.24.5, V16.3.2/V16.3.4).** ``audit_events`` stays strictly append-only (above) --
a permission-probing/error-triggering scanner must not be able to flood it with one row per
request. ``record_deduped_event`` keeps the counter/window state in a SEPARATE tiny table,
``audit_event_dedup`` (migration 0027, renumbered from 0024, then 0026, to keep a single
alembic head across two update merges -- see that file's own header), never on
``audit_events`` itself: ONE atomic
``INSERT ... ON CONFLICT (dedup_key) DO UPDATE`` (X10, no SELECT-then-write, same template as
``rag_app.lockout.record_failed_login``/``rag_app.alerts.events.record_security_event``)
both advances/resets the window and tells the caller, via the returned
``occurrence_count``, whether this is the FIRST occurrence in a fresh window (the real
``audit_events`` row is written) or a repeat within the SAME window (suppressed -- only the
counter grows). ``dedup_key`` is a keyed digest (``ip_hmac`` above, reused on arbitrary
string material, not just IPs) -- no personal data, same "callers choose it, never derive it
from a raw email" rule ``rag_app.alerts.events.record_security_event``'s own ``dedup_key``
already follows, and -- like ``SecurityAlert`` (0014) -- structurally outside X3's scan (no
``user_id``/``*_hmac``-named column, no FK to ``users``): ``sweep_event_dedup`` below purges
it after ``AUDIT_EVENT_DEDUP_RETENTION_DAYS`` regardless, so nothing here is a durable record
of user activity, only short-lived flood-protection state (same reasoning as 0014's own
"no purge-step entry beyond the age-based retention sweep" note).
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import uuid

from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from rag_app.db.models import AuditEvent

logger = logging.getLogger("rag_app.audit")

# --- event types (T15.3.2) -----------------------------------------------------------------

EVENT_LOGIN_SUCCESS = "login_success"
EVENT_LOGIN_FAILURE = "login_failure"
EVENT_LOCKOUT = "lockout"
EVENT_MFA_ENROLL = "mfa_enroll"
EVENT_MFA_CONFIRM = "mfa_confirm"
EVENT_MFA_STEPUP_SUCCESS = "mfa_stepup_success"
EVENT_MFA_STEPUP_FAILURE = "mfa_stepup_failure"
EVENT_MFA_REENROLL = "mfa_reenroll"
# T15.11.1 (12-attack review req C1): the account is currently MFA-locked -- a request that
# never even reaches a code check (same split as EVENT_LOCKOUT vs EVENT_LOGIN_FAILURE).
EVENT_MFA_LOCKOUT = "mfa_lockout"
EVENT_ROLE_CHANGE = "role_change"
EVENT_ADMIN_ACTION = "admin_action"
EVENT_ERASURE_REQUESTED = "erasure_requested"
EVENT_PASSWORD_RESET = "password_reset"
EVENT_SESSION_REVOKED = "session_revoked"
EVENT_RATE_LIMIT_BLOCK = "rate_limit_block"
EVENT_CSP_REPORT = "csp_report"
# T15.9.1/T15.9.2 (DEC-072): closed signup. ``EVENT_ACCOUNT_CREATED_BY_ADMIN`` is keyed by
# the NEW account's own user_id (never the admin's, never the e-mail address) -- the admin's
# own identity is already recorded separately by ``rag_app.admin_audit.record_admin_action``
# (``EVENT_ADMIN_ACTION``) in the SAME request. ``EVENT_NEW_ACCOUNT_CAP_HIT`` has no
# user_id/target at all (there is no account to key it by -- the cap refused creation).
EVENT_ACCOUNT_CREATED_BY_ADMIN = "account_created_by_admin"
EVENT_NEW_ACCOUNT_CAP_HIT = "new_account_cap_hit"
# T15.9.4 (DEC-072 = D1, block 15-G2): invite links. EVENT_INVITE_CREATED/EVENT_INVITE_REVOKED
# are keyed by the ADMIN's own user_id (the acting admin -- rag_app.admin_audit.
# record_admin_action also logs the SAME request's admin_action event, same split as
# EVENT_ACCOUNT_CREATED_BY_ADMIN's own docstring above); target is the invite's own opaque id,
# never the token. EVENT_INVITE_REDEEMED is keyed by the NEW account's own user_id (the
# redeeming caller, unauthenticated until this point -- there is no admin in this request).
EVENT_INVITE_CREATED = "invite_created"
EVENT_INVITE_REDEEMED = "invite_redeemed"
EVENT_INVITE_REVOKED = "invite_revoked"
# T15.19.1 (block dsar-export, dormant/X13): "export my data" -- both keyed by the OWNER's own
# user_id (there is no admin involved in either). EVENT_EXPORT_DOWNLOADED is recorded by the
# SAME atomic one-use token-consuming statement's caller, never on a mere status poll.
EVENT_EXPORT_REQUESTED = "export_requested"
EVENT_EXPORT_DOWNLOADED = "export_downloaded"
# Optional SSO (dormant/X13): a successful OIDC login (new or returning account) and
# the one-time account-creation event on FIRST login, same "creation is its own event, every
# login is also logged" split as the admin-created path's own
# EVENT_ACCOUNT_CREATED_BY_ADMIN/EVENT_LOGIN_SUCCESS pair above. Both keyed by the account's
# own user_id -- there is no admin in either event.
EVENT_SSO_LOGIN = "sso_login"
EVENT_SSO_ACCOUNT_CREATED = "sso_account_created"
# The department is re-resolved from the IdP's current group claim on EVERY
# login (not just the first) -- this is the one event for when that re-resolution actually
# changes which department SSO itself manages for this account (e.g. a group was removed at
# the IdP). Keyed by the account's own user_id, `target` is the NEW department code.
EVENT_SSO_DEPARTMENT_CHANGED = "sso_department_changed"
# T15.24.5 (block asvs-audit, V16.3.2/V16.3.4 -- Repudiation, docs/security/THREAT_MODEL.md):
# EVENT_AUTHZ_DENIED is keyed by the DENIED caller's own user_id (every call site --
# rag_app.authz.require_permission/require_permission_and_mfa, the ownership-404 path -- is
# already past authentication); target is the permission string or the owned-route's id
# param NAME, never the raw path/body a caller submitted. EVENT_UNEXPECTED_ERROR has no
# user_id (the global handler in rag_app.api.app may run before a user was ever resolved);
# target is the route path/pattern, result is the exception's CLASS NAME only -- never
# str(exc), which could otherwise echo back whatever triggered it.
EVENT_AUTHZ_DENIED = "authz_denied"
EVENT_UNEXPECTED_ERROR = "unexpected_error"
# A chunk the hidden-text detector flagged at ingestion time was actually CITED in an answer
# shown to a user -- the user-facing incident, kept separate from the detector's own
# document-load telemetry (which never writes to this log, only to the ingestion/report-only
# logs -- see ``rag_app.hidden_text``). Keyed by the ANSWERING user's own user_id (same split
# as every other per-request event here); ``target`` is the cited chunk's own opaque
# ``chunk_uid`` -- never the chunk's text.
EVENT_HIDDEN_TEXT_DETECTED = "hidden_text_detected"
# A canary leak, a blocked jailbreak attempt or an identity/capability override claim
# already trigger a ``rag_app.alerts.record_security_event_safe`` e-mail (30-day dedup row)
# -- these three ALSO get a permanent row here (90-day AUDIT_RETENTION_DAYS, same as every
# other event type) so an attempt older than the alert table's retention still leaves a
# trace. No new mechanism: same call sites, same session, same "caller commits" contract as
# every other ``record_event`` call.
EVENT_CANARY_LEAK = "canary_leak"
EVENT_JAILBREAK_BLOCKED = "jailbreak_blocked"
EVENT_IDENTITY_OVERRIDE = "identity_override"

EVENT_TYPES = frozenset(
    {
        EVENT_LOGIN_SUCCESS,
        EVENT_LOGIN_FAILURE,
        EVENT_LOCKOUT,
        EVENT_MFA_ENROLL,
        EVENT_MFA_CONFIRM,
        EVENT_MFA_STEPUP_SUCCESS,
        EVENT_MFA_STEPUP_FAILURE,
        EVENT_MFA_REENROLL,
        EVENT_MFA_LOCKOUT,
        EVENT_ROLE_CHANGE,
        EVENT_ADMIN_ACTION,
        EVENT_ERASURE_REQUESTED,
        EVENT_PASSWORD_RESET,
        EVENT_SESSION_REVOKED,
        EVENT_RATE_LIMIT_BLOCK,
        EVENT_CSP_REPORT,
        EVENT_ACCOUNT_CREATED_BY_ADMIN,
        EVENT_NEW_ACCOUNT_CAP_HIT,
        EVENT_INVITE_CREATED,
        EVENT_INVITE_REDEEMED,
        EVENT_INVITE_REVOKED,
        EVENT_EXPORT_REQUESTED,
        EVENT_EXPORT_DOWNLOADED,
        EVENT_SSO_LOGIN,
        EVENT_SSO_ACCOUNT_CREATED,
        EVENT_SSO_DEPARTMENT_CHANGED,
        EVENT_AUTHZ_DENIED,
        EVENT_UNEXPECTED_ERROR,
        EVENT_HIDDEN_TEXT_DETECTED,
        EVENT_CANARY_LEAK,
        EVENT_JAILBREAK_BLOCKED,
        EVENT_IDENTITY_OVERRIDE,
    }
)

# Anomaly alerting (T15.3.6): event types the dashboard banner counts over a recent window.
# Kept here (not re-derived from EVENT_TYPES) so adding a new, non-anomalous event type later
# does not silently start firing the banner.
ANOMALY_EVENT_TYPES = frozenset(
    {
        EVENT_LOGIN_FAILURE,
        EVENT_LOCKOUT,
        EVENT_MFA_STEPUP_FAILURE,
        EVENT_MFA_LOCKOUT,
        EVENT_RATE_LIMIT_BLOCK,
        EVENT_CSP_REPORT,
        EVENT_NEW_ACCOUNT_CAP_HIT,
        EVENT_AUTHZ_DENIED,
        EVENT_UNEXPECTED_ERROR,
    }
)

# Admin-action telemetry (soft dashboard signal, never a hard block on an admin):
# ``EVENT_ADMIN_ACTION`` is one coarse event type covering every ``record_admin_action`` call
# (``rag_app.admin_audit``), including harmless ones (``create_invite``, ``defence_lab_run``,
# a non-accounts ``switch_set``). Counting the whole type would treat ordinary admin traffic
# as anomalous, so the dashboard filters on the ACTION string this frozenset names instead of
# adding ``EVENT_ADMIN_ACTION`` itself to ``ANOMALY_EVENT_TYPES``. Kept here (single source of
# truth, same discipline as ``ANOMALY_EVENT_TYPES`` above) as the exact, explicit vocabulary of
# destructive actions: erasing a user, blocking an IP, suspending a user and switching off a
# feature via the request-log action route (``rag_app.api.admin_requests``) and the direct
# erase-user route (``rag_app.api.admin``) -- each is stored as the literal action string, with
# ``admin_audit.record_admin_action``'s own ``f"{action}:{target}"`` convention appending the
# opaque target id after a colon, so a consumer matches on a ``"<action>:"`` prefix, never an
# exact string.
ADMIN_DESTRUCTIVE_ACTIONS = frozenset(
    {
        "erase_user",
        "request_action:suspend_user",
        "request_action:block_ip",
        "request_action:switch_off_feature",
    }
)

# The generic ``/admin/switches`` set route (``rag_app.api.admin_switches``) can engage the
# EXACT SAME switches the request-log action route does (``accounts:suspend_user:<id>``,
# ``accounts:block_ip:<ip_hmac>``, a ``rollout:<feature_id>`` turned off) through a different
# action string ("switch_set", audited as ``target=f"switch_set:{switch_id}"``,
# ``result=<mode>``) -- without this, an admin could evade the signal above by using the
# generic path for the same destructive effect. Each pair names the switch id's own prefix
# (``rag_app.switches.store.accounts_suspend_user_id``/``accounts_block_ip_id``/
# ``rollout_id``) and the MODE that actually engages it (turning a switch "on" engages a
# suspend/block; turning a rollout switch "off" is what disables a feature -- the opposite
# mode on either kind is the harmless, non-destructive direction and must not count).
ADMIN_DESTRUCTIVE_SWITCH_PREFIXES: tuple[tuple[str, str], ...] = (
    ("accounts:suspend_user:", "on"),
    ("accounts:block_ip:", "on"),
    ("rollout:", "off"),
)


def ip_hmac(secret: str, ip: str) -> str:
    """``HMAC-SHA256(secret, ip)``, hex-encoded -- never the raw address (see the module
    docstring for why ``LOCKOUT_HMAC_SECRET`` is reused here)."""
    return hmac.new(secret.encode(), ip.encode(), hashlib.sha256).hexdigest()


def record_event(
    session: Session,
    event_type: str,
    *,
    user_id: uuid.UUID | None = None,
    target: str | None = None,
    result: str = "n/a",
    ip_hmac_value: str | None = None,
) -> None:
    """Adds the row (caller commits, same convention as ``rag_app.admin_audit.
    record_admin_action`` / ``rag_app.erasure._enqueue``). Raises on an event type outside
    ``EVENT_TYPES`` -- a typo here must fail loudly, not silently create a new, unpinned
    vocabulary entry."""
    if event_type not in EVENT_TYPES:
        raise ValueError(f"unknown audit event type: {event_type!r}")
    session.add(
        AuditEvent(
            event_type=event_type,
            user_id=user_id,
            target=target,
            result=result,
            ip_hmac=ip_hmac_value,
        )
    )


# --- dedup (T15.24.5, see the module docstring) --------------------------------------------

_DEDUP_SQL = """
    INSERT INTO audit_event_dedup (dedup_key, window_started_at, occurrence_count)
    VALUES (:key, now(), 1)
    ON CONFLICT (dedup_key) DO UPDATE SET
        window_started_at = CASE
            WHEN audit_event_dedup.window_started_at
                < now() - make_interval(secs => :window_seconds)
                THEN now()
            ELSE audit_event_dedup.window_started_at
        END,
        occurrence_count = CASE
            WHEN audit_event_dedup.window_started_at
                < now() - make_interval(secs => :window_seconds)
                THEN 1
            ELSE audit_event_dedup.occurrence_count + 1
        END
    RETURNING occurrence_count
"""


def record_deduped_event(
    session: Session,
    event_type: str,
    *,
    dedup_key: str,
    window_seconds: int,
    user_id: uuid.UUID | None = None,
    target: str | None = None,
    result: str = "n/a",
    ip_hmac_value: str | None = None,
) -> int:
    """Like :func:`record_event`, but collapses repeat occurrences of the SAME ``dedup_key``
    within ``window_seconds`` into a single ``audit_events`` row (see the module docstring's
    "Dedup" section). Returns the occurrence count the atomic upsert just computed: ``1``
    means this call just wrote a fresh ``audit_events`` row (first in a new window); any
    other value means it was suppressed (only the dedup counter advanced) -- a caller that
    wants to bridge into ``rag_app.alerts`` once a flood crosses some threshold reads this
    return value, never a second query."""
    occurrence_count: int = session.execute(
        text(_DEDUP_SQL), {"key": dedup_key, "window_seconds": window_seconds}
    ).scalar_one()
    if occurrence_count == 1:
        record_event(
            session,
            event_type,
            user_id=user_id,
            target=target,
            result=result,
            ip_hmac_value=ip_hmac_value,
        )
    return occurrence_count


def record_event_safe(
    session: Session,
    event_type: str,
    *,
    user_id: uuid.UUID | None = None,
    target: str | None = None,
    result: str = "n/a",
    ip_hmac_value: str | None = None,
) -> None:
    """Best-effort wrapper around :func:`record_event` for a hot-path caller that shares ITS
    OWN uncommitted work in the same ``session`` and must never let an audit-row problem
    change its own outcome (same SAVEPOINT pattern as
    ``rag_app.alerts.record_security_event_safe``). Runs the write inside a SAVEPOINT
    (``session.begin_nested()``) and flushes immediately so any failure -- a bad
    ``event_type``, a flush/commit-time DB error -- surfaces and is caught right here,
    rolling back ONLY this row, never the caller's own pending write. Any exception is
    caught, one fixed, PII-free line is logged (the event type literal only, never
    exception args that could echo untrusted text), and the function returns normally."""
    try:
        with session.begin_nested():
            record_event(
                session,
                event_type,
                user_id=user_id,
                target=target,
                result=result,
                ip_hmac_value=ip_hmac_value,
            )
            session.flush()
    except Exception as exc:  # noqa: BLE001 - best-effort audit write, must never change
        # the caller's own outcome or roll back the caller's own pending write.
        logger.warning(
            "record_event failed (event_type=%s); continuing without an audit row: %s",
            event_type,
            type(exc).__name__,
        )


# --- retention (T15.3.4, age-based, no X3 purge step: this is NOT a per-user batch) --------

AUDIT_RETENTION_DAYS = 90

# The dedup window itself is seconds-scale (see call sites) -- a day of inactivity is already
# far longer than any real window, so this is purely "don't let a one-off key linger forever".
AUDIT_EVENT_DEDUP_RETENTION_DAYS = 1

_RETENTION_SQL = """
    WITH victim AS (
        SELECT id FROM audit_events WHERE created_at < now() - make_interval(days => :days)
         LIMIT :n FOR UPDATE SKIP LOCKED)
    DELETE FROM audit_events WHERE id IN (SELECT id FROM victim)
"""

_DEDUP_SWEEP_SQL = """
    WITH victim AS (
        SELECT dedup_key FROM audit_event_dedup
         WHERE window_started_at < now() - make_interval(days => :days)
         LIMIT :n FOR UPDATE SKIP LOCKED)
    DELETE FROM audit_event_dedup WHERE dedup_key IN (SELECT dedup_key FROM victim)
"""


def retention_sweep(
    engine: Engine, *, retention_days: int = AUDIT_RETENTION_DAYS, batch_size: int = 1000
) -> int:
    """Age-based retention sweep (run by the daily audit-retention Job, ``secrag_retention``):
    deletes ``audit_events`` rows older than ``retention_days`` -- same batched, short-
    transaction shape as ``rag_app.lockout.purge_expired_lockouts``. Returns the number
    deleted."""
    deleted = 0
    while True:
        with engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '2s'"))
            conn.execute(text("SET LOCAL statement_timeout = '5s'"))
            batch = conn.execute(
                text(_RETENTION_SQL), {"days": retention_days, "n": batch_size}
            ).rowcount
        deleted += batch
        if batch < batch_size:
            break
    return deleted


def sweep_event_dedup(
    engine: Engine,
    *,
    retention_days: int = AUDIT_EVENT_DEDUP_RETENTION_DAYS,
    batch_size: int = 1000,
) -> int:
    """Age-based retention sweep for ``audit_event_dedup`` (see the module docstring's
    "Dedup" section) -- same batched shape as :func:`retention_sweep`, run by the SAME
    daily audit-retention Job (``secrag_retention``). Returns the number deleted."""
    deleted = 0
    while True:
        with engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '2s'"))
            conn.execute(text("SET LOCAL statement_timeout = '5s'"))
            batch = conn.execute(
                text(_DEDUP_SWEEP_SQL), {"days": retention_days, "n": batch_size}
            ).rowcount
        deleted += batch
        if batch < batch_size:
            break
    return deleted


# --- CLI (the local compose loop + the Azure daily Job) -------------------------------------


def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys
    import time

    from rag_app.db.session import make_engine

    parser = argparse.ArgumentParser(prog="python -m rag_app.audit")
    sub = parser.add_subparsers(dest="cmd", required=True)
    retain = sub.add_parser("retain", help="one retention sweep over audit_events")
    retain.add_argument("--retention-days", type=int, default=AUDIT_RETENTION_DAYS)
    retain.add_argument("--batch-size", type=int, default=1000)
    loop = sub.add_parser("loop", help="run the retention sweep every --interval seconds")
    loop.add_argument("--interval", type=int, default=86400)
    loop.add_argument("--retention-days", type=int, default=AUDIT_RETENTION_DAYS)
    loop.add_argument("--batch-size", type=int, default=1000)
    args = parser.parse_args(argv)

    engine = make_engine()
    try:
        if args.cmd == "retain":
            deleted = retention_sweep(
                engine, retention_days=args.retention_days, batch_size=args.batch_size
            )
            dedup_deleted = sweep_event_dedup(engine, batch_size=args.batch_size)
            print(f"audit retention: {deleted} row(s) deleted (older than {args.retention_days} d)")
            print(f"audit dedup retention: {dedup_deleted} row(s) deleted")
            return 0
        while True:  # loop: the local compose runner
            deleted = retention_sweep(
                engine, retention_days=args.retention_days, batch_size=args.batch_size
            )
            dedup_deleted = sweep_event_dedup(engine, batch_size=args.batch_size)
            print(f"audit retention: {deleted} row(s) deleted (older than {args.retention_days} d)")
            print(f"audit dedup retention: {dedup_deleted} row(s) deleted")
            sys.stdout.flush()
            time.sleep(max(1, args.interval))
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
