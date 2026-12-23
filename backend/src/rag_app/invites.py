"""Signup invites: one-time, expiring links an admin generates for ``AUTH_MODE=invite``'s
public registration (0013, T15.9.4, DEC-072 = D1).

Only the SHA-256 hash of the raw token is ever stored (``rag_app.security.hash_token``) --
the SAME discipline as every other single-use token in this codebase
(``password_reset_tokens``, ``email_verification_tokens``). ``redeem_invite`` is ONE atomic
``UPDATE ... WHERE redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > now()
RETURNING`` (X10, no TOCTOU, docs/security/THREAT_MODEL.md "X10") -- never a SELECT-then-
UPDATE; a concurrency test proves exactly one of N racing callers claims the same token.

**created_by** (FK ``users.id``, ``ON DELETE SET NULL``): severed, never cascaded, when the
creating admin is later erased -- same "pseudonymise, keep the row" shape as
``rag_app.erasure.PURGE_STEPS``' ``admin_actions``/``audit_events`` steps (see the
``signup_invites`` entry added there).

**Retention (age-based, not an X3 per-user purge).** ``purge_expired_invites`` deletes an
invite once it has been CLOSED (redeemed, revoked, or simply expired) for more than
``INVITE_RETENTION_DAYS`` -- same shape as ``rag_app.lockout.purge_expired_lockouts``, wired
into the SAME purger Job/compose loop (``secrag_purger``, ``rag_app.purger.Purger``), not a
new Job.
"""

from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import Engine, select, text, update
from sqlalchemy.orm import Session, joinedload

from rag_app.db.models import SignupInvite
from rag_app.security import generate_verification_token, hash_token

# Changes-since-plan item (a): default 72h, max 7 days -- an admin may pick a shorter TTL
# within that window (rag_app.api.schemas.AdminCreateInviteRequest bounds the request field
# to the same [1, INVITE_MAX_TTL_HOURS] range).
INVITE_DEFAULT_TTL_HOURS = 72
INVITE_MAX_TTL_HOURS = 24 * 7

# How long a CLOSED invite (redeemed, revoked or simply expired) is kept around for the admin
# panel's own history before the purger's age-based sweep removes it -- no personal data in
# the row itself (only an opaque id + a hash nothing can be reversed from), but an unbounded
# table is still cleaned up on a schedule, same discipline as every other retention sweep in
# this codebase.
INVITE_RETENTION_DAYS = 30


def create_invite(
    session: Session,
    created_by: uuid.UUID,
    *,
    department_id: uuid.UUID,
    ttl_hours: int = INVITE_DEFAULT_TTL_HOURS,
) -> tuple[uuid.UUID, str, dt.datetime]:
    """Returns ``(invite id, RAW token, expires_at)`` -- the raw token is shown to the admin
    exactly once by the caller (``POST /admin/invites``' response) and never stored, logged,
    audited or metric-labelled anywhere (only ``hash_token(raw_token)`` is persisted).

    ``department_id`` is a required keyword with no default: the department the issuing admin
    chose for whoever redeems this invite (checked by the caller against a live `Department`
    row and its `requires_approval` flag -- this function trusts the id it is given, exactly
    like every other FK it writes)."""
    raw_token = generate_verification_token()
    expires_at = dt.datetime.now(dt.UTC) + dt.timedelta(hours=ttl_hours)
    invite = SignupInvite(
        token_hash=hash_token(raw_token),
        created_by=created_by,
        department_id=department_id,
        expires_at=expires_at,
    )
    session.add(invite)
    session.flush()
    return invite.id, raw_token, expires_at


def redeem_invite(session: Session, raw_token: str) -> tuple[uuid.UUID, uuid.UUID | None] | None:
    """X10 (no TOCTOU): ONE atomic ``UPDATE ... WHERE redeemed_at IS NULL AND revoked_at IS
    NULL AND expires_at > now() RETURNING id, department_id`` -- the department travels in the
    SAME statement, never a follow-up SELECT. Returns ``(invite id, department_id)`` when THIS
    call is the one that claimed it; ``None`` for an unknown, expired, revoked or
    already-redeemed token -- all four are INDISTINGUISHABLE by design (see
    ``rag_app.api.auth.register``'s own "same generic 403 whatever the reason" contract).
    ``department_id`` itself is ``None`` only for a row the migration's own backfill never
    saw -- one INSERTed, mid-rolling-deploy, by a previous image that still does not set this
    column. That is a real, reachable case (not a corrupted FK): the caller
    (``rag_app.api.auth.register``) handles it by assigning the placeholder department
    instead of rejecting the registration, the same fallback the dev-only open-signup path
    already uses."""
    now = dt.datetime.now(dt.UTC)
    row = session.execute(
        update(SignupInvite)
        .where(
            SignupInvite.token_hash == hash_token(raw_token),
            SignupInvite.redeemed_at.is_(None),
            SignupInvite.revoked_at.is_(None),
            SignupInvite.expires_at > now,
        )
        .values(redeemed_at=now)
        .returning(SignupInvite.id, SignupInvite.department_id)
    ).first()
    return (row[0], row[1]) if row is not None else None


def revoke_invite(session: Session, invite_id: uuid.UUID) -> bool:
    """X10 (no TOCTOU): ONE atomic ``UPDATE`` -- only an invite that is still open (never
    redeemed or revoked) can be revoked. Returns whether THIS call is the one that revoked
    it (``rowcount > 0``), never raises on an unknown/already-closed id (the route maps a
    ``False`` result to its own 404/409)."""
    result = session.execute(
        update(SignupInvite)
        .where(
            SignupInvite.id == invite_id,
            SignupInvite.redeemed_at.is_(None),
            SignupInvite.revoked_at.is_(None),
        )
        .values(revoked_at=dt.datetime.now(dt.UTC))
    )
    return result.rowcount > 0


def list_invites(session: Session, *, limit: int = 200) -> list[SignupInvite]:
    """Newest first -- never the token/hash (``GET /admin/invites``' own response model
    leaves it out; this just returns the ORM rows). ``joinedload`` on ``department`` so an
    admin can audit what an outstanding link grants -- one extra JOIN, never N+1 across the
    returned rows."""
    return list(
        session.scalars(
            select(SignupInvite)
            .options(joinedload(SignupInvite.department))
            .order_by(SignupInvite.created_at.desc())
            .limit(limit)
        ).all()
    )


_PURGE_EXPIRED_SQL = """
    WITH victim AS (
        SELECT id FROM signup_invites
         WHERE COALESCE(redeemed_at, revoked_at, expires_at)
               < now() - make_interval(days => :days)
         LIMIT :n FOR UPDATE SKIP LOCKED)
    DELETE FROM signup_invites WHERE id IN (SELECT id FROM victim)
"""


def purge_expired_invites(
    engine: Engine, *, retention_days: int = INVITE_RETENTION_DAYS, batch_size: int = 1000
) -> int:
    """Age-based retention sweep (run by the purger Job, ``secrag_purger`` -- see
    ``rag_app.purger.Purger._run_locked``): deletes a ``signup_invites`` row once it has been
    CLOSED (redeemed, revoked, or simply past ``expires_at`` with neither) for more than
    ``retention_days``. ``COALESCE(redeemed_at, revoked_at, expires_at)`` picks whichever
    timestamp actually made the row closed, whatever the reason -- same batched, short-
    transaction shape as ``rag_app.lockout.purge_expired_lockouts``."""
    deleted = 0
    while True:
        with engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '2s'"))
            conn.execute(text("SET LOCAL statement_timeout = '5s'"))
            batch = conn.execute(
                text(_PURGE_EXPIRED_SQL), {"days": retention_days, "n": batch_size}
            ).rowcount
        deleted += batch
        if batch < batch_size:
            break
    return deleted
