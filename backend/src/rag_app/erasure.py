"""GDPR erasure — asynchronous since 11.2b (D-ER; ADR phase 6 as refined by ADR phase 11).

1. **Request path** (``request_erasure``, ``DELETE /account``): ONE short transaction with
   ``SET LOCAL lock_timeout``/``statement_timeout`` — delete the ``user_keys`` row
   (crypto-shred: every ciphertext of the user becomes unreadable at once), scrub
   ``email``/``password_hash``, set ``deleted_at``, write the tombstone ``pending``. It never
   touches the user's conversations or messages, so its cost does not grow with the history.
   No tombstone export here (the purger exports).
2. **Purger** (``rag_app.purger``; ``python -m rag_app.erasure purge``): removes the remaining
   rows in batches, leaf-first, following ``PURGE_STEPS``, then the ``users`` row, and marks
   the tombstone ``done`` — within ``PURGE_DEADLINE_HOURS`` (hourly Job on Azure, a compose
   loop locally).
3. **Restore** (``replay_deletions``, run by ``scripts/db/restore.sh`` as the OWNER — it
   deletes ``user_keys``): re-applies step 1 to every tombstoned account a restore brought
   back and re-queues it ``pending``; ``purge_orphaned`` enqueues users without a key.

``erase_user`` (synchronous hard delete, tombstone ``done``) is kept only for the offline tool
that runs with no concurrent traffic (``scripts/azure/key_recovery.py``). The API never uses it.

**Purge-step registry (X3).** Every table with a user-linked column (``user_id``,
``*_user_id``, ``admin_id``, ``*_hmac``) needs a step in ``PURGE_STEPS`` or a documented entry
in ``X3_EXEMPTIONS``; ``uncovered_user_columns`` scans ``information_schema`` and a test fails
on anything unregistered. A new table adds its step here (leaf-first: before ``users``) and
its purger grants in its migration (the project plan's migration map).

    python -m rag_app.erasure purge [--batch-size N] [--max-seconds S] [--no-export]
    python -m rag_app.erasure purge-now <request-id>
"""

from __future__ import annotations

import datetime as dt
import sys
import uuid
from dataclasses import dataclass
from types import ModuleType
from typing import Any

from sqlalchemy import (
    CursorResult,
    Engine,
    Result,
    delete,
    exists,
    func,
    literal,
    select,
    text,
    update,
)
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from rag_app import audit
from rag_app.config import get_settings
from rag_app.db.models import DeletionRequest, User, UserKey, UserSession
from rag_app.lockout import delete_lockout_for_email, lockout_key
from rag_app.retention import BACKUP_RETENTION_DAYS, TOMBSTONE_EXPORT_RETENTION_DAYS

_metrics: ModuleType | None
try:  # T13.0.6: the slim jobs image (requirements-jobs.txt) has no prometheus_client at
    # all (it never serves a metrics port -- see ADR phase 13's registry section, "known
    # limitation"); this module is imported there too (the purger CLI), so the metrics
    # import/use must degrade to a no-op rather than make `rag_app.erasure` unimportable.
    from rag_app import metrics as _metrics
except ImportError:  # pragma: no cover - exercised by the jobs image, not this venv
    _metrics = None

# The promise of the 202 message (the project plan 11.2b): the purger removes the remaining
# encrypted rows within this many hours (an hourly Job, well inside the deadline).
PURGE_DEADLINE_HOURS = 24

# The request path's short transaction: never wait long for a lock, never run long.
REQUEST_LOCK_TIMEOUT = "2s"
REQUEST_STATEMENT_TIMEOUT = "5s"

# DA-G1-4: the request path's lock/statement timeout (or a cancel) is retryable — 503 with
# Retry-After, nothing changed (the transaction rolled back).
ERASURE_RETRYABLE_SQLSTATES = frozenset({"55P03", "57014"})
ERASURE_RETRY_AFTER_SECONDS = 5

# The 202 text (DA-G1-9 i/ii): "unreadable at once" holds for the live service; the backups
# still hold the wrapped key and the email until they expire; the kept tombstone record and
# its exports are disclosed. PRD F7, ADR phase 6 and the account page say the same.
ERASURE_ACCEPTED_MESSAGE = (
    "Account deleted. Your data in the live service is unreadable from now on, and the"
    f" remaining encrypted rows are removed within {PURGE_DEADLINE_HOURS} h. Encrypted backup"
    " copies still hold your encrypted data, its wrapped key and your email address until"
    f" they are deleted, within {BACKUP_RETENTION_DAYS} days. A minimal erasure record"
    " (a random id, dates and a status; no email or content) is kept so that a restore from"
    " backup cannot bring the account back; its exported copies are kept for"
    f" {TOMBSTONE_EXPORT_RETENTION_DAYS} days."
)

OPEN_STATUSES = ("pending", "running", "failed")


@dataclass(frozen=True)
class PurgeStep:
    """One leaf-first purge step: deletes (or, for ``admin_actions``, pseudonymises -- see
    below) up to ``:n`` rows of ``table`` owned by ``:uid`` with ``FOR UPDATE SKIP LOCKED``
    (never waits for a row another transaction holds); ``remaining`` tells whether rows are
    left (e.g. skipped because locked); ``remaining_count`` (T13.1.5, the admin erasure
    panel's "rows remaining per table") is the same predicate as an exact count instead of a
    boolean -- read-only, never used by the purger itself, which only needs ``remaining``."""

    name: str
    table: str
    delete_batch: str
    remaining: str
    remaining_count: str


PURGE_STEPS: tuple[PurgeStep, ...] = (
    PurgeStep(
        name="messages",
        table="messages",
        delete_batch="""
            WITH victim AS (
                SELECT m.id FROM messages m
                 WHERE m.conversation_id IN (SELECT c.id FROM conversations c
                                              WHERE c.user_id = :uid)
                 LIMIT :n FOR UPDATE OF m SKIP LOCKED)
            DELETE FROM messages WHERE id IN (SELECT id FROM victim)""",
        remaining="""
            SELECT EXISTS (SELECT 1 FROM messages m
                             JOIN conversations c ON c.id = m.conversation_id
                            WHERE c.user_id = :uid)""",
        remaining_count="""
            SELECT count(*) FROM messages m
             JOIN conversations c ON c.id = m.conversation_id
            WHERE c.user_id = :uid""",
    ),
    PurgeStep(
        name="conversations",
        table="conversations",
        # Only conversations already without messages: a delete never cascades into an
        # unbounded number of rows (a message written late is caught by the next pass).
        delete_batch="""
            WITH victim AS (
                SELECT c.id FROM conversations c
                 WHERE c.user_id = :uid
                   AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.conversation_id = c.id)
                 LIMIT :n FOR UPDATE SKIP LOCKED)
            DELETE FROM conversations WHERE id IN (SELECT id FROM victim)""",
        remaining="SELECT EXISTS (SELECT 1 FROM conversations WHERE user_id = :uid)",
        remaining_count="SELECT count(*) FROM conversations WHERE user_id = :uid",
    ),
    PurgeStep(
        name="email_verification_tokens",
        table="email_verification_tokens",
        delete_batch="""
            WITH victim AS (
                SELECT id FROM email_verification_tokens WHERE user_id = :uid
                 LIMIT :n FOR UPDATE SKIP LOCKED)
            DELETE FROM email_verification_tokens WHERE id IN (SELECT id FROM victim)""",
        remaining="SELECT EXISTS (SELECT 1 FROM email_verification_tokens WHERE user_id = :uid)",
        remaining_count="SELECT count(*) FROM email_verification_tokens WHERE user_id = :uid",
    ),
    # Password reset tokens (0007 "part 3", T12.4.6): same leaf-table shape as
    # email_verification_tokens above.
    PurgeStep(
        name="password_reset_tokens",
        table="password_reset_tokens",
        delete_batch="""
            WITH victim AS (
                SELECT id FROM password_reset_tokens WHERE user_id = :uid
                 LIMIT :n FOR UPDATE SKIP LOCKED)
            DELETE FROM password_reset_tokens WHERE id IN (SELECT id FROM victim)""",
        remaining="SELECT EXISTS (SELECT 1 FROM password_reset_tokens WHERE user_id = :uid)",
        remaining_count="SELECT count(*) FROM password_reset_tokens WHERE user_id = :uid",
    ),
    # Sessions (0006, T12.1.1): the request path already deletes every row of the user
    # immediately (revoke-all, below) — this step is the X3 purge-step registration/
    # defense-in-depth backstop for anything that outlives the short transaction.
    PurgeStep(
        name="sessions",
        table="sessions",
        delete_batch="""
            WITH victim AS (
                SELECT id FROM sessions WHERE user_id = :uid
                 LIMIT :n FOR UPDATE SKIP LOCKED)
            DELETE FROM sessions WHERE id IN (SELECT id FROM victim)""",
        remaining="SELECT EXISTS (SELECT 1 FROM sessions WHERE user_id = :uid)",
        remaining_count="SELECT count(*) FROM sessions WHERE user_id = :uid",
    ),
    # MFA (0007 "part 1", T12.3.4): recovery codes before the one-row-per-user secret.
    PurgeStep(
        name="mfa_recovery_codes",
        table="mfa_recovery_codes",
        delete_batch="""
            WITH victim AS (
                SELECT id FROM mfa_recovery_codes WHERE user_id = :uid
                 LIMIT :n FOR UPDATE SKIP LOCKED)
            DELETE FROM mfa_recovery_codes WHERE id IN (SELECT id FROM victim)""",
        remaining="SELECT EXISTS (SELECT 1 FROM mfa_recovery_codes WHERE user_id = :uid)",
        remaining_count="SELECT count(*) FROM mfa_recovery_codes WHERE user_id = :uid",
    ),
    PurgeStep(
        name="user_mfa",
        table="user_mfa",
        delete_batch="""
            WITH victim AS (
                SELECT user_id FROM user_mfa WHERE user_id = :uid
                 LIMIT :n FOR UPDATE SKIP LOCKED)
            DELETE FROM user_mfa WHERE user_id IN (SELECT user_id FROM victim)""",
        remaining="SELECT EXISTS (SELECT 1 FROM user_mfa WHERE user_id = :uid)",
        remaining_count="SELECT count(*) FROM user_mfa WHERE user_id = :uid",
    ),
    # mfa_lockouts (0016, T15.11.1): same one-row-per-user shape as user_mfa above (also
    # ON DELETE CASCADE, also still an explicit step -- defence in depth, not a reliance on
    # cascade alone).
    PurgeStep(
        name="mfa_lockouts",
        table="mfa_lockouts",
        delete_batch="""
            WITH victim AS (
                SELECT user_id FROM mfa_lockouts WHERE user_id = :uid
                 LIMIT :n FOR UPDATE SKIP LOCKED)
            DELETE FROM mfa_lockouts WHERE user_id IN (SELECT user_id FROM victim)""",
        remaining="SELECT EXISTS (SELECT 1 FROM mfa_lockouts WHERE user_id = :uid)",
        remaining_count="SELECT count(*) FROM mfa_lockouts WHERE user_id = :uid",
    ),
    # admin_actions (0008, T13.1.6): NOT a delete -- the audit row is KEPT, only the link to
    # the (now erased) acting admin is severed (set NULL), leaf-first like every other step
    # here, before the admin's own "users" row below. Matches ``AdminAction.admin_user_id``'s
    # ``ON DELETE SET NULL`` (defence in depth; this batched step is the primary mechanism —
    # same split as the "sessions" step above vs. the request path's immediate revoke-all).
    PurgeStep(
        name="admin_actions",
        table="admin_actions",
        delete_batch="""
            WITH victim AS (
                SELECT id FROM admin_actions WHERE admin_user_id = :uid
                 LIMIT :n FOR UPDATE SKIP LOCKED)
            UPDATE admin_actions SET admin_user_id = NULL WHERE id IN (SELECT id FROM victim)""",
        remaining="SELECT EXISTS (SELECT 1 FROM admin_actions WHERE admin_user_id = :uid)",
        remaining_count="SELECT count(*) FROM admin_actions WHERE admin_user_id = :uid",
    ),
    # switches (0018, T15.14.1, block 15-switches-be): NOT a delete -- same "pseudonymise,
    # keep the row" shape as the admin_actions step above (an emergency switch/rollout
    # setting outlives the admin who set it; only the link to their now-erased account is
    # severed, leaf-first, before the admin's own "users" row).
    PurgeStep(
        name="switches",
        table="switches",
        delete_batch="""
            WITH victim AS (
                SELECT id FROM switches WHERE admin_user_id = :uid
                 LIMIT :n FOR UPDATE SKIP LOCKED)
            UPDATE switches SET admin_user_id = NULL WHERE id IN (SELECT id FROM victim)""",
        remaining="SELECT EXISTS (SELECT 1 FROM switches WHERE admin_user_id = :uid)",
        remaining_count="SELECT count(*) FROM switches WHERE admin_user_id = :uid",
    ),
    # signup_invites (0013, T15.9.4): NOT a delete -- same "pseudonymise, keep the row" shape
    # as the admin_actions step above. created_by is a real FK to users.id (caught by the
    # FK-TARGET scan below, not the name-based one -- "created_by" matches neither
    # user_id/admin_id/*_hmac): severing it here, leaf-first before the admin's own users
    # row, is the PRIMARY mechanism (defence in depth with the column's own
    # ON DELETE SET NULL). The age-based retention sweep that deletes a WHOLE closed invite
    # row (rag_app.invites.purge_expired_invites) is a SEPARATE, non-per-user concern -- see
    # that module, wired into rag_app.purger.Purger._run_locked, same shape as
    # rag_app.lockout.purge_expired_lockouts.
    PurgeStep(
        name="signup_invites",
        table="signup_invites",
        delete_batch="""
            WITH victim AS (
                SELECT id FROM signup_invites WHERE created_by = :uid
                 LIMIT :n FOR UPDATE SKIP LOCKED)
            UPDATE signup_invites SET created_by = NULL WHERE id IN (SELECT id FROM victim)""",
        remaining="SELECT EXISTS (SELECT 1 FROM signup_invites WHERE created_by = :uid)",
        remaining_count="SELECT count(*) FROM signup_invites WHERE created_by = :uid",
    ),
    # audit_events (0010, T15.3.1/T15.3.5): NOT a delete -- same "pseudonymise, keep the row"
    # shape as the admin_actions step above (the audit log must outlive the account it is
    # about). secrag_purger's grant here is UPDATE (user_id) only, never DELETE.
    PurgeStep(
        name="audit_events",
        table="audit_events",
        delete_batch="""
            WITH victim AS (
                SELECT id FROM audit_events WHERE user_id = :uid
                 LIMIT :n FOR UPDATE SKIP LOCKED)
            UPDATE audit_events SET user_id = NULL WHERE id IN (SELECT id FROM victim)""",
        remaining="SELECT EXISTS (SELECT 1 FROM audit_events WHERE user_id = :uid)",
        remaining_count="SELECT count(*) FROM audit_events WHERE user_id = :uid",
    ),
    # request_log (0021, T15.15.1, block 15-reqpanel-be): NOT a delete -- same "pseudonymise,
    # keep the row" shape as audit_events above (a metadata-only request log must outlive the
    # account it names, same reasoning). secrag_purger's grant here is UPDATE (user_id) only,
    # never DELETE (see rag_app.db.models.RequestLog's own docstring).
    PurgeStep(
        name="request_log",
        table="request_log",
        delete_batch="""
            WITH victim AS (
                SELECT id FROM request_log WHERE user_id = :uid
                 LIMIT :n FOR UPDATE SKIP LOCKED)
            UPDATE request_log SET user_id = NULL WHERE id IN (SELECT id FROM victim)""",
        remaining="SELECT EXISTS (SELECT 1 FROM request_log WHERE user_id = :uid)",
        remaining_count="SELECT count(*) FROM request_log WHERE user_id = :uid",
    ),
    # daily_token_budget (0010, T15.3.1/T15.3.5): a pure usage counter, never a security
    # record -- deleted outright (leaf-first, before users), unlike audit_events above.
    PurgeStep(
        name="daily_token_budget",
        table="daily_token_budget",
        delete_batch="""
            WITH victim AS (
                SELECT user_id, day FROM daily_token_budget WHERE user_id = :uid
                 LIMIT :n FOR UPDATE SKIP LOCKED)
            DELETE FROM daily_token_budget WHERE (user_id, day) IN (
                SELECT user_id, day FROM victim)""",
        remaining="SELECT EXISTS (SELECT 1 FROM daily_token_budget WHERE user_id = :uid)",
        remaining_count="SELECT count(*) FROM daily_token_budget WHERE user_id = :uid",
    ),
    # data_exports (0020, T15.19.1, block dsar-export, dormant/X13): a real, direct FK to
    # users.id, same "still explicit, defence in depth with ON DELETE CASCADE" shape as
    # sessions/user_mfa/mfa_lockouts above -- a straight delete, no pseudonymisation (an
    # export request/blob is disposable operational state, not an audit record).
    PurgeStep(
        name="data_exports",
        table="data_exports",
        delete_batch="""
            WITH victim AS (
                SELECT id FROM data_exports WHERE user_id = :uid
                 LIMIT :n FOR UPDATE SKIP LOCKED)
            DELETE FROM data_exports WHERE id IN (SELECT id FROM victim)""",
        remaining="SELECT EXISTS (SELECT 1 FROM data_exports WHERE user_id = :uid)",
        remaining_count="SELECT count(*) FROM data_exports WHERE user_id = :uid",
    ),
    # doc_token_buckets (0023, T17.3b.6, block docgen-bucket, dormant/X13): a real, direct FK
    # to users.id, same "still explicit, defence in depth with ON DELETE CASCADE" shape as
    # daily_token_budget's own 0010 step -- a pure usage counter (web/mcp token-bucket state),
    # never a security record, deleted outright, leaf-first, before users. Composite key
    # (user_id, channel), same "(col, col) IN (SELECT ...)" batching shape as
    # daily_token_budget's own (user_id, day) step.
    PurgeStep(
        name="doc_token_buckets",
        table="doc_token_buckets",
        delete_batch="""
            WITH victim AS (
                SELECT user_id, channel FROM doc_token_buckets WHERE user_id = :uid
                 LIMIT :n FOR UPDATE SKIP LOCKED)
            DELETE FROM doc_token_buckets WHERE (user_id, channel) IN (
                SELECT user_id, channel FROM victim)""",
        remaining="SELECT EXISTS (SELECT 1 FROM doc_token_buckets WHERE user_id = :uid)",
        remaining_count="SELECT count(*) FROM doc_token_buckets WHERE user_id = :uid",
    ),
    # user_departments (0024, T21.1.1, block 21-B): a real, direct FK to users.id, same
    # "still explicit, defence in depth with ON DELETE CASCADE" shape as data_exports/
    # doc_token_buckets above -- membership rows are disposable once the account is gone,
    # never a security record, deleted outright, leaf-first, before users. Composite key
    # (user_id, department_id), same batching shape as doc_token_buckets' own composite key.
    PurgeStep(
        name="user_departments",
        table="user_departments",
        delete_batch="""
            WITH victim AS (
                SELECT user_id, department_id FROM user_departments WHERE user_id = :uid
                 LIMIT :n FOR UPDATE SKIP LOCKED)
            DELETE FROM user_departments WHERE (user_id, department_id) IN (
                SELECT user_id, department_id FROM victim)""",
        remaining="SELECT EXISTS (SELECT 1 FROM user_departments WHERE user_id = :uid)",
        remaining_count="SELECT count(*) FROM user_departments WHERE user_id = :uid",
    ),
    # department_grants_pending (0024, T21.1.3, block 21-B): the MEMBER side (user_id) is a
    # real FK to users.id, same "still explicit" shape as user_departments above --
    # deleted outright, leaf-first, before users. The REQUESTING-ADMIN side
    # (requested_by_admin_id) is deliberately NOT a step here -- see
    # X3_EXEMPTIONS' entry for that column, right below.
    PurgeStep(
        name="department_grants_pending",
        table="department_grants_pending",
        delete_batch="""
            WITH victim AS (
                SELECT id FROM department_grants_pending WHERE user_id = :uid
                 LIMIT :n FOR UPDATE SKIP LOCKED)
            DELETE FROM department_grants_pending WHERE id IN (SELECT id FROM victim)""",
        remaining="SELECT EXISTS (SELECT 1 FROM department_grants_pending WHERE user_id = :uid)",
        remaining_count="SELECT count(*) FROM department_grants_pending WHERE user_id = :uid",
    ),
    # mfa_reset_requests (0026, ASVS V6.4.4, block asvs-auth-recovery): the TARGET side
    # (target_user_id) is a real FK to users.id, ON DELETE CASCADE already -- this is the
    # same "still explicit, defence in depth with ON DELETE CASCADE" shape as sessions/
    # user_mfa above, deleted outright, leaf-first, before users. The two ADMIN-id columns
    # (requesting_admin_id/approving_admin_id) are deliberately NOT a step here -- see
    # X3_EXEMPTIONS' entries for them, right below.
    PurgeStep(
        name="mfa_reset_requests",
        table="mfa_reset_requests",
        delete_batch="""
            WITH victim AS (
                SELECT id FROM mfa_reset_requests WHERE target_user_id = :uid
                 LIMIT :n FOR UPDATE SKIP LOCKED)
            DELETE FROM mfa_reset_requests WHERE id IN (SELECT id FROM victim)""",
        remaining="SELECT EXISTS (SELECT 1 FROM mfa_reset_requests WHERE target_user_id = :uid)",
        remaining_count="SELECT count(*) FROM mfa_reset_requests WHERE target_user_id = :uid",
    ),
    # Lockout rows join here when 12b-B adds its table.
    PurgeStep(
        name="users",
        table="users",
        # Last, and only an account the request path marked deleted.
        delete_batch="""
            WITH victim AS (
                SELECT id FROM users WHERE id = :uid AND deleted_at IS NOT NULL
                 FOR UPDATE SKIP LOCKED)
            DELETE FROM users WHERE id IN (SELECT id FROM victim)""",
        remaining="SELECT EXISTS (SELECT 1 FROM users WHERE id = :uid)",
        remaining_count="SELECT count(*) FROM users WHERE id = :uid AND deleted_at IS NOT NULL",
    ),
)

# (table, column) → why it has no purge step (X3; the project plan's migration map, 0005).
X3_EXEMPTIONS: dict[tuple[str, str], str] = {
    ("deletion_requests", "user_id"): "the opaque tombstone kept for replay after a restore",
    ("user_keys", "user_id"): "deleted in the request path's short transaction"
    " (crypto-shred); replay_deletions deletes it as the owner",
    ("login_lockouts", "email_hmac"): "keyed by HMAC(secret, email), no user_id FK to batch a"
    " per-account purge by (T12.4.2) -- deleted in the erasure request path's short"
    " transaction while the email is still known (before it is scrubbed, see _short_step)"
    " and by rag_app.lockout.purge_expired_lockouts' age-based retention sweep for rows"
    " whose email was never registered or was already erased",
    # stream_tasks (0015, T15.13.1, block 15-stream-be): a real FK to conversations.id
    # (caught by the FK-TARGET scan below, same as signup_invites.created_by), but
    # ON DELETE CASCADE -- not a batched PurgeStep -- is the actual mechanism: the existing
    # leaf-first "messages"/"conversations" steps above already delete the owning
    # conversation once it has no messages left; every stream_tasks row (and, transitively,
    # its stream_events via ITS OWN cascade -- outside this scan's scope, see
    # rag_app.db.models.StreamEvent's docstring) is removed by Postgres in the same
    # statement, with no further PURGE_STEPS entry needed or possible (there is no
    # :uid-scoped WHERE clause to batch by -- the cascade is unconditional on the parent
    # row's own deletion).
    ("stream_tasks", "conversation_id"): "ON DELETE CASCADE from conversations -- removed"
    " automatically (with its own stream_events via a second cascade) when the owning"
    " conversation is purged by the existing messages/conversations PURGE_STEPS entries"
    " above, never a separate batched step",
    # department_grants_pending.requested_by_admin_id (0024, T21.1.3, block 21-B): the
    # SAME "ON DELETE CASCADE alone, no batched step" shape as stream_tasks.conversation_id
    # above -- a pending four-eyes request has no remaining value once either the
    # requesting admin or the target member is erased, so the whole row disappearing with
    # either party is correct, not a gap. Declared explicitly here (not merely left to the
    # `department_grants_pending` PURGE_STEPS entry's table-level "covered" status, which
    # only actually handles the user_id/member side) -- same discipline DA-15-C-fix2-1
    # established for audit_events.target, never relying on an unrelated step's table
    # membership to excuse a genuinely different column/mechanism.
    ("department_grants_pending", "requested_by_admin_id"): "ON DELETE CASCADE from users --"
    " removed automatically when either the requesting admin's or the target member's own"
    " users row is purged; a pending four-eyes request has no value once either party is"
    " gone, never a separate batched step",
    # mfa_reset_requests' two admin-id columns (0026, block asvs-auth-recovery): SET NULL,
    # not CASCADE -- unlike department_grants_pending's requested_by_admin_id above, an
    # EXECUTED reset request is a real, worthwhile audit trail that must survive the acting
    # admin's own later erasure; only the link to that now-gone account is severed (same
    # reasoning as AdminAction.admin_user_id). Declared explicitly here (not merely left to
    # the mfa_reset_requests PURGE_STEPS entry's table-level "covered" status, which only
    # actually handles the target_user_id side) -- same discipline DA-15-C-fix2-1
    # established for audit_events.target.
    ("mfa_reset_requests", "requesting_admin_id"): "ON DELETE SET NULL from users -- severs"
    " the link to the (now-erased) requesting admin while keeping the request row itself as"
    " its own audit trail, never a separate batched step",
    ("mfa_reset_requests", "approving_admin_id"): "ON DELETE SET NULL from users -- severs"
    " the link to the (now-erased) approving admin while keeping the request row itself as"
    " its own audit trail, never a separate batched step",
}

X3_SCAN_SQL = r"""
    SELECT table_name::text, column_name::text FROM information_schema.columns
     WHERE table_schema = 'public'
       AND (column_name IN ('user_id', 'admin_id')
            OR column_name LIKE '%\_user\_id' ESCAPE '\'
            OR column_name LIKE '%\_hmac' ESCAPE '\')
     ORDER BY 1, 2"""

# Columns carrying user-linked content that structurally evade BOTH scans above (not named
# like user_id/*_hmac, no FK to users/conversations/messages) -- curated by hand, since no
# query can find them. ``uncovered_user_columns`` checks every member UNCONDITIONALLY, never
# excused merely because its own TABLE happens to have an unrelated PURGE_STEPS entry (that
# table-level shortcut is exactly how ``audit_events.target`` went undetected in the first
# place: the audit_events/user_id purge step made the scan treat the WHOLE table as covered,
# hiding this completely different, email-derived column -- DA-15-C-fix2-1). Each member
# needs an entry in ``X3_NONOBVIOUS_COVERED`` (its real, non-generic purge mechanism) or in
# ``X3_EXEMPTIONS``; ``test_x3_nonobvious_registry_is_enforced_not_just_declared`` (negative
# control) proves removing the covering entry makes the scan flag it again.
X3_NONOBVIOUS_USER_LINKED_COLUMNS: frozenset[tuple[str, str]] = frozenset(
    {("audit_events", "target")}
)

# (table, column) -> how a X3_NONOBVIOUS_USER_LINKED_COLUMNS member is actually purged.
X3_NONOBVIOUS_COVERED: dict[tuple[str, str], str] = {
    ("audit_events", "target"): "lockout.lockout_key(secret, email) for login_failure/lockout"
    " rows (auth.py's login()) -- scrubbed by erasure._short_step while the live email is"
    " still known, in the SAME transaction as delete_lockout_for_email (DA-15-C-fix2-1); the"
    " audit_events PURGE_STEPS entry above only nulls user_id, never target",
}

# DEBT-017 / DA-G1-6 (13-B): the scan above only ever catches a COLUMN NAME that happens to
# look user-linked -- a real foreign key to users/conversations/messages with a differently
# named column (e.g. a future ``owner_id``) sailed straight through it. This second scan
# reads ``pg_constraint`` directly for every FOREIGN KEY (``contype = 'f'``) whose target
# (``confrelid``) is one of those three tables, regardless of what the referencing column is
# called -- ``unnest(conkey)`` also covers a (today unused) multi-column FK. Combined with
# the name-based scan above in ``uncovered_user_columns``: either detector finding a column
# is enough to require a purge step or an exemption for it.
X3_FK_SCAN_SQL = """
    SELECT con.conrelid::regclass::text AS table_name, att.attname::text AS column_name
      FROM pg_constraint con
      JOIN LATERAL unnest(con.conkey) AS k(attnum) ON true
      JOIN pg_attribute att ON att.attrelid = con.conrelid AND att.attnum = k.attnum
     WHERE con.contype = 'f'
       AND con.confrelid = ANY (ARRAY['users'::regclass, 'conversations'::regclass,
                                       'messages'::regclass])
     ORDER BY 1, 2"""


def uncovered_user_columns(session: Session) -> list[str]:
    """``table.column`` of every user-linked column with neither a purge step nor an
    exemption (X3) -- found by the column-NAME scan, the FK-TARGET scan (DEBT-017/DA-G1-6),
    or ``X3_NONOBVIOUS_USER_LINKED_COLUMNS`` (DA-15-C-fix2-1 -- columns neither scan can ever
    find at all). The manual registry is checked unconditionally, never excused by a table's
    own, unrelated ``PURGE_STEPS`` membership alone -- see its docstring. Empty = covered."""
    covered = {step.table for step in PURGE_STEPS}
    hits: set[tuple[str, str]] = set()
    for table, column in session.execute(text(X3_SCAN_SQL)).all():
        hits.add((table, column))
    for table, column in session.execute(text(X3_FK_SCAN_SQL)).all():
        hits.add((table, column))
    uncovered = [
        f"{table}.{column}"
        for table, column in sorted(hits)
        if table not in covered and (table, column) not in X3_EXEMPTIONS
    ]
    for table, column in sorted(X3_NONOBVIOUS_USER_LINKED_COLUMNS):
        if (table, column) not in X3_NONOBVIOUS_COVERED and (table, column) not in X3_EXEMPTIONS:
            uncovered.append(f"{table}.{column}")
    return sorted(set(uncovered))


_ERASURE_STATE_SQL = """
    SELECT count(*), extract(epoch FROM now() - min(requested_at))
      FROM deletion_requests WHERE status = ANY(:open)
"""


def refresh_erasure_gauges(engine: Engine) -> None:
    """Recompute and publish ``ERASURE_PENDING``/``ERASURE_OLDEST_AGE_SECONDS`` (T13.0.6,
    D-ER) by querying ``deletion_requests`` directly — called right after ``request_erasure``
    commits, so the very next scrape of THIS process already reflects it, and by the
    purger's own bookkeeping (``rag_app.purger.Purger._count_open``).

    **Known limitation (for 13-B/13-C, not fixed here):** Prometheus state is per-process.
    The purger runs as its own process (a Container Apps Job on Azure, a separate compose
    service locally) — a value it sets here is never scraped from the API's own `/metrics`
    port. A continuously fresh value with no triggering event (e.g. a tombstone that has
    simply been sitting open for a day, with no new erasure request in between) needs either
    a periodic refresh inside the API process or a scrape-time custom collector; the
    dashboard's own polling tick (T13.4.1/T13.4.2) is the natural place to add it once that
    mechanism exists. Never raises: a failed refresh is best-effort and must not turn an
    otherwise successful erasure request/purger run into an error. A no-op in the slim jobs
    image (``_metrics`` is ``None`` there — see the module-level import above).
    """
    if _metrics is None:
        return
    try:
        with engine.connect() as conn:
            count, oldest_age = conn.execute(
                text(_ERASURE_STATE_SQL), {"open": list(OPEN_STATUSES)}
            ).one()
    except SQLAlchemyError:
        return
    _metrics.ERASURE_PENDING.set(count or 0)
    _metrics.ERASURE_OLDEST_AGE_SECONDS.set(float(oldest_age) if oldest_age is not None else 0.0)


def _rowcount(result: Result[Any]) -> int:
    return result.rowcount if isinstance(result, CursorResult) else 0


def _enqueue(session: Session, user_id: uuid.UUID, now: dt.datetime) -> None:
    """Tombstone ``pending`` — a new one, or the existing one re-queued (``requested_at``
    and ``attempts`` kept)."""
    stmt = pg_insert(DeletionRequest).values(
        id=uuid.uuid4(),
        user_id=user_id,
        requested_at=now,
        status="pending",
        progress={},
        attempts=0,
        updated_at=now,
    )
    session.execute(
        stmt.on_conflict_do_update(
            index_elements=[DeletionRequest.user_id],
            set_={"status": "pending", "updated_at": now, "completed_at": None, "last_error": None},
        )
    )


# DA-15-C-fix2-1: audit_events.target carries lockout.lockout_key(secret, email) for exactly
# these two event types (auth.py's login() -- EVENT_LOCKOUT always, EVENT_LOGIN_FAILURE
# always since 15-C-fix2's per-address fix). Kept as an explicit tuple, not re-derived, so a
# future emitter change is a conscious edit here too.
_AUDIT_EMAIL_KEYED_EVENT_TYPES = (audit.EVENT_LOGIN_FAILURE, audit.EVENT_LOCKOUT)

_SCRUB_AUDIT_TARGET_SQL = """
    UPDATE audit_events SET target = NULL
     WHERE target = :target AND event_type = ANY(:event_types)
"""


def _short_step(session: Session, user_id: uuid.UUID, now: dt.datetime) -> bool:
    """Crypto-shred + PII scrub + ``deleted_at`` + tombstone ``pending`` (no commit).
    False when the user row does not exist."""
    # T12.4.2: the lockout row is keyed by HMAC(secret, email) -- it must be deleted WHILE
    # the email is still known, before the UPDATE below scrubs it (afterwards there is
    # nothing left to recompute the key from). A plain read of the still-live email, not a
    # TOCTOU-sensitive decision (nothing is mutated based on it) -- the scrub below is what
    # actually commits the erasure.
    live_email = session.scalar(select(User.email).where(User.id == user_id))
    if live_email is not None:
        secret = get_settings().lockout_hmac_secret
        delete_lockout_for_email(session, secret, live_email)
        # DA-15-C-fix2-1: the SAME key lives in audit_events.target for login_failure/lockout
        # rows (X3_NONOBVIOUS_USER_LINKED_COLUMNS) -- scrub it now too, same transaction,
        # same "while the email is still known" reasoning as the lockout delete above. The
        # audit_events PURGE_STEPS entry (later, batched by uid, by the purger) only nulls
        # user_id; target is keyed by email, not uid, so it can only be recomputed HERE.
        # Pseudonymise (NULL target, keep the row), not delete -- same convention as every
        # other audit_events/admin_actions purge step (the audit log must outlive the
        # account it is about).
        session.execute(
            text(_SCRUB_AUDIT_TARGET_SQL),
            {
                "target": lockout_key(secret, live_email),
                "event_types": list(_AUDIT_EMAIL_KEYED_EVENT_TYPES),
            },
        )
    marked = session.execute(
        update(User)
        .where(User.id == user_id)
        .values(
            email=None,
            password_hash=None,
            deleted_at=func.coalesce(User.deleted_at, literal(now)),
        )
    )
    if _rowcount(marked) == 0:
        return False
    session.execute(delete(UserKey).where(UserKey.user_id == user_id))
    # T12.1.3: every session of this user stops authenticating at once (revoke-all), not
    # only once the purger's "sessions" step above gets to it.
    session.execute(delete(UserSession).where(UserSession.user_id == user_id))
    _enqueue(session, user_id, now)
    # T15.3.2: the generic security audit log, in the SAME short transaction -- covers both
    # self-service (DELETE /account) and admin-triggered (admin_erase_user, which ALSO logs
    # its own, distinct "admin_action" event) erasure requests.
    audit.record_event(session, audit.EVENT_ERASURE_REQUESTED, user_id=user_id, result="accepted")
    return True


def request_erasure(session: Session, user_id: uuid.UUID) -> bool:
    """The request path (T11.2b.2): one short transaction, committed here. False when the
    user does not exist (nothing changed)."""
    session.execute(text(f"SET LOCAL lock_timeout = '{REQUEST_LOCK_TIMEOUT}'"))
    session.execute(text(f"SET LOCAL statement_timeout = '{REQUEST_STATEMENT_TIMEOUT}'"))
    done = _short_step(session, user_id, dt.datetime.now(dt.UTC))
    session.commit()
    if done:
        bind = session.get_bind()
        if isinstance(bind, Engine):
            refresh_erasure_gauges(bind)
    return done


def erase_user(session: Session, user_id: uuid.UUID) -> None:
    """Synchronous hard delete (cascades to key/conversations/messages) + tombstone ``done``.

    Offline tool only (no concurrent traffic: ``key_recovery.sh erase``) — its transaction
    grows with the history. The API uses ``request_erasure`` + the purger."""
    session.execute(delete(User).where(User.id == user_id))
    already = session.scalar(select(DeletionRequest).where(DeletionRequest.user_id == user_id))
    if already is None:
        now = dt.datetime.now(dt.UTC)
        session.add(DeletionRequest(user_id=user_id, status="done", completed_at=now))
    session.commit()


def purge_orphaned(session: Session) -> int:
    """'No key → no data' (ADR phase 6): every user without a data key is ENQUEUED — scrubbed,
    marked deleted and given a ``pending`` tombstone — for the batched purger; nothing is
    bulk-deleted here. Users already marked deleted with an open tombstone are left alone.
    Returns the number enqueued."""
    now = dt.datetime.now(dt.UTC)
    has_key = exists().where(UserKey.user_id == User.id)
    open_tombstone = exists().where(
        DeletionRequest.user_id == User.id, DeletionRequest.status.in_(OPEN_STATUSES)
    )
    user_ids = list(
        session.scalars(
            select(User.id).where(~has_key).where(User.deleted_at.is_(None) | ~open_tombstone)
        )
    )
    for user_id in user_ids:
        _short_step(session, user_id, now)
    session.commit()
    return len(user_ids)


def replay_deletions(session: Session) -> int:
    """After a restore, before reopening (as the OWNER): every tombstoned account the restore
    brought back gets the short step again (key deleted, PII scrubbed, ``deleted_at``) and
    its tombstone re-queued ``pending``; then ``purge_orphaned``. The purger removes the rows
    (``restore.sh`` runs it right after). Returns the number of accounts re-applied."""
    now = dt.datetime.now(dt.UTC)
    user_ids = list(
        session.scalars(
            select(DeletionRequest.user_id).where(
                exists().where(User.id == DeletionRequest.user_id)
            )
        )
    )
    for user_id in user_ids:
        _short_step(session, user_id, now)
    session.commit()
    purge_orphaned(session)
    return len(user_ids)


def main(argv: list[str] | None = None) -> int:
    from rag_app.purger import main as purger_main

    return purger_main(argv)


if __name__ == "__main__":
    sys.exit(main())
