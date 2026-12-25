""" "Export my data" (T15.19.1, GDPR/UK GDPR arts. 15 + 20, block dsar-export, dormant/X13;
completeness extended by block sec-dsar-export, DL-M4).

One ZIP per request: ``data.json`` (versioned, structured -- ``SCHEMA_VERSION``) + a readable
``README.md`` (date, scope, exclusions). **Included**: profile (incl. role, last login,
forced-password-change flag), conversations + messages (incl. the decrypted summary),
artefacts, settings, consents, sessions (device hint, times -- never a raw session id),
department memberships + pending grants, the user's **own** live request-log rows, daily/
per-channel token usage, the user's **own** audit actions, MFA metadata (on/off, date).
**Excluded, by construction (never read at all)**: password hash, TOTP seed, every one-time
token's hash/ciphertext (recovery codes, password-reset, email-verification, MFA/login
lockout counters, the data-export download mechanism's own bookkeeping), admin-performed
actions (a separate operational audit trail, not the requester's own personal data), erasure-
request housekeeping progress, other users' data, corpus and vectors -- see
:data:`EXPORT_EXCLUDED_USER_TABLES` for the full, checked list.
``artefacts``/``settings``/``consents`` are empty today (no such feature exists yet in this
codebase) and ``traces`` is empty, filled later by ``16-TX-store`` if trace text is ever
approved -- the SAME "declare the category, ship it empty until the feature exists" shape the
plan already uses for ``traces`` (the 2026-12-05 phase-22 scope-review proposal note, sec. 2.1
point 3), extended here to the other two categories that do not exist yet either; the schema
test checks every category KEY is present, not that it is non-empty. A separate schema test
(``test_data_export.py::test_every_user_linked_table_has_an_export_section_or_a_documented_
exclusion``) walks every table with a column named ``user_id`` (FK-to-``users`` or not) and
fails the moment a NEW one is neither read by :func:`build_export_payload` nor listed in
:data:`EXPORT_EXCLUDED_USER_TABLES` -- the same "declare a gap, do not silently drop it" guard
``rag_app.erasure``'s own X3 scan already applies to the purger.

**MFA re-authentication + the 24 h cap (X10, no TOCTOU).** ``request_export`` is called only
after ``rag_app.authz.require_permission_and_mfa`` has already proven a fresh step-up on this
session (an account with no MFA enrolled never gets ``mfa_verified_at`` set at all -- "no MFA ->
no export" holds by construction, nothing to check again here). The cap itself
(``EXPORT_RATE_LIMIT_HOURS``) is enforced by taking a per-user Postgres advisory transaction
lock (``pg_advisory_xact_lock(hashtext(...))``) BEFORE the existence check, inside the SAME
transaction: two concurrent requests from the SAME user serialise on that lock (the second one
blocks until the first commits/rolls back, then sees the row the first just inserted and is
refused) -- the standard alternative to ``SELECT ... FOR UPDATE`` when there is no existing row
to lock yet (a brand-new user's first-ever request has nothing to select). Different users never
contend with each other (the lock key is scoped by ``user_id``).

**Async job, one-use download, session-bound + a fresh 2FA code (block sec-dsar-export, P10).**
``run_export_job`` is meant to be scheduled as a FastAPI ``BackgroundTask`` (same pattern as
``rag_app.purger.run_one_in_background``) -- it runs AFTER the response is sent, with its OWN
engine/session. The download itself is identified by the export's own ``id`` (never a bearer
token in a URL or a response body): ``request_export`` stores a hash of the requesting
session's own id (``session_hash``) on the row, and ``consume_download_for_user`` only ever
claims a row that both belongs to the calling user AND matches THIS session's hash -- a stolen
link, a different session of the same account, or a session that was later rotated all get the
same generic refusal. ``rag_app.api.data_export.download_export`` additionally claims a fresh
one-time TOTP/recovery code (the SAME atomic anti-replay claim every other step-up route in
this codebase uses, ``rag_app.mfa.claim_totp_step``/``claim_recovery_code``) in the SAME
transaction as the download claim, BEFORE committing either -- a wrong/replayed code never
reaches the download claim at all, and a correct code whose download claim then fails for an
unrelated reason (wrong session, expired, already claimed) is rolled back together with it, so
the SAME code can still be retried. ``consume_download_for_user`` is ONE atomic ``UPDATE ...
WHERE id = :id AND user_id = :uid AND session_hash = :session_hash AND downloaded_at IS NULL
AND expires_at > now() RETURNING`` (same one-use shape as ``rag_app.invites.redeem_invite``) --
never a SELECT-then-UPDATE; a concurrent double-download can never both succeed. The built ZIP
is nulled out in the SAME transaction that consumes the row (bounds how long the ciphertext
sits in the table once it has served its purpose). ``download_token_hash``/
``download_token_encrypted`` remain on the table (expand-only, DEC-075) but neither column is
written or read by this module any more (the OLD query-string-token flow it supported, block
dsar-export, is fully replaced by the session+code shape above).

**Self-cleaning (opportunistic) + proactive sweep (DEC-128, block dsar-sweep).** A
never-downloaded, expired export's ``file_encrypted`` is nulled the next time this SAME user
calls ``request_export`` (opportunistic cleanup, same transaction, same advisory lock,
``_null_stale_blob`` above) -- that alone never covers a user who never requests another
export. :func:`purge_expired_exports` is the proactive counterpart: the existing hourly purger
(``rag_app.purger.Purger._run_locked``, same job as
``purge_expired_invites``/``purge_expired_lockouts``) deletes the WHOLE row (ciphertext +
metadata together -- there is no separate history table for exports) once its download link
has expired and it was never downloaded. No new Job."""

from __future__ import annotations

import datetime as dt
import io
import json
import logging
import uuid
import zipfile
from dataclasses import dataclass

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from rag_app.crypto import decrypt, unwrap_key
from rag_app.db.models import (
    AuditEvent,
    Conversation,
    DailyTokenBudget,
    DataExport,
    Department,
    Message,
    RequestLog,
    User,
    UserDepartment,
    UserMfa,
    UserSession,
)

logger = logging.getLogger("rag_app.privacy.export")

SCHEMA_VERSION = 1
EXPORT_RATE_LIMIT_HOURS = 24
EXPORT_LINK_TTL_MINUTES = 15

# DL-M4 (block sec-dsar-export): every OTHER table that carries a column literally named
# ``user_id`` (FK-to-``users`` or not -- ``request_log.user_id`` deliberately has no FK, see
# its own model docstring) and is NOT read by :func:`build_export_payload`, with the reason
# it is deliberately excluded from the export rather than included. Checked by
# ``test_data_export.py``'s schema-completeness test: a NEW user-linked table/column that is
# neither read here nor listed below fails that test, by design (same "declare a gap, never
# silently drop it" discipline as ``rag_app.erasure.X3_EXEMPTIONS``).
EXPORT_EXCLUDED_USER_TABLES: frozenset[str] = frozenset(
    {
        "user_keys",  # the wrapped per-user data key itself -- never exported
        "user_mfa",  # covered by the "mfa" section above EXCEPT secret_encrypted (never read)
        "mfa_recovery_codes",  # one-time codes, shown once at confirm time, never again
        "mfa_lockouts",  # internal per-account guess-rate bookkeeping, not personal data
        "email_verification_tokens",  # one-time token bookkeeping
        "password_reset_tokens",  # one-time token bookkeeping
        "data_exports",  # this very feature's own one-time download mechanics
        "deletion_requests",  # internal erasure-progress bookkeeping, not personal data
        "admin_actions",  # a separate, operational admin audit trail (admin_user_id), not
        # the requester's own personal data even when the requester IS an admin
    }
)

README_TEMPLATE = """This archive is your personal data export from SecRAG, generated under
GDPR/UK GDPR articles 15 (right of access) and 20 (right to data portability).

Generated at: {generated_at}
Schema version: {schema_version}

Included: your account profile (incl. role, last login, forced-password-change flag), your
conversations and messages (incl. the conversation summary), artefacts, settings, consents,
your own live sessions (device hint, times), your department memberships and any pending
grant request for them, your own entries in the live-requests log, your token usage, your own
audit-log actions, and your MFA status (on/off, date).

Excluded: your password hash, your two-factor secret, encryption keys, one-time tokens/codes,
admin-performed actions, any other user's data, and the document corpus/vectors used to
answer questions -- none of these are your personal data.

The structured data itself is in data.json.
"""


def _advisory_lock_key(user_id: uuid.UUID) -> str:
    return f"data_export:{user_id}"


def _user_key_or_none(user: User) -> bytes | None:
    if user.key is None:
        return None
    try:
        return unwrap_key(user.key.wrapped_key)
    except Exception as exc:  # noqa: BLE001 - any unwrap failure means "unreadable"
        logger.warning("data key cannot be unwrapped (%s)", type(exc).__name__)
        return None


@dataclass(frozen=True)
class ExportRequestResult:
    export_id: uuid.UUID | None
    refused: bool  # True: the 24h cap was hit -- export_id is then None


def _null_stale_blob(session: Session, user_id: uuid.UUID, now: dt.datetime) -> None:
    """Opportunistic cleanup (see the module docstring's "self-cleaning" note): a previous
    export of THIS user that is done, unclaimed and past its link's expiry has its ciphertext
    blob dropped right here, in the SAME transaction as the new request -- never a
    separate Job."""
    session.execute(
        text(
            "UPDATE data_exports SET file_encrypted = NULL"
            " WHERE user_id = :uid AND status = 'done' AND downloaded_at IS NULL"
            " AND expires_at IS NOT NULL AND expires_at < :now"
            " AND file_encrypted IS NOT NULL"
        ),
        {"uid": user_id, "now": now},
    )


def request_export(
    session: Session,
    user_id: uuid.UUID,
    *,
    session_hash: str | None = None,
    now: dt.datetime | None = None,
) -> ExportRequestResult:
    """Creates a new ``pending`` :class:`DataExport` row, refusing it if this user already
    requested one within the last :data:`EXPORT_RATE_LIMIT_HOURS` (X10 -- see the module
    docstring for the advisory-lock reasoning). ``session_hash`` (block sec-dsar-export, P10
    part 2) is a hash of the requesting session's own id -- the download claim later requires
    the SAME hash, binding the eventual download to THIS session. Caller commits (same
    convention as ``rag_app.invites.create_invite``/``rag_app.signup_cap.reserve_new_account``).
    """
    moment = now or dt.datetime.now(dt.UTC)
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtext(:key))"),
        {"key": _advisory_lock_key(user_id)},
    )
    _null_stale_blob(session, user_id, moment)
    existing = session.execute(
        text(
            "SELECT 1 FROM data_exports WHERE user_id = :uid" " AND requested_at > :cutoff LIMIT 1"
        ),
        {"uid": user_id, "cutoff": moment - dt.timedelta(hours=EXPORT_RATE_LIMIT_HOURS)},
    ).first()
    if existing is not None:
        session.commit()  # release the advisory lock; the stale-blob cleanup above still stands
        return ExportRequestResult(export_id=None, refused=True)
    export = DataExport(
        user_id=user_id, status="pending", requested_at=moment, session_hash=session_hash
    )
    session.add(export)
    session.flush()
    export_id = export.id
    session.commit()
    return ExportRequestResult(export_id=export_id, refused=False)


def _profile_section(session: Session, user: User) -> dict[str, object]:
    """DL-M4: ``role``/``must_change_password`` are already on the ORM ``User`` model;
    ``last_login_at`` is NOT (same "another block's column, raw SQL only" convention as
    ``conversations.model_id`` -- see ``rag_app.sessions``/``rag_app.accounts.inactivity``'s
    own comments for why)."""
    last_login_at = session.execute(
        text("SELECT last_login_at FROM users WHERE id = :uid"), {"uid": user.id}
    ).scalar_one_or_none()
    return {
        "id": str(user.id),
        "email": user.email,
        "email_verified": user.email_verified,
        "created_at": user.created_at.isoformat(),
        "role": user.role,
        "must_change_password": user.must_change_password,
        "last_login_at": last_login_at.isoformat() if last_login_at else None,
    }


def _conversations_section(
    session: Session, user_id: uuid.UUID, key: bytes | None
) -> list[dict[str, object]]:
    conversations = session.scalars(
        select(Conversation).where(Conversation.user_id == user_id)
    ).all()
    out: list[dict[str, object]] = []
    for conv in conversations:
        title = None
        if key is not None and conv.title_encrypted is not None:
            try:
                title = decrypt(key, conv.title_encrypted)
            except Exception:  # noqa: BLE001 - unreadable title, same as elsewhere in the app
                title = None
        # DL-M4: the running conversation-memory summary (0009) -- same "cannot be decrypted"
        # fallback as a message's own content, never raised past this function.
        summary = None
        if conv.summary_encrypted is not None:
            summary = "[this summary cannot be decrypted]"
            if key is not None:
                try:
                    summary = decrypt(key, conv.summary_encrypted)
                except Exception:  # noqa: BLE001 - unreadable summary, never crash the export
                    pass
        messages = session.scalars(
            select(Message).where(Message.conversation_id == conv.id).order_by(Message.created_at)
        ).all()
        msg_out: list[dict[str, object]] = []
        for msg in messages:
            content = "[this message cannot be decrypted]"
            if key is not None:
                try:
                    content = decrypt(key, msg.content_encrypted)
                except Exception:  # noqa: BLE001 - unreadable content, never crash the export
                    pass
            msg_out.append(
                {
                    "role": msg.role,
                    "content": content,
                    "created_at": msg.created_at.isoformat(),
                    "prompt_tokens": msg.prompt_tokens,
                    "completion_tokens": msg.completion_tokens,
                }
            )
        out.append(
            {
                "id": str(conv.id),
                "title": title,
                "summary": summary,
                "created_at": conv.created_at.isoformat(),
                "messages": msg_out,
            }
        )
    return out


def _mfa_section(session: Session, user_id: uuid.UUID) -> dict[str, object]:
    record = session.get(UserMfa, user_id)
    if record is None:
        return {"enabled": False, "confirmed_at": None}
    return {
        "enabled": record.enabled,
        "confirmed_at": record.confirmed_at.isoformat() if record.confirmed_at else None,
    }


def _audit_actions_section(session: Session, user_id: uuid.UUID) -> list[dict[str, object]]:
    rows = session.scalars(
        select(AuditEvent).where(AuditEvent.user_id == user_id).order_by(AuditEvent.created_at)
    ).all()
    return [
        {
            "event_type": row.event_type,
            "target": row.target,
            "result": row.result,
            "created_at": row.created_at.isoformat(),
        }
        for row in rows
    ]


def _sessions_section(session: Session, user_id: uuid.UUID) -> list[dict[str, object]]:
    """DL-M4: the user's own live sessions -- device hint + times only, same "never a raw
    session id" discipline as ``GET /account/sessions`` (``UserSession.id`` is the SHA-256
    hash of the raw cookie, but is never included here either: it identifies a LIVE session,
    not personal data about the user, and exporting it would hand out a value an attacker
    could try to match against a stolen cookie)."""
    rows = session.scalars(
        select(UserSession)
        .where(UserSession.user_id == user_id)
        .order_by(UserSession.created_at.desc())
    ).all()
    return [
        {
            "device_hint": row.device_hint,
            "created_at": row.created_at.isoformat(),
            "last_seen_at": row.last_seen_at.isoformat(),
            "idle_expires_at": row.idle_expires_at.isoformat(),
            "absolute_expires_at": row.absolute_expires_at.isoformat(),
        }
        for row in rows
    ]


_PENDING_DEPARTMENT_GRANTS_SQL = """
    SELECT d.code, d.name, g.requested_at
      FROM department_grants_pending g
      JOIN departments d ON d.id = g.department_id
     WHERE g.user_id = :uid
     ORDER BY g.requested_at
"""


def _departments_section(session: Session, user_id: uuid.UUID) -> dict[str, object]:
    """DL-M4: the user's own department memberships (``user_departments``) and any
    not-yet-approved grant request for them (``department_grants_pending``) -- never the
    approving/requesting ADMIN's own identity (that is an internal four-eyes detail, not
    this user's personal data)."""
    memberships = session.execute(
        select(Department.code, Department.name, UserDepartment.created_at)
        .join(Department, Department.id == UserDepartment.department_id)
        .where(UserDepartment.user_id == user_id)
        .order_by(UserDepartment.created_at)
    ).all()
    pending = session.execute(text(_PENDING_DEPARTMENT_GRANTS_SQL), {"uid": user_id}).all()
    return {
        "member_of": [
            {"code": row.code, "name": row.name, "since": row.created_at.isoformat()}
            for row in memberships
        ],
        "pending_grants": [
            {"code": row.code, "name": row.name, "requested_at": row.requested_at.isoformat()}
            for row in pending
        ],
    }


def _request_log_section(session: Session, user_id: uuid.UUID) -> list[dict[str, object]]:
    """DL-M4: the user's own rows in the live-requests metadata log (7-day retention) --
    ``kind``/``result``/``created_at`` only, never ``ip_hmac`` (an internal correlation
    value, same exclusion reasoning ``audit_actions`` already applies to
    ``audit_events.ip_hmac``) or ``suspicion_reason`` (an admin-triage label about the
    request, not the user's own data)."""
    rows = session.scalars(
        select(RequestLog).where(RequestLog.user_id == user_id).order_by(RequestLog.created_at)
    ).all()
    return [
        {"kind": row.kind, "result": row.result, "created_at": row.created_at.isoformat()}
        for row in rows
    ]


_DOC_TOKEN_BUCKETS_SQL = """
    SELECT channel, capacity, refill_seconds, tokens, refill_anchor
      FROM doc_token_buckets WHERE user_id = :uid
"""


def _usage_section(session: Session, user_id: uuid.UUID) -> dict[str, object]:
    """DL-M4: per-day LLM token usage (``daily_token_budget``) and the per-channel document
    request bucket state (``doc_token_buckets``, raw SQL -- dormant/X13, no ORM model exists
    for this table; see ``rag_app.quota.doc_bucket``) -- both pure usage counters, included
    as the user's own activity data, same tier as ``conversations``."""
    daily_tokens = session.scalars(
        select(DailyTokenBudget)
        .where(DailyTokenBudget.user_id == user_id)
        .order_by(DailyTokenBudget.day)
    ).all()
    doc_buckets = session.execute(text(_DOC_TOKEN_BUCKETS_SQL), {"uid": user_id}).all()
    return {
        "daily_token_budget": [
            {"day": row.day.isoformat(), "tokens_used": row.tokens_used} for row in daily_tokens
        ],
        "doc_token_buckets": [
            {
                "channel": row.channel,
                "capacity": row.capacity,
                "refill_seconds": row.refill_seconds,
                "tokens": row.tokens,
                "refill_anchor": row.refill_anchor.isoformat() if row.refill_anchor else None,
            }
            for row in doc_buckets
        ],
    }


def build_export_payload(session: Session, user: User) -> dict[str, object]:
    """The full, versioned JSON payload -- every included category present as a key (the
    schema test's own requirement), the excluded ones never read at all."""
    key = _user_key_or_none(user)
    now = dt.datetime.now(dt.UTC)
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": now.isoformat(),
        "profile": _profile_section(session, user),
        "conversations": _conversations_section(session, user.id, key),
        # Not implemented yet in this codebase -- see the module docstring.
        "artefacts": [],
        "settings": {},
        "consents": [],
        "sessions": _sessions_section(session, user.id),
        "departments": _departments_section(session, user.id),
        "request_log": _request_log_section(session, user.id),
        "usage": _usage_section(session, user.id),
        "audit_actions": _audit_actions_section(session, user.id),
        "mfa": _mfa_section(session, user.id),
        # Filled later by 16-TX-store if trace text is ever approved.
        "traces": {},
    }


def _build_zip(payload: dict[str, object]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("data.json", json.dumps(payload, indent=2))
        zf.writestr(
            "README.md",
            README_TEMPLATE.format(
                generated_at=payload["generated_at"], schema_version=payload["schema_version"]
            ),
        )
    return buf.getvalue()


def run_export_job(export_id: uuid.UUID) -> None:
    """Runs the export end to end on its OWN engine/session (meant to be scheduled as a
    FastAPI ``BackgroundTask`` -- the request's own session/engine is closed by the time this
    runs, same reasoning and same "build + dispose its own engine" shape as
    ``rag_app.purger.run_one_in_background``). Never raises: a ``BackgroundTask`` exception is
    only logged by Starlette; a failure here is recorded on the row itself (``status=
    "failed"``, ``error``) so the status endpoint can report it, never a silent stuck
    ``pending``/``running`` row."""
    from rag_app.db.session import make_engine

    engine = make_engine()
    try:
        _run_export_job(engine, export_id)
    finally:
        engine.dispose()


def _run_export_job(engine: Engine, export_id: uuid.UUID) -> None:
    with Session(engine) as session:
        export = session.get(DataExport, export_id)
        if export is None:
            return
        export.status = "running"
        export.updated_at = dt.datetime.now(dt.UTC)
        session.commit()
        try:
            user = session.get(User, export.user_id)
            if user is None:
                raise RuntimeError("export: owning user no longer exists")
            key = _user_key_or_none(user)
            if key is None:
                raise RuntimeError("export: data key unavailable")
            payload = build_export_payload(session, user)
            zip_bytes = _build_zip(payload)
            now = dt.datetime.now(dt.UTC)
            export = session.get(DataExport, export_id)  # re-fetch: long-running build above
            if export is None:
                return
            export.status = "done"
            export.completed_at = now
            export.expires_at = now + dt.timedelta(minutes=EXPORT_LINK_TTL_MINUTES)
            export.file_encrypted = Fernet(key).encrypt(zip_bytes)
            export.updated_at = now
            session.commit()
        except Exception as exc:  # noqa: BLE001 - record, never raise out of a BackgroundTask
            session.rollback()
            export = session.get(DataExport, export_id)
            if export is not None:
                export.status = "failed"
                export.error = type(exc).__name__
                export.updated_at = dt.datetime.now(dt.UTC)
                session.commit()
            logger.warning("export job failed (%s)", type(exc).__name__)


@dataclass(frozen=True)
class ExportStatus:
    id: uuid.UUID
    status: str
    requested_at: dt.datetime
    completed_at: dt.datetime | None
    expires_at: dt.datetime | None
    error: str | None


def latest_export_status(session: Session, user: User) -> ExportStatus | None:
    export = session.scalars(
        select(DataExport)
        .where(DataExport.user_id == user.id)
        .order_by(DataExport.requested_at.desc())
        .limit(1)
    ).first()
    if export is None:
        return None
    return ExportStatus(
        id=export.id,
        status=export.status,
        requested_at=export.requested_at,
        completed_at=export.completed_at,
        expires_at=export.expires_at,
        error=export.error,
    )


_CONSUME_DOWNLOAD_SQL = """
    WITH victim AS (
        SELECT id, file_encrypted FROM data_exports
         WHERE id = :id AND user_id = :uid AND session_hash = :session_hash
           AND downloaded_at IS NULL AND status = 'done' AND expires_at > :now
         FOR UPDATE)
    UPDATE data_exports d
       SET downloaded_at = :now, file_encrypted = NULL
      FROM victim
     WHERE d.id = victim.id
    RETURNING victim.file_encrypted
"""


def consume_download_for_user(
    session: Session,
    user: User,
    export_id: uuid.UUID,
    session_hash: str,
    *,
    now: dt.datetime | None = None,
) -> bytes | None:
    """X10, no TOCTOU (block sec-dsar-export, P10): ONE atomic statement both claims the row
    (``FOR UPDATE`` on the ``victim`` CTE -- a concurrent double-download blocks on the row
    lock, then finds ``downloaded_at`` already set and matches nothing) and returns the
    ciphertext it is about to erase (``RETURNING victim.file_encrypted``, the value read
    BEFORE the ``UPDATE`` blanks the column) -- never a separate SELECT after the blanking
    UPDATE, which would always read back ``NULL``. The row must match ``export_id`` AND
    ``user.id`` AND ``session_hash`` all at once -- another user's export, a foreign export
    id, or a different/rotated/logged-out session of the SAME user all fail this match the
    SAME way (generic ``None``, no distinguishable reason). Caller controls the transaction
    (never commits/rolls back here): ``rag_app.api.data_export.download_export`` claims a
    one-time MFA code in the SAME transaction BEFORE this call, and must be able to roll
    BOTH back together when this returns ``None`` for a reason unrelated to the code (expired,
    wrong session) so the SAME code can be retried. Returns the decrypted ZIP bytes, or
    ``None`` for no match or an account with no readable data key."""
    moment = now or dt.datetime.now(dt.UTC)
    row = session.execute(
        text(_CONSUME_DOWNLOAD_SQL),
        {"id": export_id, "uid": user.id, "session_hash": session_hash, "now": moment},
    ).first()
    if row is None or row[0] is None:
        return None
    blob = bytes(row[0])
    key = _user_key_or_none(user)
    if key is None:
        return None
    try:
        return Fernet(key).decrypt(blob)
    except InvalidToken:
        return None


# --- age-based retention sweep (DEC-128, block dsar-sweep) -------------------------------

_SELECT_EXPIRED_EXPORTS_SQL = """
    SELECT id FROM data_exports
     WHERE status = 'done' AND downloaded_at IS NULL
       AND expires_at IS NOT NULL AND expires_at < :now
     ORDER BY expires_at
     LIMIT :n
"""

_DELETE_ONE_EXPIRED_EXPORT_SQL = """
    DELETE FROM data_exports
     WHERE id = :id AND status = 'done' AND downloaded_at IS NULL
       AND expires_at IS NOT NULL AND expires_at < :now
"""


def _delete_one_expired_export(engine: Engine, export_id: uuid.UUID, now: dt.datetime) -> int:
    """One row, one short transaction -- isolated so an unexpected failure on a single row
    never aborts the rest of :func:`purge_expired_exports`' batch. Re-checks every condition
    from the DELETE itself (not just the earlier SELECT), same race-safety shape as
    ``rag_app.invites.purge_expired_invites``' ``FOR UPDATE SKIP LOCKED`` batch: a row claimed
    by a concurrent ``request_export``/``consume_download`` in between simply matches zero
    rows here, never a stale double-delete."""
    with engine.begin() as conn:
        conn.execute(text("SET LOCAL lock_timeout = '2s'"))
        conn.execute(text("SET LOCAL statement_timeout = '5s'"))
        return conn.execute(
            text(_DELETE_ONE_EXPIRED_EXPORT_SQL), {"id": export_id, "now": now}
        ).rowcount


def purge_expired_exports(
    engine: Engine, *, now: dt.datetime | None = None, batch_size: int = 1000
) -> int:
    """Age-based retention sweep (run by the purger Job, ``secrag_purger`` -- see
    ``rag_app.purger.Purger._run_locked``): deletes a ``data_exports`` row (ciphertext +
    metadata together) once its download link has expired and it was NEVER downloaded --
    see the module docstring's "Self-cleaning (opportunistic) + proactive sweep" note. Never
    touches a row that is still live (``expires_at`` in the future or ``NULL``), already
    downloaded (its blob is already nulled by :func:`consume_download`), or not yet ``done``
    (``pending``/``running``/``failed`` carry no blob). X3: unconditional, not scoped to one
    user. Idempotent (a second pass at the same moment finds nothing left). Counts only --
    never logs an id or an e-mail. A single row whose delete fails is skipped (logged by
    class name only), never aborting the rest of the batch."""
    moment = now or dt.datetime.now(dt.UTC)
    deleted = 0
    while True:
        with engine.connect() as conn:
            ids = list(
                conn.execute(
                    text(_SELECT_EXPIRED_EXPORTS_SQL), {"now": moment, "n": batch_size}
                ).scalars()
            )
        if not ids:
            break
        for export_id in ids:
            try:
                deleted += _delete_one_expired_export(engine, export_id, moment)
            except SQLAlchemyError as exc:
                logger.warning(
                    "could not purge an expired data export row (%s)", type(exc).__name__
                )
        if len(ids) < batch_size:
            break
    return deleted
