"""SQLAlchemy models for the corpus (documents and chunks).

The ``chunks.tsv`` column (full-text search vector for BM25) is created as a
generated column in the Alembic migration and is not mapped here; hybrid
retrieval reads it via raw SQL.
"""

from __future__ import annotations

import datetime as dt
import uuid

from pgvector.sqlalchemy import Vector
from sqlalchemy import (
    BigInteger,
    Boolean,
    Date,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

EMBEDDING_DIM = 1024  # bge-m3 dense embedding dimension


class Base(DeclarativeBase):
    pass


class Document(Base):
    __tablename__ = "documents"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    slug: Mapped[str] = mapped_column(String, unique=True, index=True)
    source: Mapped[str | None] = mapped_column(String, nullable=True)
    title: Mapped[str | None] = mapped_column(String, nullable=True)
    version: Mapped[str] = mapped_column(String)
    effective_date: Mapped[dt.date | None] = mapped_column(Date, nullable=True)
    category_rank: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    chunks: Mapped[list[Chunk]] = relationship(
        back_populates="document", cascade="all, delete-orphan"
    )


class Chunk(Base):
    __tablename__ = "chunks"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    document_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("documents.id", ondelete="CASCADE"), index=True
    )
    chunk_uid: Mapped[str] = mapped_column(String, unique=True, index=True)
    heading: Mapped[str] = mapped_column(Text, default="")
    ordinal: Mapped[int] = mapped_column(Integer)
    text: Mapped[str] = mapped_column(Text)
    embedding: Mapped[list[float]] = mapped_column(Vector(EMBEDDING_DIM))
    version: Mapped[str] = mapped_column(String, index=True)
    effective_date: Mapped[dt.date | None] = mapped_column(Date, nullable=True)
    # The hidden-text detector's document-level flag -- a SOFT signal, never a refusal; the
    # chunk text is always wrapped as untrusted data regardless of this flag's value, see
    # rag_app.guardrails.wrap_untrusted. `hidden_text_reasons` is a comma-joined list of
    # opaque reason codes (rag_app.hidden_text.REASON_CODES) -- NEVER the flagged span's own
    # text (no-copy rule).
    hidden_text: Mapped[bool] = mapped_column(Boolean, server_default="false", default=False)
    hidden_text_reasons: Mapped[str | None] = mapped_column(Text, nullable=True)

    document: Mapped[Document] = relationship(back_populates="chunks")


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    # Nullable since 0005: the erasure request path scrubs them (PII) before the batched
    # purge removes the row (11.2b). A live account always has both.
    email: Mapped[str | None] = mapped_column(String, unique=True, index=True, nullable=True)
    password_hash: Mapped[str | None] = mapped_column(String, nullable=True)
    email_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    # 0006 (T12.1.1): CHECK (role IN ('user', 'admin')) in the migration; no API path sets it
    # (the admin bootstrap CLI, T12.3.3, is the only writer). P12-D3 reads it to pick the
    # shorter admin session timeouts.
    role: Mapped[str] = mapped_column(String, server_default="user", default="user")
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    # Set by the erasure request path (0005); login and token checks ignore such users.
    deleted_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # 0012 (T15.9.2): set True by an admin-created account (rag_app.api.admin's
    # POST /admin/users) until the account's own password-reset-token consume
    # (rag_app.api.auth.reset_password) sets a real, user-chosen password -- which also
    # clears this flag (that IS "changing the password"). While True, every authenticated
    # route except /auth/change-password, /auth/logout, /account/mfa/enroll and
    # /account/mfa/confirm is refused (rag_app.api.auth.get_current_user).
    must_change_password: Mapped[bool] = mapped_column(
        Boolean, server_default="false", default=False
    )

    key: Mapped[UserKey | None] = relationship(
        back_populates="user", cascade="all, delete-orphan", uselist=False
    )
    conversations: Mapped[list[Conversation]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    # 0024 (T21.1.1): read-only convenience join -- the admin API writes membership rows
    # directly (``UserDepartment``/``DepartmentGrantPending``), never through this collection,
    # so it stays ``viewonly`` rather than taking on SQLAlchemy's collection-mutation
    # semantics for a relationship that is never actually mutated this way.
    departments: Mapped[list[Department]] = relationship(
        secondary="user_departments", viewonly=True, order_by="Department.code"
    )


class UserKey(Base):
    """Per-user data key, wrapped by the master key. Deleting this row crypto-shreds."""

    __tablename__ = "user_keys"

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    wrapped_key: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    user: Mapped[User] = relationship(back_populates="key")


class Conversation(Base):
    __tablename__ = "conversations"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    # Optional user-set title, encrypted with the per-user key (null -> derived from
    # the first message so nothing is stored in the clear).
    title_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    # T14.2.4 (0009, block 14-C1): the running conversation memory -- a bounded, structured
    # JSON summary (`rag_app.assistant.memory.ConversationSummary`), encrypted the same way
    # as `title_encrypted`. Null until the first successful summary write (or whenever one
    # has been dropped as invalid/unreachable); purged with the row itself (no separate
    # purge step -- see 0009's own docstring).
    summary_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    user: Mapped[User] = relationship(back_populates="conversations")
    messages: Mapped[list[Message]] = relationship(
        back_populates="conversation", cascade="all, delete-orphan"
    )


class Message(Base):
    __tablename__ = "messages"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    conversation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("conversations.id", ondelete="CASCADE"), index=True
    )
    role: Mapped[str] = mapped_column(String)
    content_encrypted: Mapped[bytes] = mapped_column(LargeBinary)
    prompt_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    completion_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    conversation: Mapped[Conversation] = relationship(back_populates="messages")


TOMBSTONE_STATUSES = ("pending", "running", "done", "failed")


class DeletionRequest(Base):
    """Tombstone for a GDPR erasure. Contains no personal data; kept for replay.

    0005 adds the purge bookkeeping (status, per-step progress, attempts, last error class)
    used by the batched purger (11.2b)."""

    __tablename__ = "deletion_requests"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), unique=True, index=True)
    requested_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    status: Mapped[str] = mapped_column(String, server_default="pending")
    progress: Mapped[dict[str, int]] = mapped_column(JSONB, server_default="{}")
    attempts: Mapped[int] = mapped_column(Integer, server_default="0")
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    completed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class PurgerRun(Base):
    """One run of the batched purger (0005; written by 11.2b). No personal data."""

    __tablename__ = "purger_runs"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=func.gen_random_uuid()
    )
    started_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    requests_processed: Mapped[int] = mapped_column(Integer, server_default="0")
    errors: Mapped[int] = mapped_column(Integer, server_default="0")
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)


class UsageDaily(Base):
    """Global daily answer counter for the daily cap (R6-1, 0005). No personal data."""

    __tablename__ = "usage_daily"

    day: Mapped[dt.date] = mapped_column(Date, primary_key=True)
    answers: Mapped[int] = mapped_column(Integer, server_default="0")
    tokens: Mapped[int] = mapped_column(BigInteger, server_default="0")


class NewAccountDaily(Base):
    """Global daily new-account counter (0012, T15.9.1): one row per UTC day with
    ``created_count`` -- no personal data, same shape as ``UsageDaily``. Counted by
    ``rag_app.signup_cap`` (reserve/release, the same atomic UPSERT-with-WHERE pattern as
    ``rag_app.usage_cap.reserve_answer``) BEFORE an admin-create insert is attempted, and
    released if that insert then fails for an unrelated reason (e.g. a duplicate email) --
    net effect: the counter only ever reflects SUCCESSFUL creations."""

    __tablename__ = "new_accounts_daily"

    day: Mapped[dt.date] = mapped_column(Date, primary_key=True)
    created_count: Mapped[int] = mapped_column(Integer, server_default="0")


class MasterKeyFingerprint(Base):
    """The one row identifying the DATA_MASTER_KEY this database was initialised with
    (0005; see rag_app.keycheck)."""

    __tablename__ = "master_key_fingerprint"

    id: Mapped[int] = mapped_column(SmallInteger, primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String)
    algorithm: Mapped[str] = mapped_column(String)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class UserSession(Base):
    """Server-side session (0006, T12.1.1/T12.1.2): the cookie carries the raw, random ID —
    only its SHA-256 hash is the primary key here (``rag_app.security.hash_token``), so a
    stolen row of this table never yields a working session. ``idle_expires_at`` is pushed
    forward on every throttled touch; ``absolute_expires_at`` is fixed at creation (P12-D3).
    ``mfa_verified_at`` arrives empty in 12a, set by the 12b step-up flow -- read two
    different ways (T15.24.1): ``rag_app.sessions.mfa_verified_at`` decays after
    ``MFA_STEP_UP_TTL_MINUTES`` (admin step-up freshness), ``rag_app.sessions.
    login_mfa_verified`` never decays (has THIS session ever finished its login-time MFA
    proof -- the SAME column, no new one). ``device_hint``
    (0010, T15.2.1) is a short, coarse browser/OS label derived from ``User-Agent`` at
    creation time — never the raw header, never an IP (``rag_app.sessions.device_hint_
    from_user_agent``) — shown on ``/account/sessions`` so an owner can recognise which
    device is which; ``NULL`` for a session created before this column existed."""

    __tablename__ = "sessions"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    idle_expires_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    absolute_expires_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    mfa_verified_at: Mapped[dt.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    device_hint: Mapped[str | None] = mapped_column(String, nullable=True)


class UserMfa(Base):
    """TOTP enrolment (0007 "part 1", T12.3.4): one row per user, like ``UserKey``.
    ``secret_encrypted`` is the TOTP secret wrapped with ``DATA_MASTER_KEY`` (defence in
    depth; crypto-shredding ``user_keys`` already makes the account's data unreadable).
    ``enabled`` only flips true once ``POST /account/mfa/confirm`` verifies a real code."""

    __tablename__ = "user_mfa"

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    secret_encrypted: Mapped[bytes] = mapped_column(LargeBinary)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    confirmed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # T15.2.12 (0011, DEBT-052): the last TOTP time-step this account's code was accepted
    # at -- anti-replay (see rag_app.api.admin.claim_totp_step). NULL until the first code
    # is ever accepted (fresh enrolment, or after a re-enrolment resets it).
    last_totp_step: Mapped[int | None] = mapped_column(BigInteger, nullable=True)


class MfaRecoveryCode(Base):
    """Single-use TOTP recovery codes (0007 "part 1", T12.3.4): only ``code_hash``
    (SHA-256, ``rag_app.security.hash_token``) is ever stored -- the plaintext codes are
    shown once at confirm time and never logged."""

    __tablename__ = "mfa_recovery_codes"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    code_hash: Mapped[str] = mapped_column(String, unique=True, index=True)
    used_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class LoginLockout(Base):
    """Login lockout counter (0007 "part 2", T12.4.2): keyed by
    ``HMAC(LOCKOUT_HMAC_SECRET, email)`` (``rag_app.lockout.lockout_key``) -- NOT a
    ``user_id`` FK, so a login attempt against an email that is not even a registered
    account is throttled exactly like a real one (enumeration-safe). See
    ``rag_app.lockout`` for the atomic counter/back-off and ``rag_app.erasure.
    X3_EXEMPTIONS`` for why this table has no ``PURGE_STEPS`` entry."""

    __tablename__ = "login_lockouts"

    email_hmac: Mapped[str] = mapped_column(String, primary_key=True)
    failed_count: Mapped[int] = mapped_column(Integer, server_default="0")
    locked_until: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class MfaLockout(Base):
    """Per-account MFA failure lockout counter (T15.11.1, migration 0016): unlike
    ``LoginLockout`` (keyed by an email HMAC, no FK), this one is keyed DIRECTLY by
    ``user_id`` -- every MFA verification route already requires an authenticated session,
    so there is no enumeration-safety reason to hash the key, and the row cascades away
    with the account (one row per user, never unbounded). See ``rag_app.mfa``'s module
    docstring for the atomic counter/back-off."""

    __tablename__ = "mfa_lockouts"

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    failed_count: Mapped[int] = mapped_column(Integer, server_default="0")
    locked_until: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class EmailVerificationToken(Base):
    __tablename__ = "email_verification_tokens"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    token_hash: Mapped[str] = mapped_column(String, unique=True, index=True)
    expires_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


DATA_EXPORT_STATUSES = ("pending", "running", "done", "failed")


class DataExport(Base):
    """One "export my data" request/run (0020, T15.19.1, block dsar-export, dormant/X13) --
    see ``rag_app.privacy.export`` for the full read/write shape. ``download_token_hash``
    verifies a presented token (same one-use discipline as ``SignupInvite``/
    ``PasswordResetToken`` -- only the hash is ever matched against); ``download_token_
    encrypted`` is the SAME raw token, Fernet-encrypted with the OWNER's own per-user data
    key (not the master key alone) so the status endpoint can decrypt and show it back to the
    legitimate owner while it is still live -- a stolen row yields neither the plaintext (needs
    the user's own key) nor a working token via the hash alone. ``file_encrypted`` is the built
    ZIP, encrypted the same way -- crypto-shredded the moment ``user_keys`` is deleted, and
    nulled out earlier still by the download endpoint (one-use consume) or the user's next
    request (an unclaimed, expired export)."""

    __tablename__ = "data_exports"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=func.gen_random_uuid()
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    status: Mapped[str] = mapped_column(String, server_default="pending", default="pending")
    requested_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    completed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    download_token_hash: Mapped[str | None] = mapped_column(String, unique=True, nullable=True)
    download_token_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    downloaded_at: Mapped[dt.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    file_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class RequestLog(Base):
    """The live requests panel's own metadata-only log (0021, T15.15.1, block
    15-reqpanel-be -- renumbered from 0020 onto `next`'s actual head, dsar-export's 0020
    `data_exports`, at update-merge time, DEC-075). One row per request an admin may want to
    see or act on -- NEVER the request's content: there is no column here a caller could put
    a prompt, an answer or a document chunk into, by construction (the record function this
    table's only writer uses, ``rag_app.request_log.store.record_request``, has no such
    parameter at all -- the "never content" rule is enforced by the function's own
    signature, not by filtering afterwards).

    ``user_id`` is deliberately OPAQUE and carries **no FK at all** -- same shape as
    ``AuditEvent.user_id`` (see that model's own docstring for why: the restricted app role
    must never be able to make an erasure fail on this table, and a row must outlive the
    account it names). ``kind`` is the request's own category (e.g. ``"chat"``,
    ``"chat_stream"``, ``"login"``); ``result`` is a short outcome label (``"ok"``,
    ``"error"``, ``"abstained"``, ``"blocked"``...); ``suspicion_reason`` is set only when
    something about the request looked worth an admin's attention (free-form short label,
    e.g. ``"jailbreak_blocked"``, ``"rate_limited"`` -- never a raw value a client sent).
    ``ip_hmac`` is ``HMAC(LOCKOUT_HMAC_SECRET, ip)`` (``rag_app.audit.ip_hmac``), never the
    raw address -- same "signed/hashed, never raw" rule every other table in this codebase
    follows; it is what the "block IP" admin action keys off
    (``rag_app.switches.store.accounts_block_ip_id``, enforced in the request path since
    DEBT-104 -- see ``rag_app.api.deps.request_ip_is_blocked``), so blocking never needs to
    recover the real address either.

    **Append-only for the app role** (same discipline as ``audit_events``, T15.3.3):
    ``secrag_app`` has ``INSERT, SELECT`` only. ``secrag_purger`` has ``UPDATE (user_id)``
    only (X3 pseudonymisation, leaf-first, before the ``users`` row -- see
    ``rag_app.erasure.PURGE_STEPS``' ``request_log`` entry). ``secrag_retention`` has
    ``SELECT, DELETE`` only -- the age-based 7-day sweep (DEC-106),
    ``rag_app.request_log.store.retention_sweep``, same shape as ``rag_app.audit.
    retention_sweep``."""

    __tablename__ = "request_log"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=func.gen_random_uuid()
    )
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True, index=True)
    kind: Mapped[str] = mapped_column(String, index=True)
    result: Mapped[str] = mapped_column(String)
    latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    suspicion_reason: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    ip_hmac: Mapped[str | None] = mapped_column(String, nullable=True)


class Switch(Base):
    """Emergency switches + feature rollout (0018, T15.14.1, block 15-switches-be).

    One generic table for two related, admin-only controls, deliberately not two tables --
    the dormant-code cascade's own follow-up note (``rag_app.rollout``'s module docstring,
    the block graph's 15-dormant entry: "rollout rows live in the switches table") asks
    for exactly this, to avoid a second, drifting schema for the same "admin flips something
    off/on, audited, maybe time-boxed" shape:

    1. **Emergency switches** (``category`` one of ``chat``/``agent_tools``/``accounts``/
       ``email``/``models``/``general``): ``mode`` is ``"on"``/``"off"``, where ``"on"`` means
       the emergency action is CURRENTLY ENGAGED (chat IS paused, creation IS frozen, the
       user/tool/model IS suspended/off, lockdown IS active) -- the natural "flip it on to
       engage it" reading an admin UI toggle gives, and a MISSING row (nothing ever set, or an
       expired row -- see below) always means "off" (business as usual). ``switch_id`` encodes
       which one: e.g. ``"chat:pause_all"``, ``"chat:pause_user:<uuid>"``,
       ``"accounts:suspend_user:<uuid>"``, ``"agent_tools:tool:<tool_id>"``.
    2. **Feature rollout** (``category="rollout"``, ``switch_id="rollout:<feature_id>"``):
       ``mode`` is one of ``rag_app.rollout.ROLLOUT_MODES`` (``off``/``percentage``/``groups``/
       ``on``); ``percentage``/``groups`` are only meaningful here. Every write for this
       category is validated against ``rag_app.features.REGISTRY`` FIRST (``rag_app.rollout.
       validate_rollout_target``) -- a dormant/retired/dev-only/unknown feature id can never
       get a row here, by construction (X13: "switches/rollout can never turn on a dormant or
       dev-only feature").

    **Expiry is read-time, not a cleanup job** (T15.14.1's "optional auto-expiry"): a row past
    its ``expires_at`` is simply treated as absent by every reader in ``rag_app.switches.
    store`` -- correctness never depends on a sweep deleting it (a stale expired row sitting in
    the table changes nothing); a periodic cleanup of long-expired rows is a reasonable,
    not-yet-built follow-up (see this block's own report).

    **Audit**: every write/clear goes through ``rag_app.admin_audit.record_admin_action`` in
    the SAME transaction (admin_actions + the generic security audit log) -- no separate audit
    table here, same discipline as every other admin-mutating route in ``rag_app.api.admin``.

    **Not a security control** (X13: "security controls are never switches/dormant") -- this
    table can pause product behaviour (chat, email, account creation, a model, an agent tool)
    for ops reasons, never rate limiting, CSRF, auth or MFA.

    ``admin_user_id`` (FK ``users.id``, ``ON DELETE SET NULL``): same "pseudonymise, keep the
    row" shape as ``AdminAction.admin_user_id``/``SignupInvite.created_by`` -- see the
    ``switches`` entry added to ``rag_app.erasure.PURGE_STEPS``."""

    __tablename__ = "switches"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    switch_id: Mapped[str] = mapped_column(String, unique=True, index=True)
    category: Mapped[str] = mapped_column(String, index=True)
    mode: Mapped[str] = mapped_column(String)
    percentage: Mapped[int | None] = mapped_column(Integer, nullable=True)
    groups: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    admin_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    expires_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


STREAM_TASK_STATUSES = ("running", "done", "stopped", "error")


class StreamTask(Base):
    """Streaming v2's durable task (0015, T15.13.1, block 15-stream-be, dormant/X13): one row
    per chat turn run through ``rag_app.streaming``, resumable and idempotent -- a crashed
    worker's ``lease_owner``/``lease_expires_at`` simply expires and a new worker may claim
    the SAME task again (``rag_app.streaming.events.EventStore.try_acquire_lease``), never a
    second, duplicate turn.

    ``conversation_id`` (not ``user_id``, same shape as ``Message`` above): ownership is
    always resolved by joining ``conversations`` -- X3's FK-TARGET scan
    (``erasure.X3_FK_SCAN_SQL``) catches this FK regardless of the column name;
    ``ON DELETE CASCADE`` means a purged conversation (``erasure.PURGE_STEPS``'s
    leaf-first ``messages``/``conversations`` steps) takes every one of its own stream tasks
    (and, transitively, their events) with it automatically -- see
    ``erasure.X3_EXEMPTIONS``'s entry for this table for the reasoning ``uncovered_user_
    columns`` is told about explicitly.

    ``cancel_requested`` (T15.13.1's "Stop = its own POST that sets a cancel flag"): set by
    ``POST /stream/v2/{task_id}/stop``, read by the running worker BETWEEN pipeline events
    (``rag_app.streaming.runner.run_stream_chat_task``) -- never mid-delta, the same
    granularity ``api.conversations._pipeline_events`` already uses for a client disconnect.

    ``next_seq`` is the per-task monotonic SSE sequence counter: ``EventStore.append_event``
    allocates one via a single atomic ``UPDATE ... RETURNING`` (X10 atomic-counter shape,
    same as ``usage_daily``/``daily_token_budget``), never a SELECT then a separate UPDATE --
    so two concurrent appenders (there should only ever be one worker per task, by
    construction of the lease, but this is also correct if that were ever violated) can never
    allocate the same ``seq`` twice.

    ``v`` (16b-0, req F): the envelope format version carried on every event this task
    produces (``rag_app.streaming.events.ENVELOPE_VERSION``) -- a FUTURE format change ships
    an N/N-1 decoder in the client, never a breaking rename of this column."""

    __tablename__ = "stream_tasks"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    conversation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("conversations.id", ondelete="CASCADE"), index=True
    )
    kind: Mapped[str] = mapped_column(String, server_default="chat")
    status: Mapped[str] = mapped_column(String, server_default="running")
    cancel_requested: Mapped[bool] = mapped_column(Boolean, server_default="false")
    lease_owner: Mapped[str | None] = mapped_column(String, nullable=True)
    lease_expires_at: Mapped[dt.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    next_seq: Mapped[int] = mapped_column(Integer, server_default="1")
    v: Mapped[int] = mapped_column(SmallInteger, server_default="1")
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class StreamEvent(Base):
    """One SSE event of a :class:`StreamTask` (0015, T15.13.1) -- replayable by ``seq``
    (``UNIQUE (task_id, seq)``, enforced in the migration): ``Last-Event-ID`` reconnect reads
    ``WHERE task_id = :tid AND seq > :since ORDER BY seq``, which can never repeat or skip a
    row. ``task_id`` targets ``stream_tasks`` (not ``users``/``conversations``/``messages``),
    so it is OUTSIDE ``erasure.X3_FK_SCAN_SQL``'s scope by design -- erased transitively, the
    moment its own task's ``ON DELETE CASCADE`` fires (see ``StreamTask`` above), never a
    separate ``PURGE_STEPS`` entry of its own."""

    __tablename__ = "stream_events"
    __table_args__ = (UniqueConstraint("task_id", "seq", name="uq_stream_events_task_seq"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    task_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("stream_tasks.id", ondelete="CASCADE"), index=True
    )
    seq: Mapped[int] = mapped_column(Integer)
    v: Mapped[int] = mapped_column(SmallInteger, server_default="1")
    event_type: Mapped[str] = mapped_column(String)
    data: Mapped[dict[str, object]] = mapped_column(JSONB, server_default="{}")
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class SecurityAlert(Base):
    """Security-alert dedup state (0014, T15.11.2, block 15-H-alerts) -- see
    ``rag_app.alerts`` for the actual read/write SQL (all raw ``text()``, X10 atomic
    upserts; this class exists for schema completeness/introspection only, never queried
    through the ORM). ``dedup_key`` carries no personal data -- callers choose it (e.g. just
    the alert ``kind`` for a storm-wide dedup), never an email/account."""

    __tablename__ = "security_alerts"

    dedup_key: Mapped[str] = mapped_column(String, primary_key=True)
    kind: Mapped[str] = mapped_column(String)
    detail: Mapped[str | None] = mapped_column(String, nullable=True)
    first_seen_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    last_seen_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    occurrence_count: Mapped[int] = mapped_column(BigInteger, server_default="1")
    pending_count: Mapped[int] = mapped_column(Integer, server_default="1")
    sent_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class SecurityAlertDaily(Base):
    """Global daily cap counter for alert e-mails SENT (0014, T15.11.2) -- same shape as
    ``UsageDaily``/``NewAccountDaily``. No personal data."""

    __tablename__ = "security_alert_daily"

    day: Mapped[dt.date] = mapped_column(Date, primary_key=True)
    sent: Mapped[int] = mapped_column(Integer, server_default="0")


class SignupInvite(Base):
    """One-time, expiring admin-generated invite link (0013, T15.9.4, DEC-072 = D1) --
    ``AUTH_MODE=invite``'s ONLY way to register without an admin creating the account directly
    (T15.9.2). Only the SHA-256 hash of the raw token is ever stored (same discipline as
    ``PasswordResetToken``/``EmailVerificationToken``) -- see ``rag_app.invites``.

    ``created_by`` survives the creating admin's own later erasure: ``ON DELETE SET NULL``
    here is defence in depth, and ``rag_app.erasure.PURGE_STEPS`` carries the primary, batched
    pseudonymisation step (nulls it leaf-first, before the admin's own ``users`` row is
    removed) -- same split as ``AdminAction.admin_user_id``. ``redeemed_at``/``revoked_at``
    are each set by their own single atomic ``UPDATE ... WHERE ... RETURNING`` (X10, see
    ``rag_app.invites.redeem_invite``/``revoke_invite``) -- never a SELECT-then-UPDATE."""

    __tablename__ = "signup_invites"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    token_hash: Mapped[str] = mapped_column(String, unique=True, index=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    expires_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    redeemed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class AuditEvent(Base):
    """The security audit log (0010, T15.3.1, DEBT-007): one row per security-relevant
    event (login, lockout, MFA, role change, admin action, erasure, password reset, session
    revocation, rate-limit block, CSP report, defence-lab run -- see ``rag_app.audit`` for
    the event-type constants and the emitter functions every call site uses).

    ``user_id`` is deliberately OPAQUE and carries **no FK at all** -- not even
    ``ON DELETE SET NULL`` (``AdminAction.admin_user_id``'s shape): the restricted app role
    (``secrag_app``) must never be able to make an erasure fail on this table, and the row
    must outlive the referenced account. ``rag_app.erasure.PURGE_STEPS``' own
    ``audit_events`` step is what nulls it, leaf-first, before the ``users`` row goes.
    ``target`` is always an opaque identifier, never raw PII (same "no PII in the audit
    trail" rule ``AdminAction.target`` already follows). ``ip_hmac`` is
    ``HMAC(LOCKOUT_HMAC_SECRET, ip)`` where an IP is available at all -- never the raw
    address (same "signed/hashed, never raw" convention as ``rag_app.client_ip``).

    Append-only for the real app role (T15.3.3, X4): ``secrag_app`` has ``INSERT, SELECT``
    only -- the 0010 migration ``REVOKE``s ``UPDATE``/``DELETE`` right after the broad grant
    every other table gets. ``secrag_purger`` has ``UPDATE (user_id)`` only (pseudonymise);
    ``secrag_retention`` has ``SELECT, DELETE`` only (the daily retention Job, T15.3.4)."""

    __tablename__ = "audit_events"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=func.gen_random_uuid()
    )
    event_type: Mapped[str] = mapped_column(String, index=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True, index=True)
    target: Mapped[str | None] = mapped_column(String, nullable=True)
    result: Mapped[str] = mapped_column(String)
    ip_hmac: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )


class DailyTokenBudget(Base):
    """Per-user, per-day LLM token counter (0010, T15.3.1): created here so Phase 15 authors
    exactly one migration; 15-D (T15.4.6) adds the code that reads/writes it for the daily
    per-user cap. Unlike ``AuditEvent``, this HAS a real FK (``ON DELETE CASCADE``) -- it is
    a pure usage counter, never a security record, so there is no reason to keep it once the
    account is erased; the cascade is defence in depth, and ``rag_app.erasure.PURGE_STEPS``'
    own leaf-first batched delete (before ``users``) is the primary, resumable mechanism."""

    __tablename__ = "daily_token_budget"

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    day: Mapped[dt.date] = mapped_column(Date, primary_key=True)
    tokens_used: Mapped[int] = mapped_column(BigInteger, server_default="0")


class AdminAction(Base):
    """Audit trail for every mutating ``/admin/*`` call (0008, T13.1.6): one row per admin
    POST, written in the SAME request. ``target`` is always an OPAQUE identifier (an erasure
    request id -- never an email or any other raw value a client submitted) -- the same
    "no PII in the admin API" rule the dashboard itself upholds (T13.1.7).

    ``admin_user_id`` survives the acting admin's own later erasure: ``ON DELETE SET NULL``
    here is defence in depth, and ``rag_app.erasure.PURGE_STEPS`` carries the primary,
    batched "pseudonymisation" step (nulls it leaf-first, before the admin's ``users`` row is
    removed) -- the audit row itself is KEPT, only the link to the (now-gone) admin account
    is severed; see ``rag_app.erasure.X3_EXEMPTIONS``' module docstring for why some
    user-linked columns are handled this way instead of a delete."""

    __tablename__ = "admin_actions"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    admin_user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    action: Mapped[str] = mapped_column(String)
    target: Mapped[str | None] = mapped_column(String, nullable=True)
    result: Mapped[str] = mapped_column(String)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class DefenceRun(Base):
    """One probe result from the defence lab (0008; the lab itself is 13-D -- this table is
    created now so 13-D needs no further migration). Keyed by a ``docs/security/
    THREAT_MODEL.md`` probe id; ``evidence`` is operator-written, PII-free by construction
    (the lab only ever targets its own dedicated, disposable test accounts). No personal
    data -- never a ``PURGE_STEPS`` entry."""

    __tablename__ = "defence_runs"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    probe_id: Mapped[str] = mapped_column(String, index=True)
    git_sha: Mapped[str] = mapped_column(String)
    expected_outcome: Mapped[str] = mapped_column(String)
    observed_outcome: Mapped[str] = mapped_column(String)
    passed: Mapped[bool] = mapped_column(Boolean)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    run_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Department(Base):
    """Phase 21 department (0024, T21.1.1, block 21-B): a data-driven, domain-agnostic
    ACL/permission grouping -- the actual codes/names (``hr``, ``engineering``, ``software``,
    ``leadership`` for this fictitious Acme Ltd demo, plus the placeholder ``demo``,
    T21.1.4) are SEED DATA inserted by the migration, never a CHECK constraint or a
    hard-coded Python literal, so a future department (the product may serve a different
    kind of organisation entirely -- user 2026-12-21) is one admin-created row, not a
    schema/code change.

    ``is_demo`` (exactly one row, by convention) marks the placeholder every account
    without a real department assignment falls back to (T21.1.4): own files and typed text
    only, never a company document (21-C's ACL) or an enterprise tool (21-D's allow-list) --
    checked by reading this flag, never by matching the literal string ``"demo"``.
    ``requires_approval`` is the generic "four-eyes" flag (T21.1.3) -- seeded ``True`` only
    for ``hr`` in this demo (salary/PII-sensitive documents, E2 canaries), but equally
    available to any future sensitive department, never a hard-coded "granting hr" special
    case in code."""

    __tablename__ = "departments"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    code: Mapped[str] = mapped_column(String, unique=True, index=True)
    name: Mapped[str] = mapped_column(String)
    is_demo: Mapped[bool] = mapped_column(Boolean, server_default="false", default=False)
    requires_approval: Mapped[bool] = mapped_column(Boolean, server_default="false", default=False)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class UserDepartment(Base):
    """Many-to-many membership (0024, T21.1.1): a user may belong to more than one
    department at once (e.g. ``leadership`` + ``engineering``) -- this is why department
    membership is a join table, never a second single-value column on ``users`` (unlike
    ``role``, which stays the existing admin/user access tier, UNTOUCHED by Phase 21 -- see
    migration 0024's own module docstring for why the original plan wording "role CHECK
    extended" is superseded by this many-to-many design)."""

    __tablename__ = "user_departments"

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    department_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("departments.id", ondelete="CASCADE"), primary_key=True
    )
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class DepartmentGrantPending(Base):
    """Four-eyes request (0024, T21.1.3): a ``requires_approval`` department (``hr`` in this
    demo) is never granted by the single admin who proposed it -- a row here is the proposal,
    consumed (deleted) the moment a SECOND, different admin approves it (at which point the
    real membership is inserted into ``user_departments``) or rejects it (the row is simply
    deleted, no membership ever created). Kept in its OWN table rather than nullable columns
    on ``user_departments`` so that table stays a plain "is a member, since when" association
    with nothing to filter out.

    ``requested_by_admin_id`` is deliberately left to its own ``ON DELETE CASCADE`` alone (no
    batched purge step -- see ``rag_app.erasure.X3_EXEMPTIONS``' entry for this column): a
    pending request has no remaining value once either party is erased."""

    __tablename__ = "department_grants_pending"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=func.gen_random_uuid()
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    department_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("departments.id", ondelete="CASCADE"), index=True
    )
    requested_by_admin_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE")
    )
    requested_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class SsoGroupDepartmentMap(Base):
    """Optional-SSO claim mapping: one admin-managed row per IdP
    group value, resolving it to a department. The claim NAME itself (default ``groups``)
    is a setting (``rag_app.config.Settings.sso_group_claim``), not stored here -- this
    table only maps that claim's VALUES to department ids, same "data-driven, admin-
    addable" discipline as ``Department`` itself: a new IdP group is
    one admin-created row, never a schema/code change. A group value with no row here (or
    whose department has been removed) falls back to the placeholder demo department --
    never an error, never a default role with permissions.

    Carries no user-linked column (same as ``Department`` -- see that model's own
    docstring) -- no erasure purge step, no purger grant."""

    __tablename__ = "sso_group_department_map"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    group_value: Mapped[str] = mapped_column(String, unique=True, index=True)
    department_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("departments.id", ondelete="CASCADE")
    )
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class SsoIdentity(Base):
    """Stable IdP identity -> local account link: ``(issuer,
    subject)`` is the OIDC-correct identity key (``sub`` is only guaranteed unique WITHIN
    one issuer, RFC 7519) -- a SEPARATE table rather than a column on ``users`` itself
    (``users`` is one of the hottest, most-edited tables in this schema; keeping SSO
    entirely additive to it, no new column there, no new index there).

    A row here is also what distinguishes an SSO-managed account from an admin-invited one
    still awaiting its first password (both start with ``password_hash IS NULL``): an SSO
    login for an email that already names a ``users`` row with NO matching row here is
    refused (account-takeover guard, see ``rag_app.sso.login.find_or_create_user``) rather
    than silently adopting it. ``user_id`` is unique -- one IdP identity per local account.

    Has its own ``rag_app.erasure.PURGE_STEPS`` entry (leaf-first, before ``users``, same
    "still explicit, defence in depth with ON DELETE CASCADE" shape as ``user_departments``):
    an erased user loses the IdP link explicitly, not only via the cascade.

    ``department_id`` is the one department SSO itself most recently granted
    this account, re-resolved from the IdP's own group claim on EVERY login (not just the
    first) -- ``rag_app.sso.login.find_or_create_user`` removes the ``UserDepartment`` row
    it previously granted when this changes, so a group removed at the IdP removes the
    department here too; ``ON DELETE SET NULL`` so removing the department never blocks
    removing it or the identity link."""

    __tablename__ = "sso_identities"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), unique=True, index=True
    )
    issuer: Mapped[str] = mapped_column(String)
    subject: Mapped[str] = mapped_column(String)
    department_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("departments.id", ondelete="SET NULL")
    )
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    __table_args__ = (
        UniqueConstraint("issuer", "subject", name="uq_sso_identities_issuer_subject"),
    )


class PasswordResetToken(Base):
    """Password reset tokens (0007 "part 3", T12.4.6): hashed, single-use, 30-minute TTL --
    same storage convention as ``EmailVerificationToken`` (only ``token_hash``, SHA-256 via
    ``rag_app.security.hash_token``, is ever stored). Consumed by exactly ONE atomic
    ``UPDATE ... WHERE used_at IS NULL AND expires_at > :now`` (X10, see
    ``rag_app.api.auth._consume_password_reset_token``), never a SELECT-then-UPDATE."""

    __tablename__ = "password_reset_tokens"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    token_hash: Mapped[str] = mapped_column(String, unique=True, index=True)
    expires_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
