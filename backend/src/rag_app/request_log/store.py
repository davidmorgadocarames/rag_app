"""The persisted ``request_log`` table (T15.15.1, block 15-reqpanel-be): one row per request
an admin may want to see or act on through the live requests panel. See
``rag_app.db.models.RequestLog`` for the full schema rationale.

**"Never content" is structural, not a filter.** :func:`record_request` has no parameter a
caller could pass a prompt, an answer or a document chunk through -- there is nowhere for
request/response content to go even if a future call site tried. Every field it does accept
is metadata already treated as safe to log elsewhere in this codebase: ``kind``/``result``
are short labels (same shape as ``rag_app.audit``'s event types, but not a closed
vocabulary -- a future call site names its own request kind, no central enum to edit),
``user_id`` is the opaque id convention ``rag_app.audit.AuditEvent.user_id`` already uses
(no FK, nulled on erasure -- see ``rag_app.erasure.PURGE_STEPS``' ``request_log`` entry),
and ``ip_hmac`` is ``rag_app.audit.ip_hmac``'s own keyed digest, never a raw address.

**Filters** (:func:`list_requests`) are read-only and admin-only (``rag_app.api.
admin_requests``) -- ``kind``/``result``/``user_id``/``suspicious_only``/``since``/``until``,
newest first, paginated.

**Actions** (suspend user, block IP, switch off a feature) are deliberately NOT implemented
in this module: ``rag_app.api.admin_requests`` calls straight into ``rag_app.switches.
store`` (the merged 15-switches-be machinery) for all three, so a requests-panel action is
audited, step-up-gated and validated exactly like every other admin switch -- this module
never duplicates that logic, it only tells the caller WHICH user/IP a given log row names.

**Retention (DEC-106, 7 days).** :func:`retention_sweep` is the standalone CLI's own query
below (``python -m rag_app.request_log retain|loop``, run as ``secrag_retention``) -- same
batched, own-lock/statement-timeout shape as ``rag_app.audit.retention_sweep``.

**Wired via ``rag_app.audit``'s own daily job, not a new one.** At the time this module was
written, folding the sweep into
``rag_app.purger.py`` was ruled out because that file belonged to a concurrently-running
sibling block (the orchestration rules' "Concurrency": never edit another running block's
declared files) -- this module shipped its own CLI/role first, same shape as
``audit-retention-cronjob.yaml`` shipping suspended ahead of ``audit_events`` existing. Once
that concurrency window closed, the natural home turned out to be ``rag_app.audit``'s
existing daily job rather than a brand-new compose service/role/CronJob: ``request_log``'s
own grant (migration ``0021_request_log``) is to the exact same ``secrag_retention`` role
``rag_app.audit``'s own sweep already runs as, so ``rag_app.audit.main``'s ``retain``/``loop``
commands call this module's :func:`retention_sweep` right after their own, on the same
connection -- the local compose ``audit-retention`` service and the k8s
``audit-retention`` CronJob (``deploy/k8s/base/jobs/audit-retention-cronjob.yaml``) now
retain both tables with no new scheduling primitive. The CLI here (``retain``/``loop``)
stays, for a manual/ad-hoc run with its own ``--retention-days``/``--batch-size``.

**Wiring into real request paths (T15.15.3, block reqpanel-wire, DEC-129).**
:func:`record_request_safe` below is the failure-tolerant entry point every real request
path calls -- chat (``rag_app.assistant.core.record_chat_request``, used by
``rag_app.api.conversations.chat_stream``), login/MFA (``rag_app.api.auth.login``,
``rag_app.api.admin.mfa_step_up``, straight calls, no extra wrapper needed since both
already hold an open, soon-committed session). Its own short-lived session off a lazily
built, process-wide pooled engine (same "build once under a lock" shape as
``rag_app.api.conversations._stream_session_factory``) -- never a fresh engine per call,
which would cost a new connection on every single chat turn/login. A write failure here is
caught and logged (class name only), never re-raised: the request it describes must finish
exactly as it would have if this logging did not exist (DEC-129's own "a log write never
breaks or slows a request" rule; see ``test_request_log_wiring.py``).

**Fix round 1 (DA-reqpanel-wire-1): this pool is deliberately NOT the default pool.**
``make_engine()``'s SQLAlchemy defaults (``QueuePool(pool_size=5, max_overflow=10,
timeout=30.0)``) would let a login/MFA/chat request block for up to 30 s waiting for a
LOGGING connection before the (already-swallowed) ``TimeoutError`` fired -- exactly
backwards for a request that targets a brute-force/spray burst, the busiest moment for
this very pool. :func:`_log_session_factory` below builds its OWN small engine
(``_LOG_POOL_SIZE``/``_LOG_MAX_OVERFLOW``/``_LOG_POOL_TIMEOUT_SECONDS``) instead of calling
``make_engine()``, so exhaustion fails fast (around 1 s, not 30 s) and the drop is counted
by ``rag_app.metrics.REQUEST_LOG_WRITE_FAILED_TOTAL`` rather than only logged. Per-process
connection budget (reviewed together, not pool-by-pool -- see F97/status/failures.md and
this block's own ADR "Update" section for the full table): this adds at most
``_LOG_POOL_SIZE + _LOG_MAX_OVERFLOW`` connections on top of the pre-existing
``rag_app.api.deps``/``rag_app.api.conversations._stream_sessions``/
``rag_app.api.stream_v2._sessions`` pools, each still at the SQLAlchemy default as of this
block.

**Agent-tool calls -- documented hook, not wired (self-reported boundary).** No request
path actually executes an agent tool call yet anywhere in this tree (``agent_tools:`` today
is only an emergency-switch id PREFIX in ``rag_app.switches.store``/``admin_switches.py``,
gating a pipeline that does not exist -- X13 dormant). Per this row's own instructions, the
hook is this paragraph: once a real agent-tool-call pipeline exists, its call site should
call :func:`record_request_safe` with ``kind="agent_tool"`` (result = the tool outcome, no
content parameter here either -- same structural guarantee as every other kind), the same
way ``rag_app.assistant.core.record_chat_request`` does for chat today.
"""

from __future__ import annotations

import datetime as dt
import logging
import threading
import uuid
from dataclasses import dataclass
from types import ModuleType

from sqlalchemy import Engine, create_engine, delete, select, text
from sqlalchemy.orm import Session, sessionmaker

from rag_app.db.models import RequestLog

logger = logging.getLogger("rag_app.request_log.store")

# This module is now imported, at module level, by `rag_app.audit` (the slim jobs image's
# `audit-retention` CLI/CronJob) -- same reasoning and shape as
# `rag_app.erasure`/`rag_app.purger`'s own guard: the slim jobs image
# (`requirements-jobs.txt`) has no `prometheus_client` at all, so this import must degrade
# to a no-op rather than make the whole jobs image's retention job unimportable.
_metrics: ModuleType | None
try:
    from rag_app import metrics as _metrics
except ImportError:  # pragma: no cover - exercised by the jobs image, not this venv
    _metrics = None

# DEC-106 (2026-12-10 19:16): 7 days, configurable -- change this constant and nowhere else
# (same "module constant is the one source of truth" convention as rag_app.audit.
# AUDIT_RETENTION_DAYS / rag_app.lockout.LOCKOUT_RETENTION_DAYS).
REQUEST_LOG_RETENTION_DAYS = 7


@dataclass(frozen=True)
class RequestLogRecord:
    id: uuid.UUID
    created_at: dt.datetime
    user_id: uuid.UUID | None
    kind: str
    result: str
    latency_ms: int | None
    tokens: int | None
    suspicion_reason: str | None
    ip_hmac: str | None


def _to_record(row: RequestLog) -> RequestLogRecord:
    return RequestLogRecord(
        id=row.id,
        created_at=row.created_at,
        user_id=row.user_id,
        kind=row.kind,
        result=row.result,
        latency_ms=row.latency_ms,
        tokens=row.tokens,
        suspicion_reason=row.suspicion_reason,
        ip_hmac=row.ip_hmac,
    )


def record_request(
    session: Session,
    *,
    kind: str,
    result: str,
    user_id: uuid.UUID | str | None = None,
    latency_ms: int | None = None,
    tokens: int | None = None,
    suspicion_reason: str | None = None,
    ip_hmac: str | None = None,
) -> RequestLogRecord:
    """Adds the row (caller commits, same convention as ``rag_app.admin_audit.
    record_admin_action`` / ``rag_app.audit.record_event``). Metadata only -- see this
    module's own docstring for why there is no way to pass request/response content here."""
    if not kind:
        raise ValueError("kind must not be empty")
    if not result:
        raise ValueError("result must not be empty")
    row = RequestLog(
        user_id=uuid.UUID(str(user_id)) if user_id is not None else None,
        kind=kind,
        result=result,
        latency_ms=latency_ms,
        tokens=tokens,
        suspicion_reason=suspicion_reason,
        ip_hmac=ip_hmac,
    )
    session.add(row)
    session.flush()
    return _to_record(row)


# --- failure-tolerant wiring (T15.15.3) -----------------------------------------------------

# Lazily built once per process, under a lock -- same "build once, reuse the pool" shape as
# `rag_app.api.conversations._stream_session_factory` (never a fresh engine per call: a new
# engine/connection on every chat turn or login would be real, measurable overhead this
# row's own "latency budget unchanged" rule forbids).
#
# Fix round 1 (DA-reqpanel-wire-1): small and short-timeout ON PURPOSE -- see this module's
# own docstring "Fix round 1" section. 2 + 3 = 5 connections max, 1 s to wait for one.
_LOG_POOL_SIZE = 2
_LOG_MAX_OVERFLOW = 3
_LOG_POOL_TIMEOUT_SECONDS = 1.0

_log_sessions: sessionmaker[Session] | None = None
_log_sessions_lock = threading.Lock()


def _log_session_factory() -> sessionmaker[Session]:
    global _log_sessions
    factory = _log_sessions
    if factory is None:
        with _log_sessions_lock:
            factory = _log_sessions
            if factory is None:
                # NOT `make_engine()`: that one keeps SQLAlchemy's QueuePool defaults
                # (pool_size=5, max_overflow=10, timeout=30.0) -- fine for a session a
                # request NEEDS, wrong for a best-effort log write a request must never
                # wait 30 s on (see "Fix round 1" above). Same URL source
                # (`JobSettings.database_url`, no API secrets) as `make_engine()`.
                from rag_app.config import get_job_settings

                engine = create_engine(
                    get_job_settings().database_url,
                    future=True,
                    hide_parameters=True,
                    pool_size=_LOG_POOL_SIZE,
                    max_overflow=_LOG_MAX_OVERFLOW,
                    pool_timeout=_LOG_POOL_TIMEOUT_SECONDS,
                )
                factory = _log_sessions = sessionmaker(bind=engine, expire_on_commit=False)
    return factory


def record_request_safe(
    *,
    kind: str,
    result: str,
    user_id: uuid.UUID | str | None = None,
    latency_ms: int | None = None,
    tokens: int | None = None,
    suspicion_reason: str | None = None,
    ip_hmac: str | None = None,
) -> None:
    """The failure-tolerant call every real request path uses (T15.15.3): never raises and
    never leaves a transaction open on the caller's own session -- its own session, from the
    lazily built factory above. A write failure (DB down, pool exhausted -- see "Fix round 1"
    above) is counted (:data:`rag_app.metrics.REQUEST_LOG_WRITE_FAILED_TOTAL`) and logged (by
    exception class name only, same "never log raw exception text" convention as
    ``rag_app.api.conversations``'s own error handling), never re-raised: the request this
    row would have described must finish exactly as it would have without this call."""
    try:
        with _log_session_factory()() as session:
            record_request(
                session,
                kind=kind,
                result=result,
                user_id=user_id,
                latency_ms=latency_ms,
                tokens=tokens,
                suspicion_reason=suspicion_reason,
                ip_hmac=ip_hmac,
            )
            session.commit()
    except Exception as exc:  # noqa: BLE001 - best-effort, see docstring
        if _metrics is not None:  # no-op in the slim jobs image (no prometheus_client)
            _metrics.REQUEST_LOG_WRITE_FAILED_TOTAL.inc()
        logger.warning("request_log row not written (kind=%s): %s", kind, type(exc).__name__)


def get_request(session: Session, request_id: uuid.UUID | str) -> RequestLogRecord | None:
    row = session.get(RequestLog, uuid.UUID(str(request_id)))
    return _to_record(row) if row is not None else None


def list_requests(
    session: Session,
    *,
    kind: str | None = None,
    result: str | None = None,
    user_id: uuid.UUID | str | None = None,
    suspicious_only: bool = False,
    since: dt.datetime | None = None,
    until: dt.datetime | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[RequestLogRecord]:
    """Newest first, paginated. ``suspicious_only`` filters to rows with a non-null
    ``suspicion_reason`` -- the panel's own "show me what looked wrong" toggle."""
    stmt = select(RequestLog).order_by(RequestLog.created_at.desc())
    if kind is not None:
        stmt = stmt.where(RequestLog.kind == kind)
    if result is not None:
        stmt = stmt.where(RequestLog.result == result)
    if user_id is not None:
        stmt = stmt.where(RequestLog.user_id == uuid.UUID(str(user_id)))
    if suspicious_only:
        stmt = stmt.where(RequestLog.suspicion_reason.is_not(None))
    if since is not None:
        stmt = stmt.where(RequestLog.created_at >= since)
    if until is not None:
        stmt = stmt.where(RequestLog.created_at <= until)
    stmt = stmt.limit(limit).offset(offset)
    return [_to_record(row) for row in session.scalars(stmt)]


def delete_request_for_test(session: Session, request_id: uuid.UUID) -> None:
    """Test-only helper (no production call site): removes one row outright. Production
    deletion of a ``request_log`` row only ever happens through :func:`retention_sweep`
    (age-based) -- never a per-row admin delete, same "no UPDATE/DELETE for secrag_app"
    discipline as ``audit_events``."""
    session.execute(delete(RequestLog).where(RequestLog.id == request_id))


# --- retention (age-based, no X3 purge step: this is NOT a per-user batch) -----------------

# No `FOR UPDATE SKIP LOCKED` here -- same reasoning as
# `rag_app.audit`'s own `_RETENTION_SQL`: `secrag_retention` only has SELECT + DELETE
# (migration 0021), and Postgres requires the UPDATE privilege for the row-lock a `SELECT
# ... FOR UPDATE` takes, not just SELECT. The lock bought nothing real anyway -- this sweep
# runs in the SAME scheduled, non-concurrent job as the audit_events one above
# (`concurrencyPolicy: Forbid` on the k8s CronJob; one compose instance); a manual overlap
# is still possible but harmless, same reasoning as `rag_app.audit`'s own comment -- the
# `DELETE` statement below locks exactly the rows it removes regardless, so an overlapping
# run just waits and deletes fewer rows (already gone), never errors or double-deletes.
_RETENTION_SQL = """
    WITH victim AS (
        SELECT id FROM request_log WHERE created_at < now() - make_interval(days => :days)
         LIMIT :n)
    DELETE FROM request_log WHERE id IN (SELECT id FROM victim)
"""


def retention_sweep(
    engine: Engine, *, retention_days: int = REQUEST_LOG_RETENTION_DAYS, batch_size: int = 1000
) -> int:
    """Age-based retention sweep (``secrag_retention``): deletes ``request_log`` rows older
    than ``retention_days`` -- same batched, short-transaction shape as ``rag_app.audit.
    retention_sweep``/``rag_app.lockout.purge_expired_lockouts``. Returns the number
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


# --- CLI (the scheduled run is rag_app.audit's own daily job calling retention_sweep above
# directly -- this CLI is for a manual/ad-hoc run; see this module's own docstring) ----------


def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys
    import time

    from rag_app.db.session import make_engine

    parser = argparse.ArgumentParser(prog="python -m rag_app.request_log")
    sub = parser.add_subparsers(dest="cmd", required=True)
    retain = sub.add_parser("retain", help="one retention sweep over request_log")
    retain.add_argument("--retention-days", type=int, default=REQUEST_LOG_RETENTION_DAYS)
    retain.add_argument("--batch-size", type=int, default=1000)
    loop = sub.add_parser("loop", help="run the retention sweep every --interval seconds")
    loop.add_argument("--interval", type=int, default=86400)
    loop.add_argument("--retention-days", type=int, default=REQUEST_LOG_RETENTION_DAYS)
    loop.add_argument("--batch-size", type=int, default=1000)
    args = parser.parse_args(argv)

    engine = make_engine()
    try:
        if args.cmd == "retain":
            deleted = retention_sweep(
                engine, retention_days=args.retention_days, batch_size=args.batch_size
            )
            print(
                f"request_log retention: {deleted} row(s) deleted (older than"
                f" {args.retention_days} d)"
            )
            return 0
        while True:  # loop: the local compose runner, once wired
            deleted = retention_sweep(
                engine, retention_days=args.retention_days, batch_size=args.batch_size
            )
            print(
                f"request_log retention: {deleted} row(s) deleted (older than"
                f" {args.retention_days} d)"
            )
            sys.stdout.flush()
            time.sleep(max(1, args.interval))
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
