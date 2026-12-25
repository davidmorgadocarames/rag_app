"""Admin-assisted lost-MFA-factor reset (ASVS V6.4.4): the state
machine behind the HTTP routes in ``rag_app.api.admin`` and the break-glass CLI in
``rag_app.admin``. Kept in its own module -- never imported into either of those two --
because the PURGER's hourly executor (``execute_due_requests`` below, called from
``rag_app.purger.Purger.run``) must stay importable with no ``fastapi`` anywhere on its
import chain (the slim Jobs image has no FastAPI installed; see ``rag_app.purger``'s own
module docstring).

**State machine** (``MfaResetRequest.status``, never implicit from which columns are NULL):

- ``awaiting_approval``: a reset requested against an ADMIN target -- a second, different
  admin must approve it before anything else happens (``executes_at`` is still ``None``).
- ``waiting``: the wait timer (``Settings.mfa_reset_wait_seconds``) is running -- set
  immediately at request time for a non-admin target, or at approval time for an admin one.
- ``executed``: MFA cleared, every session revoked, the account notified, forced re-enrolment
  in effect at the next login (``rag_app.api.auth``'s own "no enabled UserMfa record" gate).
- ``cancelled``: cancelled, refused or expired before it ran -- the row is KEPT (its own
  short audit trail of what was requested and why it never completed), never deleted.

**Two notices, not one (DA review fix).** The account owner is e-mailed TWICE:
:func:`_notify_waiting_started` fires the MOMENT the row first becomes ``waiting`` -- a real
WARNING, naming who requested it and when it will execute, before anything irreversible has
happened -- and :func:`_notify_executed_best_effort` fires the post-execution RECEIPT. Any
admin may stop it in between with :func:`cancel_request`.

**No self-request, no self-approval (open question 1, resolved: disallow self-request
outright).** An admin who lost their own MFA factor has the break-glass CLI (if they are the
last remaining admin) or asks ANY OTHER admin to request it for them -- allowing self-request
only to then require someone else's approval would add a confusing extra state with no real
benefit, and removes a plausible social-engineering angle (an attacker with an admin's
password but not their MFA factor requesting a reset against that same admin).

**Last remaining admin: refuse, point at break-glass.** Checked at REQUEST time,
at APPROVE time and again at EXECUTE time (status can change between any two of those steps)
-- re-using the exact row-lock-then-count pattern ``rag_app.api.admin.admin_erase_user``'s own
last-admin guard already established (lock every live admin row before counting, so two
concurrent callers serialise on the lock instead of both reading "more than one left").

**Abandoned-request TTL.** An ADMIN-target request that sits ``awaiting_approval`` for more
than :data:`ABANDONED_APPROVAL_TTL` can no longer be approved -- it is marked ``cancelled``
instead. This is a SEPARATE figure from the (much shorter) execution wait: it bounds how long
a request may sit un-acted-on, not how long an approved reset waits before it runs.
"""

from __future__ import annotations

import datetime as dt
import logging
import uuid

from sqlalchemy import Engine, delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from rag_app import audit
from rag_app.admin_audit import record_admin_action
from rag_app.config import get_settings
from rag_app.crypto import wrap_key
from rag_app.db.models import MfaRecoveryCode, MfaResetRequest, User, UserMfa, UserSession
from rag_app.mfa import generate_totp_secret

logger = logging.getLogger("rag_app.mfa_reset")

STATUS_AWAITING_APPROVAL = "awaiting_approval"
STATUS_WAITING = "waiting"
STATUS_EXECUTED = "executed"
STATUS_CANCELLED = "cancelled"
OPEN_STATUSES = (STATUS_AWAITING_APPROVAL, STATUS_WAITING)

# A dead-request bound, deliberately separate from (and much longer than) the execution
# wait -- see the module docstring's "Abandoned-request TTL" section.
ABANDONED_APPROVAL_TTL = dt.timedelta(hours=24)


class MfaResetError(RuntimeError):
    """Base class for every refusal below -- ``rag_app.api.admin`` maps each subclass to its
    own HTTP status; ``rag_app.admin``'s break-glass CLI prints its message to stderr."""


class SelfActionNotAllowed(MfaResetError):
    """A self-request or a self-approval (directly, or the requesting admin approving their
    own request under a different session) -- always refused, never just hidden in the UI."""


class LastRemainingAdmin(MfaResetError):
    """The target is the ONLY live admin left -- the normal (HTTP) flow is refused entirely;
    only the local, offline break-glass CLI (``rag_app.admin``) may reset this account."""


class OpenRequestExists(MfaResetError):
    """The target already has an open (``awaiting_approval``/``waiting``) request."""


class RequestNotFound(MfaResetError):
    """No such request id (or the target account no longer exists)."""


class RequestNotPending(MfaResetError):
    """The request is not ``awaiting_approval`` any more (already approved/cancelled)."""


class RequestExpired(MfaResetError):
    """An ``awaiting_approval`` request past :data:`ABANDONED_APPROVAL_TTL` -- marked
    ``cancelled`` as a side effect of raising this."""


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def _live_admin_ids_locked(session: Session) -> list[uuid.UUID]:
    """Row-locks every live (non-erased) admin account -- same shape as
    ``rag_app.api.admin.admin_erase_user``'s own last-admin guard: two concurrent callers
    serialise on this lock instead of both reading "more than one left" and leaving none."""
    return list(
        session.scalars(
            select(User.id).where(User.role == "admin", User.deleted_at.is_(None)).with_for_update()
        ).all()
    )


def is_last_remaining_admin(session: Session, target: User) -> bool:
    """``False`` immediately for a non-admin target (no lock taken -- nothing to serialise
    on). For an admin target: locks every live admin row and reports whether ``target`` is
    the only one left."""
    if target.role != "admin":
        return False
    return len(_live_admin_ids_locked(session)) <= 1


def create_request(
    session: Session, *, requesting_admin: User, target: User, now: dt.datetime | None = None
) -> MfaResetRequest:
    """Caller commits. Raises :class:`SelfActionNotAllowed`, :class:`LastRemainingAdmin` or
    :class:`OpenRequestExists` -- ``rag_app.api.admin`` maps each to its own HTTP status."""
    moment = now if now is not None else _utc_now()
    # Checked BEFORE self-request: the only way this HTTP route can even be
    # reached with ``target`` as the system's sole admin is a self-request (any OTHER
    # admin existing as the requester already pushes the live-admin count above one) --
    # leading with the more specific, operationally useful break-glass message rather than
    # the generic "ask another admin" one, which would be actively misleading here (there
    # is no other admin to ask).
    if is_last_remaining_admin(session, target):
        raise LastRemainingAdmin(
            "the target is the only remaining admin account -- use the break-glass CLI"
            " (python -m rag_app.admin mfa-reset)"
        )
    if requesting_admin.id == target.id:
        raise SelfActionNotAllowed("an admin may not request a reset of their own MFA")
    # The sequential-case guard (DA review: not sufficient alone -- two genuinely concurrent
    # transactions could both pass this SELECT before either commits). The real guard is the
    # partial unique index `ux_mfa_reset_requests_target_open` (0026); the IntegrityError it
    # raises on a genuine race is caught and mapped to the SAME OpenRequestExists below.
    existing = session.scalar(
        select(MfaResetRequest).where(
            MfaResetRequest.target_user_id == target.id,
            MfaResetRequest.status.in_(OPEN_STATUSES),
        )
    )
    if existing is not None:
        raise OpenRequestExists("a reset request for this account is already open")
    wait_seconds = get_settings().mfa_reset_wait_seconds
    if target.role == "admin":
        status, executes_at = STATUS_AWAITING_APPROVAL, None
    else:
        status, executes_at = STATUS_WAITING, moment + dt.timedelta(seconds=wait_seconds)
    row = MfaResetRequest(
        target_user_id=target.id,
        requesting_admin_id=requesting_admin.id,
        status=status,
        requested_at=moment,
        executes_at=executes_at,
    )
    session.add(row)
    try:
        session.flush()
    except IntegrityError as exc:
        session.rollback()
        raise OpenRequestExists("a reset request for this account is already open") from exc
    record_admin_action(
        session, requesting_admin.id, "mfa_reset_request", target=str(target.id), result=status
    )
    if status == STATUS_WAITING:
        _notify_waiting_started(target, requesting_admin, row)
    return row


def approve_request(
    session: Session,
    *,
    approving_admin: User,
    request_id: uuid.UUID,
    now: dt.datetime | None = None,
) -> MfaResetRequest:
    """A SECOND, different admin approves an ``awaiting_approval`` request, starting the
    wait timer. Caller commits. Raises :class:`RequestNotFound`, :class:`RequestExpired`,
    :class:`RequestNotPending`, :class:`SelfActionNotAllowed` or :class:`LastRemainingAdmin`.

    Row-locked (``with_for_update``) before the status check -- the SAME double-approval-race
    guard ``rag_app.api.admin.admin_approve_department`` already uses: a second, concurrent
    approve call blocks on this lock, then re-reads the row the first call already committed
    (``status`` is no longer ``awaiting_approval``), so exactly one approval ever wins."""
    moment = now if now is not None else _utc_now()
    row = session.scalar(
        select(MfaResetRequest).where(MfaResetRequest.id == request_id).with_for_update()
    )
    if row is None:
        raise RequestNotFound("no such reset request")
    expired = moment - row.requested_at >= ABANDONED_APPROVAL_TTL
    if row.status == STATUS_AWAITING_APPROVAL and expired:
        row.status = STATUS_CANCELLED
        raise RequestExpired("this request is too old to approve -- ask for a new one")
    if row.status != STATUS_AWAITING_APPROVAL:
        raise RequestNotPending("this request is no longer awaiting approval")
    if approving_admin.id in (row.requesting_admin_id, row.target_user_id):
        raise SelfActionNotAllowed("a second, different admin must approve this request")
    target = session.get(User, row.target_user_id)
    if target is None or is_last_remaining_admin(session, target):
        raise LastRemainingAdmin(
            "the target is now the only remaining admin account -- use the break-glass CLI"
        )
    wait_seconds = get_settings().mfa_reset_wait_seconds
    row.approving_admin_id = approving_admin.id
    row.approved_at = moment
    row.status = STATUS_WAITING
    row.executes_at = moment + dt.timedelta(seconds=wait_seconds)
    record_admin_action(
        session,
        approving_admin.id,
        "mfa_reset_approve",
        target=str(row.target_user_id),
        result="approved",
    )
    requester = session.get(User, row.requesting_admin_id) if row.requesting_admin_id else None
    _notify_waiting_started(target, requester, row)
    return row


def cancel_request(session: Session, *, admin: User, request_id: uuid.UUID) -> MfaResetRequest:
    """DA review fix: stops an OPEN (``awaiting_approval``/``waiting``) request -- a
    cancelled request can never execute (:func:`execute_due_requests` only ever selects
    ``waiting`` rows, so once this commits the row drops out of its own query on the very
    next run). Row-locked (``with_for_update``) before the status check -- the SAME guard
    :func:`approve_request` uses: a concurrent cancel racing the executor's own row lock on
    the SAME row blocks until whichever side gets there first commits, then re-reads the
    row's committed state (an already-``executed`` row raises :class:`RequestNotPending`,
    never silently "succeeds" against a reset that already ran).

    Any admin may cancel -- including the ORIGINAL requester, the approving admin, or the
    TARGET account's own admin: unlike approve, there is no "must be a different admin"
    rule here, since stopping a reset is never the sensitive half of this workflow, only
    letting one run is. Caller commits. Raises :class:`RequestNotFound`/
    :class:`RequestNotPending`."""
    row = session.scalar(
        select(MfaResetRequest).where(MfaResetRequest.id == request_id).with_for_update()
    )
    if row is None:
        raise RequestNotFound("no such reset request")
    if row.status not in OPEN_STATUSES:
        raise RequestNotPending("this request is no longer open")
    row.status = STATUS_CANCELLED
    record_admin_action(
        session, admin.id, "mfa_reset_cancel", target=str(row.target_user_id), result="cancelled"
    )
    return row


def _clear_mfa(session: Session, user_id: uuid.UUID) -> bool:
    """Clears an ENABLED ``UserMfa`` row (forces re-enrolment at next login) and every
    recovery code; a no-op (returns ``False``) when there is nothing enabled to clear --
    this is the idempotency check :func:`break_glass_reset` relies on. Row-locked so two
    concurrent callers against the SAME target never both see ``enabled`` and both act.
    Caller commits."""
    record = session.scalar(select(UserMfa).where(UserMfa.user_id == user_id).with_for_update())
    if record is None or not record.enabled:
        return False
    # A fresh secret destroys the OLD one outright (the brief's own "clears UserMfa.enabled/
    # the secret" wording) -- not just flipping `enabled`, which would leave the old secret
    # readable (defence in depth: every route already refuses to use it while disabled, but
    # this removes it from existence rather than relying on that alone).
    record.secret_encrypted = wrap_key(generate_totp_secret().encode())
    record.enabled = False
    record.confirmed_at = None
    record.last_totp_step = None
    session.query(MfaRecoveryCode).filter(MfaRecoveryCode.user_id == user_id).delete()
    return True


def _revoke_all_sessions(session: Session, user_id: uuid.UUID, *, result: str) -> None:
    """Same DELETE as ``rag_app.sessions.revoke_all``, but writes ONE
    ``EVENT_SESSION_REVOKED`` audit row with THIS caller's own ``result`` (``"mfa_reset"`` /
    ``"mfa_reset_break_glass"``) instead of ``revoke_all``'s fixed ``"all"`` -- calling
    ``revoke_all`` here would write a SECOND, redundant audit row for the same event."""
    session.execute(delete(UserSession).where(UserSession.user_id == user_id))
    audit.record_event(session, audit.EVENT_SESSION_REVOKED, user_id=user_id, result=result)


def _notify_executed_best_effort(email: str) -> None:
    """Best-effort RECEIPT, sent once the reset has actually executed -- to the ACCOUNT's own
    address (never the acting admin's). Same fire-and-forget discipline every other
    transactional e-mail in this codebase already has (``rag_app.emailer._send`` never
    raises on a transport error); the import is deferred so a caller that never reaches this
    point never pulls in ``rag_app.emailer`` -> ``rag_app.metrics`` -> ``prometheus_client``,
    which the slim Jobs image this executor also runs in does not install (same reasoning as
    ``rag_app.mfa.record_mfa_failure``'s own deferred import)."""
    try:
        from rag_app.emailer import send_mfa_reset_notice_email

        send_mfa_reset_notice_email(email)
    except Exception:  # noqa: BLE001 - a notice failure must never undo an already-committed reset
        logger.warning("mfa reset: notice e-mail not sent (%s)", "see server logs for SMTP state")


def _notify_waiting_started(
    target: User, requesting_admin: User | None, row: MfaResetRequest
) -> None:
    """DA review fix: a genuine WARNING, sent the moment ``row`` first becomes ``waiting``
    (end of :func:`create_request` for a non-admin target, end of :func:`approve_request`
    for an admin one) -- not only the post-execution receipt below. This is what makes the
    documented "the owner has time to react before it executes" rationale for the wait
    actually true: without it, the FIRST the account owner ever hears about the reset was
    the receipt, sent after MFA was already cleared and every session already killed. Names
    who requested it and when it will execute, and says how to stop it (ask an administrator
    to cancel it, :func:`cancel_request`) -- best-effort, same deferred-import/fire-and-
    forget discipline as :func:`_notify_executed_best_effort`; a failure here never blocks
    or undoes the already-committed request/approval."""
    if not target.email or row.executes_at is None:
        return
    try:
        from rag_app.emailer import send_mfa_reset_scheduled_email

        send_mfa_reset_scheduled_email(
            target.email,
            requested_by_email=(requesting_admin.email if requesting_admin else None)
            or "an administrator",
            executes_at=row.executes_at,
        )
    except Exception:  # noqa: BLE001 - a notice failure must never undo an already-committed step
        logger.warning(
            "mfa reset: scheduled e-mail not sent (%s)", "see server logs for SMTP state"
        )


def execute_due_requests(
    session: Session, *, now: dt.datetime | None = None, limit: int = 100
) -> int:
    """Called by ``rag_app.purger.Purger.run`` on its usual hourly cadence (same "ride the
    existing sweep" shape as the other maintenance sweeps already running right next to it
    there) -- never a new Azure Job. Processes up to ``limit`` DUE (``waiting`` and
    ``executes_at <= now``) requests, each in its OWN short transaction (``FOR UPDATE SKIP
    LOCKED``, same batching discipline as ``rag_app.erasure.PURGE_STEPS``): clearing MFA,
    revoking EVERY session (queried live, at execute time -- a session created during the
    wait is still caught) and marking the request ``executed`` all commit TOGETHER, so a
    crash between them can never leave MFA cleared with the old sessions still live. Returns
    the number actually executed.

    Re-checks last-admin status at execute time too: if the target became
    the last remaining admin since it was approved, this row is left ``waiting`` (never
    marked ``cancelled`` -- the condition may resolve later) and simply skipped; the next
    run retries it. ``deferred_ids`` excludes an already-skipped-this-call row from being
    picked again within THIS SAME call (its ``executes_at``/``status`` are unchanged, so it
    would otherwise still match on the very next iteration) -- without it, one genuinely
    stuck row would consume the whole ``limit`` budget on itself instead of letting any
    OTHER due row in the same call get a turn."""
    moment = now if now is not None else _utc_now()
    executed = 0
    deferred_ids: set[uuid.UUID] = set()
    for _ in range(limit):
        query = select(MfaResetRequest).where(
            MfaResetRequest.status == STATUS_WAITING, MfaResetRequest.executes_at <= moment
        )
        if deferred_ids:
            query = query.where(MfaResetRequest.id.notin_(deferred_ids))
        row = session.scalar(
            query.order_by(MfaResetRequest.executes_at.asc())
            .limit(1)
            .with_for_update(skip_locked=True)
        )
        if row is None:
            break
        target = session.get(User, row.target_user_id)
        if target is None or target.deleted_at is not None:
            # The target's own erasure already cascades this row away (0026) -- defensive
            # only, for a target erased in the same instant this query ran.
            row.status = STATUS_CANCELLED
            session.commit()
            continue
        if is_last_remaining_admin(session, target):
            logger.warning("mfa reset: execution deferred, target is now the last remaining admin")
            deferred_ids.add(row.id)
            session.commit()  # releases the row lock; status/executes_at both unchanged
            continue
        _clear_mfa(session, target.id)
        _revoke_all_sessions(session, target.id, result="mfa_reset")
        row.status = STATUS_EXECUTED
        row.executed_at = moment
        session.commit()
        if target.email:
            _notify_executed_best_effort(target.email)
        executed += 1
    return executed


def run_mfa_reset_cycle(engine: Engine, *, now: dt.datetime | None = None) -> int:
    """Thin ``Engine`` wrapper (same shape as ``rag_app.accounts.inactivity.
    run_inactivity_cycle``) -- opens the one ``Session`` :func:`execute_due_requests` commits
    through row by row. This is what ``rag_app.purger.Purger.run`` actually calls."""
    with Session(engine) as session:
        return execute_due_requests(session, now=now)


def break_glass_reset(session: Session, *, target: User) -> bool:
    """The local-only, never-over-HTTP CLI path (``rag_app.admin``) for the one
    case the normal flow refuses outright: the target is the last remaining admin. There is
    no "acting admin" to record here -- whoever ran this already had direct database/
    filesystem access -- but the SAME effect as the normal flow still applies: sessions
    revoked, an audit row, the account notified.

    Idempotent: ``False`` (no-op, nothing sent) when MFA was already disabled -- running this
    command twice against the same target (e.g. two terminals) never double-sends the
    notice or double-writes the audit row, see :func:`_clear_mfa`'s own row lock."""
    if not _clear_mfa(session, target.id):
        return False
    _revoke_all_sessions(session, target.id, result="mfa_reset_break_glass")
    session.commit()
    if target.email:
        _notify_executed_best_effort(target.email)
    return True
