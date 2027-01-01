"""``/admin/requests`` (T15.15.1, block 15-reqpanel-be): the live requests panel's metadata-
only request log -- filters (``GET``) and three actions (``POST``) that all call straight
into the merged 15-switches-be machinery (``rag_app.switches.store``) for the actual state
change, audited and step-up gated exactly like ``rag_app.api.admin_switches`` -- this module
never reimplements that logic.

Registered through ``rag_app.api.registry`` from ``rag_app.api.features.reqpanel`` (a
one-line import-for-side-effect shim), the SAME "a new feature is a new file" contract every
other feature router uses (T15.10.1).

Every route follows the exact same shape ``rag_app.api.admin_switches`` already established:
``require_permission_and_mfa`` (``GET`` -> ``admin:read``, the action route -> ``admin:users``
+ step-up), ``require_csrf`` on the one mutating route, ``rate_limit_account``, and
``record_admin_action`` (+ the generic security audit log, in the SAME transaction/commit)
for the action -- ``target`` is the request_log row's own opaque id, never a raw user id,
IP or e-mail.

**Content-free by construction, not a filter.** ``GET /admin/requests`` returns exactly the
columns ``rag_app.db.models.RequestLog`` has -- there is no content field to accidentally
serialise, and ``rag_app.request_log.store.record_request`` (the table's only writer) has no
parameter a caller could put request/response content through either.

**Actions boundary (self-reported, same shape as 15-switches-be's own chat/general gap):**
"suspend user" and "switch off a feature" have a real, immediate effect today (they reuse the
ALREADY-enforced ``accounts:suspend_user:*``/``rollout:*`` switches, calling straight into
``rag_app.switches.store`` without changing that module at all -- it is owned by the
concurrently-running block ``15-switches-wire`` at the time this block was written,
the orchestration rules' "Concurrency": never edit another running block's declared files). "block
IP" sets an ``accounts:block_ip:<ip_hmac>`` switch through the SAME ``set_switch`` call.

**DEBT-104 (block ``block-ip-enforce``): now enforced for real.** The switch id is built by
``rag_app.switches.store.accounts_block_ip_id`` (moved there once that module was free to
edit -- see its own docstring), the request-path enforcement lives in a global middleware
(``rag_app.api.app``, runs before auth/rate limiting/handlers on every route), and
``rag_app.api.deps.refresh_block_ip_cache`` is called with this route's own session right
after the commit below so the block takes effect on the very next request."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy.exc import OperationalError

from rag_app.admin_audit import record_admin_action
from rag_app.api import registry as feature_registry
from rag_app.api.auth import CurrentUserDep
from rag_app.api.deps import (
    SessionDep,
    current_client_ip_hmac,
    rate_limit_account,
    refresh_block_ip_cache,
)
from rag_app.api.schemas import StrictModel
from rag_app.authz import require_permission_and_mfa
from rag_app.csrf import require_csrf
from rag_app.erasure import ERASURE_RETRY_AFTER_SECONDS, ERASURE_RETRYABLE_SQLSTATES
from rag_app.request_log import store as request_log_store
from rag_app.rollout import RolloutValidationError
from rag_app.switches import store as switch_store
from rag_app.switches.store import LastActiveAdminError, SwitchValidationError

router = APIRouter()

# Mirrors rag_app.api.admin.AUDIT_EVENTS_LIMIT's own cap -- a GET with no bound a client
# controls would let ?limit=1000000 force a huge, unbounded query.
MAX_LIST_LIMIT = 200
DEFAULT_LIST_LIMIT = 50


class RequestLogOut(BaseModel):
    id: uuid.UUID
    created_at: dt.datetime
    user_id: uuid.UUID | None
    kind: str
    result: str
    latency_ms: int | None
    tokens: int | None
    suspicion_reason: str | None
    ip_hmac: str | None


class RequestLogListResponse(BaseModel):
    requests: list[RequestLogOut]
    limit: int
    offset: int


def _out(record: request_log_store.RequestLogRecord) -> RequestLogOut:
    return RequestLogOut(
        id=record.id,
        created_at=record.created_at,
        user_id=record.user_id,
        kind=record.kind,
        result=record.result,
        latency_ms=record.latency_ms,
        tokens=record.tokens,
        suspicion_reason=record.suspicion_reason,
        ip_hmac=record.ip_hmac,
    )


@router.get(
    "/admin/requests",
    response_model=RequestLogListResponse,
    tags=["admin"],
    dependencies=[
        Depends(require_permission_and_mfa("admin:read", route=("GET", "/admin/requests"))),
        Depends(rate_limit_account("admin_requests_list")),
    ],
)
def admin_requests_list(
    session: SessionDep,
    kind: str | None = None,
    result: str | None = None,
    user_id: uuid.UUID | None = None,
    suspicious_only: bool = False,
    since: dt.datetime | None = None,
    until: dt.datetime | None = None,
    limit: int = DEFAULT_LIST_LIMIT,
    offset: int = 0,
) -> RequestLogListResponse:
    """Newest first, paginated -- see ``rag_app.request_log.store.list_requests`` for the
    filter semantics (``suspicious_only`` = only rows with a ``suspicion_reason`` set)."""
    limit = max(1, min(limit, MAX_LIST_LIMIT))
    offset = max(0, offset)
    records = request_log_store.list_requests(
        session,
        kind=kind,
        result=result,
        user_id=user_id,
        suspicious_only=suspicious_only,
        since=since,
        until=until,
        limit=limit,
        offset=offset,
    )
    return RequestLogListResponse(requests=[_out(r) for r in records], limit=limit, offset=offset)


class RequestActionRequest(StrictModel):
    action: Literal["suspend_user", "block_ip", "switch_off_feature"]
    feature_id: str | None = None
    reason: str | None = None
    expires_at: dt.datetime | None = None


class RequestActionResponse(BaseModel):
    detail: str
    switch_id: str


@router.post(
    "/admin/requests/{request_id}/actions",
    response_model=RequestActionResponse,
    tags=["admin"],
    dependencies=[
        Depends(require_csrf),
        Depends(
            require_permission_and_mfa(
                "admin:users",
                route=("POST", "/admin/requests/{request_id}/actions"),
                matrix=False,
            )
        ),
        Depends(rate_limit_account("admin_requests_action")),
    ],
)
def admin_requests_action(
    request_id: uuid.UUID,
    body: RequestActionRequest,
    admin: CurrentUserDep,
    session: SessionDep,
    request: Request,
) -> RequestActionResponse:
    """Looks up the log row for the user id/IP it names, then calls straight into
    ``rag_app.switches.store`` for the actual write -- validated FIRST (never writes a row
    that fails, same discipline as ``rag_app.api.admin_switches.admin_switches_set``), then
    audited in the SAME transaction as the write. ``set_switch`` itself refuses
    (``LastActiveAdminError``, mapped to 409 below) to suspend the only remaining active
    admin; ``block_ip`` is refused (409) when it would block the ACTING admin's own current
    IP, which would lock them out with no in-API recovery (security review 2026-12-22 M2)."""
    row = request_log_store.get_request(session, request_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such request log row")

    percentage: int | None = None
    groups: list[str] | None = None
    if body.action == "suspend_user":
        if row.user_id is None:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "this request has no user to suspend")
        switch_id = switch_store.accounts_suspend_user_id(row.user_id)
        category, mode = "accounts", "on"
    elif body.action == "block_ip":
        if row.ip_hmac is None:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "this request has no IP to block")
        if row.ip_hmac == current_client_ip_hmac(request):
            raise HTTPException(
                status.HTTP_409_CONFLICT, "cannot block the IP address you are acting from"
            )
        switch_id = switch_store.accounts_block_ip_id(row.ip_hmac)
        category, mode = "accounts", "on"
    else:  # "switch_off_feature"
        if not body.feature_id:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST, "feature_id is required to switch off a feature"
            )
        switch_id = switch_store.rollout_id(body.feature_id)
        category, mode = "rollout", "off"

    try:
        switch_store.set_switch(
            session,
            switch_id=switch_id,
            category=category,
            mode=mode,
            admin_user_id=admin.id,
            reason=body.reason,
            expires_at=body.expires_at,
            percentage=percentage,
            groups=groups,
        )
    except LastActiveAdminError as exc:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except (SwitchValidationError, RolloutValidationError) as exc:
        session.rollback()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    except OperationalError as exc:
        # The last-admin guard's FOR UPDATE hit its lock/statement timeout: nothing was
        # written -- the DEC-035 retryable 503, not a 500 (DA-sec-last-admin-3).
        session.rollback()
        if getattr(exc.orig, "sqlstate", None) in ERASURE_RETRYABLE_SQLSTATES:
            raise HTTPException(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "The account is busy right now; nothing was changed. Please try again.",
                headers={"Retry-After": str(ERASURE_RETRY_AFTER_SECONDS)},
            ) from exc
        raise

    record_admin_action(
        session, admin.id, f"request_action:{body.action}", target=str(request_id), result=mode
    )
    session.commit()
    if body.action == "block_ip":
        # DEBT-104: the next request from this IP must see the block immediately -- reuses
        # this SAME (already-committed) session, no extra connection.
        refresh_block_ip_cache(session)
    return RequestActionResponse(detail="Action applied.", switch_id=switch_id)


feature_registry.register_router("reqpanel", router, stage="launched")
