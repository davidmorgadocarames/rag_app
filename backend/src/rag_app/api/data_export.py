"""GDPR/UK GDPR arts. 15 + 20 "export my data" routes (T15.19.1, block dsar-export,
dormant/X13; hardened by block sec-dsar-export, P10). The actual read/write logic lives in
``rag_app.privacy.export`` -- this module is only the HTTP surface: request (MFA re-auth +
the 24h cap, binds the export to THIS session), status (poll -- no longer shows a download
token, see below), download (a ``POST`` with a JSON body, never a URL query string -- the
export id, session-bound, plus a fresh one-time TOTP/recovery code claimed in the SAME
transaction as the download itself, X10). Registered ``stage="dormant"`` by
``rag_app.api.features.data_export`` -- none of these three routes exist in the normal (prod)
shape; see that module and ``docs/adr/adr_data_export.md``."""

from __future__ import annotations

import datetime as dt
import uuid

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel

from rag_app import audit
from rag_app import mfa as mfa_service
from rag_app import sessions as session_service
from rag_app.api.auth import CurrentUserDep
from rag_app.api.deps import SessionDep, rate_limit_account
from rag_app.authz import require_permission, require_permission_and_mfa
from rag_app.crypto import unwrap_key
from rag_app.csrf import require_csrf
from rag_app.db.models import UserMfa
from rag_app.mfa import claim_recovery_code, claim_totp_step
from rag_app.privacy import export as export_service
from rag_app.security import hash_token

router = APIRouter()

REQUEST_PATH = "/account/export"
STATUS_PATH = "/account/export/status"
DOWNLOAD_PATH = "/account/export/download"

EXPORT_CAP_MESSAGE = (
    f"You can request a new export once every {export_service.EXPORT_RATE_LIMIT_HOURS} hours."
)
DOWNLOAD_INVALID_MESSAGE = "This download link is invalid, already used, or has expired."
DOWNLOAD_INVALID_CODE_MESSAGE = "invalid code"


class DataExportOut(BaseModel):
    id: uuid.UUID
    status: str
    requested_at: dt.datetime
    completed_at: dt.datetime | None
    expires_at: dt.datetime | None
    error: str | None


class DownloadExportRequest(BaseModel):
    export_id: uuid.UUID
    # A fresh TOTP code or an unused recovery code -- the SAME one-time anti-replay claim
    # (rag_app.mfa.claim_totp_step/claim_recovery_code) every other step-up route uses.
    code: str


@router.post(
    REQUEST_PATH,
    response_model=DataExportOut,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["data-export"],
    dependencies=[
        Depends(require_csrf),
        Depends(
            require_permission_and_mfa("user:base", route=("POST", REQUEST_PATH), matrix=False)
        ),
        Depends(rate_limit_account("data_export_request")),
    ],
)
def request_export(
    background_tasks: BackgroundTasks, http: Request, user: CurrentUserDep, session: SessionDep
) -> DataExportOut:
    """MFA step-up is already enforced by the route dependency above -- an account with no
    MFA enrolled never has ``mfa_verified_at`` set at all, so it never reaches this body
    ("no MFA -> no export"). Refuses a second request within the last
    ``EXPORT_RATE_LIMIT_HOURS`` (X10, advisory lock -- see ``rag_app.privacy.export``).
    ``session_hash`` (P10 part 2) binds the eventual download to THIS exact session -- a
    missing cookie here would mean ``get_current_user`` had already rejected the request
    with 401, so ``cookie_raw`` is always present in practice; the ``None`` fallback only
    guards a type checker, never a real path."""
    cookie_raw = http.cookies.get(session_service.SESSION_COOKIE_NAME)
    session_hash = hash_token(cookie_raw) if cookie_raw else None
    result = export_service.request_export(session, user.id, session_hash=session_hash)
    if result.refused or result.export_id is None:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, EXPORT_CAP_MESSAGE)
    audit.record_event(session, audit.EVENT_EXPORT_REQUESTED, user_id=user.id)
    session.commit()
    # Runs AFTER this response is sent, on its own engine/session (same pattern as
    # rag_app.purger.run_one_in_background) -- never blocks the request.
    background_tasks.add_task(export_service.run_export_job, result.export_id)
    export_status = export_service.latest_export_status(session, user)
    assert export_status is not None  # just created above, in this same transaction
    return DataExportOut(
        id=export_status.id,
        status=export_status.status,
        requested_at=export_status.requested_at,
        completed_at=export_status.completed_at,
        expires_at=export_status.expires_at,
        error=export_status.error,
    )


@router.get(
    STATUS_PATH,
    response_model=DataExportOut,
    tags=["data-export"],
    dependencies=[
        Depends(require_permission("user:base", route=("GET", STATUS_PATH), matrix=False)),
        Depends(rate_limit_account("data_export_status")),
    ],
)
def export_status_route(user: CurrentUserDep, session: SessionDep) -> DataExportOut:
    """No MFA re-check -- the sensitive action (creating the export) already required a
    fresh step-up; polling its own status is ordinary authenticated "my own data" access,
    same tier as ``GET /account/sessions``. P10 part 1: no longer returns a download
    token -- the frontend downloads by the export's own ``id`` (already in this response),
    re-authenticated at download time instead (session binding + a fresh one-time code)."""
    export_status = export_service.latest_export_status(session, user)
    if export_status is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no export has been requested yet")
    return DataExportOut(
        id=export_status.id,
        status=export_status.status,
        requested_at=export_status.requested_at,
        completed_at=export_status.completed_at,
        expires_at=export_status.expires_at,
        error=export_status.error,
    )


@router.post(
    DOWNLOAD_PATH,
    tags=["data-export"],
    dependencies=[
        Depends(require_csrf),
        Depends(require_permission("user:base", route=("POST", DOWNLOAD_PATH), matrix=False)),
        Depends(rate_limit_account("data_export_download")),
    ],
)
def download_export(
    request: DownloadExportRequest, http: Request, user: CurrentUserDep, session: SessionDep
) -> Response:
    """P10 part 1-3: no more a URL query parameter -- the export id travels in the
    (CSRF-protected) JSON body, the row must also match THIS session's own hash (P10 part 2,
    ``rag_app.privacy.export.consume_download_for_user``), and a fresh one-time TOTP/recovery
    code is claimed in the SAME transaction as the download itself (P10 part 3, same atomic
    anti-replay claim every other step-up route uses). The code is checked and claimed FIRST
    (no download lookup happens at all on a wrong/replayed code -- no extra signal about
    whether the export id or session even exist); if the code is valid but the download claim
    then fails for an unrelated reason (wrong session, expired, already claimed), the WHOLE
    transaction is rolled back so the SAME code can still be retried -- a correct code is never
    burned by someone else's problem."""
    cookie_raw = http.cookies.get(session_service.SESSION_COOKIE_NAME)
    if not cookie_raw:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated")

    # Per-account MFA lockout (T15.11.1), shared with every other MFA-verification route
    # (login, step-up, confirm, re-enrolment) -- checked BEFORE any code is verified, same
    # "fail fast" shape as those routes; an account already locked from login attempts
    # cannot even reach a code comparison here.
    lock = mfa_service.mfa_locked_until(session, user.id)
    if lock is not None and lock > dt.datetime.now(dt.UTC):
        retry_after = max(1, int((lock - dt.datetime.now(dt.UTC)).total_seconds()))
        audit.record_event(session, audit.EVENT_MFA_LOCKOUT, user_id=user.id, result="blocked")
        session.commit()
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "too many failed attempts; MFA temporarily locked",
            headers={"Retry-After": str(retry_after)},
        )

    record = session.get(UserMfa, user.id)
    if record is None or not record.enabled:
        # Unreachable in practice (POST /account/export already requires MFA to be enabled
        # before an export can even be created), kept as a defensive, generic refusal rather
        # than an assertion.
        raise HTTPException(status.HTTP_403_FORBIDDEN, DOWNLOAD_INVALID_CODE_MESSAGE)

    secret = unwrap_key(record.secret_encrypted).decode()
    step = mfa_service.verify_totp_code_with_step(secret, request.code)
    verified = step is not None and claim_totp_step(session, user.id, step)
    if not verified:
        # X10 (no TOCTOU): claim_recovery_code is ONE atomic UPDATE -- two concurrent
        # attempts with the same code can never both succeed.
        verified = claim_recovery_code(session, user.id, request.code)

    if not verified:
        audit.record_event(
            session, audit.EVENT_MFA_STEPUP_FAILURE, user_id=user.id, result="failure"
        )
        mfa_service.record_mfa_failure(session, user.id)
        session.commit()  # persist the (non-)claim attempt either way
        raise HTTPException(status.HTTP_403_FORBIDDEN, DOWNLOAD_INVALID_CODE_MESSAGE)

    session_hash = hash_token(cookie_raw)
    data = export_service.consume_download_for_user(session, user, request.export_id, session_hash)
    if data is None:
        # The code WAS valid (claimed above, not yet committed) but the download claim
        # itself matched no row -- roll back the whole transaction so the code claim never
        # lands either; the caller can retry with the SAME code (see the module docstring).
        session.rollback()
        raise HTTPException(status.HTTP_404_NOT_FOUND, DOWNLOAD_INVALID_MESSAGE)
    audit.record_event(session, audit.EVENT_EXPORT_DOWNLOADED, user_id=user.id)
    session.commit()
    filename = f"secrag-export-{dt.datetime.now(dt.UTC):%Y%m%d}.zip"
    return Response(
        content=data,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
