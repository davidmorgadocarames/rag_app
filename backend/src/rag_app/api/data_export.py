"""GDPR/UK GDPR arts. 15 + 20 "export my data" routes (T15.19.1, block dsar-export,
dormant/X13). The actual read/write logic lives in ``rag_app.privacy.export`` -- this module
is only the HTTP surface: request (MFA re-auth + the 24h cap), status (poll, decrypts the
one-use download token back for its owner while it is still live), download (consumes the
token, X10). Registered ``stage="dormant"`` by ``rag_app.api.features.data_export`` -- none of
these three routes exist in the normal (prod) shape; see that module and
``docs/adr/adr_data_export.md``."""

from __future__ import annotations

import datetime as dt
import uuid

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Response, status
from pydantic import BaseModel

from rag_app import audit
from rag_app.api.auth import CurrentUserDep
from rag_app.api.deps import SessionDep, rate_limit_account
from rag_app.authz import require_permission, require_permission_and_mfa
from rag_app.csrf import require_csrf
from rag_app.privacy import export as export_service

router = APIRouter()

REQUEST_PATH = "/account/export"
STATUS_PATH = "/account/export/status"
DOWNLOAD_PATH = "/account/export/download"

EXPORT_CAP_MESSAGE = (
    f"You can request a new export once every {export_service.EXPORT_RATE_LIMIT_HOURS} hours."
)
DOWNLOAD_INVALID_MESSAGE = "This download link is invalid, already used, or has expired."


class DataExportOut(BaseModel):
    id: uuid.UUID
    status: str
    requested_at: dt.datetime
    completed_at: dt.datetime | None
    expires_at: dt.datetime | None
    error: str | None
    # Only present while the export is done, unclaimed and not yet expired -- see
    # rag_app.privacy.export.latest_export_status.
    download_token: str | None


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
    background_tasks: BackgroundTasks, user: CurrentUserDep, session: SessionDep
) -> DataExportOut:
    """MFA step-up is already enforced by the route dependency above -- an account with no
    MFA enrolled never has ``mfa_verified_at`` set at all, so it never reaches this body
    ("no MFA -> no export"). Refuses a second request within the last
    ``EXPORT_RATE_LIMIT_HOURS`` (X10, advisory lock -- see ``rag_app.privacy.export``)."""
    result = export_service.request_export(session, user.id)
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
        download_token=export_status.download_token,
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
    same tier as ``GET /account/sessions``."""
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
        download_token=export_status.download_token,
    )


@router.get(
    DOWNLOAD_PATH,
    tags=["data-export"],
    dependencies=[
        Depends(require_permission("user:base", route=("GET", DOWNLOAD_PATH), matrix=False)),
        Depends(rate_limit_account("data_export_download")),
    ],
)
def download_export(token: str, user: CurrentUserDep, session: SessionDep) -> Response:
    """One-use (X10): ``rag_app.privacy.export.consume_download`` is a single atomic
    statement that both claims and reads the row -- a concurrent double-download can never
    both succeed. Never e-mailed (PRD/DEC-092): this is the ONLY way the ZIP ever leaves the
    server, straight to the already-authenticated owner's own browser."""
    data = export_service.consume_download(session, user, token)
    if data is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, DOWNLOAD_INVALID_MESSAGE)
    audit.record_event(session, audit.EVENT_EXPORT_DOWNLOADED, user_id=user.id)
    session.commit()
    filename = f"secrag-export-{dt.datetime.now(dt.UTC):%Y%m%d}.zip"
    return Response(
        content=data,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
