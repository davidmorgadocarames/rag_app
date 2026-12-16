"""Doc-bucket admin HTTP surface (T17.3b.6, block docgen-bucket) -- the business logic
(atomic consume, lazy refill, admin override) lives in ``rag_app.quota.doc_bucket`` (no
FastAPI import there); this file only adds the two admin routes on top of it, same split as
``rag_app.api.features.inactivity``/``rag_app.accounts.inactivity``.

- ``GET /admin/doc-bucket/{user_id}`` (``admin:read`` + MFA step-up): both channels' current
  state (web + mcp), lazily refilled for display, never mutated by the read.
- ``PUT /admin/doc-bucket/{user_id}/{channel}`` (``admin:users`` + MFA + CSRF): sets a custom
  ``capacity``/``refill_seconds`` for one account+channel -- creates a full bucket if the
  account has never used that channel yet, otherwise only the limits change (current usage
  state is left alone). Audited (``rag_app.admin_audit.record_admin_action``, the same
  ``admin_actions`` + generic security-audit-log write every other admin mutation uses).

**Dormant (X13, DEC-076).** Registered ``stage="dormant"`` below -- neither of these two
routes exists in the normal (prod) shape: the only planned callers,
``17-doc-gen``/``17-mcp-docgen``'s enqueue paths, are not built yet, so there is nothing for an
admin to usefully configure ahead of real traffic. See ``docs/adr/adr_phase17_docgen_bucket.md``
for the full design and self-reported boundaries (no "reset to default" action, no real
account-type signal until ``21-B`` lands)."""

from __future__ import annotations

import datetime as dt
import uuid
from typing import cast

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from rag_app.admin_audit import record_admin_action
from rag_app.api import registry
from rag_app.api.auth import CurrentUserDep
from rag_app.api.deps import SessionDep, rate_limit_account
from rag_app.api.schemas import StrictModel
from rag_app.authz import require_permission_and_mfa
from rag_app.csrf import require_csrf
from rag_app.db.models import User
from rag_app.quota import doc_bucket

FEATURE_ID = "docgen-bucket"

router = APIRouter()


class DocBucketOut(BaseModel):
    channel: str
    capacity: int
    refill_seconds: int
    tokens_available: int
    exists: bool
    next_token_at: dt.datetime | None


class DocBucketsResponse(BaseModel):
    user_id: str
    buckets: list[DocBucketOut]


class SetDocBucketRequest(StrictModel):
    capacity: int
    refill_seconds: int


class SetDocBucketResponse(BaseModel):
    detail: str
    bucket: DocBucketOut


def _out(status_: doc_bucket.BucketStatus) -> DocBucketOut:
    return DocBucketOut(
        channel=status_.channel,
        capacity=status_.capacity,
        refill_seconds=status_.refill_seconds,
        tokens_available=status_.tokens_available,
        exists=status_.exists,
        next_token_at=status_.next_token_at,
    )


def _target_user(session: SessionDep, user_id: str) -> User:
    try:
        target_id = uuid.UUID(user_id)
    except ValueError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such account") from exc
    target = session.get(User, target_id)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such account")
    return target


@router.get(
    "/admin/doc-bucket/{user_id}",
    response_model=DocBucketsResponse,
    tags=["admin"],
    dependencies=[
        Depends(
            require_permission_and_mfa(
                "admin:read", route=("GET", "/admin/doc-bucket/{user_id}"), matrix=False
            )
        ),
        Depends(rate_limit_account("admin_doc_bucket")),
    ],
)
def admin_doc_bucket_get(user_id: str, session: SessionDep) -> DocBucketsResponse:
    target = _target_user(session, user_id)
    buckets = [
        _out(doc_bucket.peek(session, target.id, channel)) for channel in doc_bucket.CHANNELS
    ]
    return DocBucketsResponse(user_id=user_id, buckets=buckets)


@router.put(
    "/admin/doc-bucket/{user_id}/{channel}",
    response_model=SetDocBucketResponse,
    tags=["admin"],
    dependencies=[
        Depends(require_csrf),
        Depends(
            require_permission_and_mfa(
                "admin:users",
                route=("PUT", "/admin/doc-bucket/{user_id}/{channel}"),
                matrix=False,
            )
        ),
        Depends(rate_limit_account("admin_doc_bucket_set")),
    ],
)
def admin_doc_bucket_set(
    user_id: str,
    channel: str,
    request: SetDocBucketRequest,
    admin: CurrentUserDep,
    session: SessionDep,
) -> SetDocBucketResponse:
    target = _target_user(session, user_id)
    if channel not in doc_bucket.CHANNELS:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such channel")
    # mypy cannot narrow a `str` to `doc_bucket.Channel` from an `in <tuple variable>` check
    # alone (only a literal tuple/list spelled inline narrows) -- the check just above already
    # proved it, this cast only tells the type checker what is already guaranteed at runtime.
    validated_channel = cast(doc_bucket.Channel, channel)
    try:
        bucket_status = doc_bucket.admin_set_limits(
            session,
            target.id,
            validated_channel,
            capacity=request.capacity,
            refill_seconds=request.refill_seconds,
        )
    except ValueError as exc:
        session.rollback()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    record_admin_action(
        session,
        admin.id,
        "doc_bucket_set",
        target=f"{user_id}:{channel}",
        result=f"capacity={request.capacity},refill_seconds={request.refill_seconds}",
    )
    session.commit()
    return SetDocBucketResponse(detail="Document token bucket updated.", bucket=_out(bucket_status))


registry.register_router(FEATURE_ID, router, stage="dormant")
