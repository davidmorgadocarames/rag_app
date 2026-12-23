"""Inactive accounts, API half (T15.19.2, block inactive-accounts) -- the business logic
and the hourly-purger step both live in ``rag_app.accounts.inactivity`` (importable from the
Jobs image, no FastAPI); this file only adds the three HTTP routes on top of it, same split
as ``rag_app.api.features.dummy_feature``/``rag_app.job_features.dummy_feature``.

- ``GET /account/inactivity-notice`` (self-service, ``user:base``): the "notice on next
  login" requirement -- a non-null ``notice`` whenever the CALLING account is currently in
  its own warn window (a deactivated account can never reach this: ``get_current_user``
  already refuses it before any route body runs).
- ``GET /admin/inactive/accounts`` (``admin:read`` + MFA step-up): the admin "expiring
  accounts" list -- every live account currently ``warn`` or ``deactivated``.
- ``POST /admin/inactive/accounts/{user_id}/reactivate`` (``admin:users`` + MFA + CSRF):
  clears the suspend switch (+ this feature's own warn marker) a deactivated account carries
  -- 404 if the account was not actually suspended. See ``rag_app.accounts.inactivity``'s own
  docstring for the "only a grace window until the next hourly cycle" boundary.

Registered with the SAME ``"admin"``/``"identity"`` route tags every other admin/self-service
route already uses (not a new tag) -- the ``registry`` gate step's tag-claim check is already
satisfied by the existing registry entries that claim those tags, so this feature needs no
new entry in ``rag_app.features.REGISTRY`` (that file was owned by a concurrently-running
block at the time this was written -- the project's parallel-worktree rule, never edit
another running block's files)."""

from __future__ import annotations

import datetime as dt
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import text

from rag_app.accounts.inactivity import (
    SecuritySuspensionError,
    account_status,
    list_expiring_accounts,
    reactivate_account,
    thresholds_for_role,
)
from rag_app.admin_audit import record_admin_action
from rag_app.api import registry
from rag_app.api.auth import CurrentUserDep
from rag_app.api.deps import SessionDep, rate_limit_account
from rag_app.authz import require_permission, require_permission_and_mfa
from rag_app.config import get_settings
from rag_app.csrf import require_csrf

FEATURE_ID = "inactive-accounts"

router = APIRouter()


class InactivityNoticeResponse(BaseModel):
    notice: str | None


class ExpiringAccountOut(BaseModel):
    id: str
    email: str | None
    role: str
    status: str
    days_inactive: int
    last_login_at: dt.datetime | None


class ExpiringAccountsResponse(BaseModel):
    accounts: list[ExpiringAccountOut]


class ReactivateAccountResponse(BaseModel):
    detail: str


def _notice_text(*, role: str, days: float, warn_days: int, deactivate_days: int) -> str:
    kind = "admin" if role == "admin" else "account"
    return (
        f"This {kind} has been inactive for {int(days)} day(s) (warned at {warn_days}). It"
        f" will be automatically deactivated after {deactivate_days} days of inactivity --"
        " log in again to clear this notice."
    )


@router.get(
    "/account/inactivity-notice",
    response_model=InactivityNoticeResponse,
    tags=["identity"],
    dependencies=[
        Depends(require_permission("user:base", route=("GET", "/account/inactivity-notice"))),
        Depends(rate_limit_account("account_inactivity_notice")),
    ],
)
def account_inactivity_notice(
    user: CurrentUserDep, session: SessionDep
) -> InactivityNoticeResponse:
    settings = get_settings()
    reference_at = session.execute(
        text("SELECT COALESCE(last_login_at, created_at) FROM users WHERE id = :uid"),
        {"uid": user.id},
    ).scalar_one()
    # A reachable account is never currently suspended (get_current_user already refuses a
    # suspended one before this route body runs) -- status is therefore only ever "ok" or
    # "warn" here, never "deactivated".
    account_state, age = account_status(
        role=user.role,
        reference_at=reference_at,
        suspended=False,
        now=dt.datetime.now(dt.UTC),
        settings=settings,
    )
    if account_state != "warn":
        return InactivityNoticeResponse(notice=None)
    thresholds = thresholds_for_role(user.role, settings)
    return InactivityNoticeResponse(
        notice=_notice_text(
            role=user.role,
            days=age,
            warn_days=thresholds.warn_days,
            deactivate_days=thresholds.deactivate_days,
        )
    )


@router.get(
    "/admin/inactive/accounts",
    response_model=ExpiringAccountsResponse,
    tags=["admin"],
    dependencies=[
        Depends(
            require_permission_and_mfa("admin:read", route=("GET", "/admin/inactive/accounts"))
        ),
        Depends(rate_limit_account("admin_inactive_accounts")),
    ],
)
def admin_inactive_accounts(session: SessionDep) -> ExpiringAccountsResponse:
    accounts = list_expiring_accounts(session)
    return ExpiringAccountsResponse(
        accounts=[
            ExpiringAccountOut(
                id=str(a.id),
                email=a.email,
                role=a.role,
                status=a.status,
                days_inactive=int(a.days_inactive),
                last_login_at=a.last_login_at,
            )
            for a in accounts
        ]
    )


@router.post(
    "/admin/inactive/accounts/{user_id}/reactivate",
    response_model=ReactivateAccountResponse,
    tags=["admin"],
    dependencies=[
        Depends(require_csrf),
        Depends(
            require_permission_and_mfa(
                "admin:users",
                route=("POST", "/admin/inactive/accounts/{user_id}/reactivate"),
                matrix=False,
            )
        ),
        Depends(rate_limit_account("admin_inactive_accounts_reactivate")),
    ],
)
def admin_inactive_accounts_reactivate(
    user_id: str, admin: CurrentUserDep, session: SessionDep
) -> ReactivateAccountResponse:
    """Security review 2026-12-22 L4: refuses (409) instead of clearing the switch when the
    account is suspended by a human admin action, not by this feature's own automatic cycle
    -- see ``rag_app.accounts.inactivity.reactivate_account``'s own docstring."""
    try:
        target_id = uuid.UUID(user_id)
    except ValueError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such account") from exc
    try:
        cleared = reactivate_account(session, target_id)
    except SecuritySuspensionError as exc:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    if not cleared:
        session.rollback()
        raise HTTPException(status.HTTP_404_NOT_FOUND, "that account is not deactivated")
    record_admin_action(
        session, admin.id, "inactive_account_reactivate", target=user_id, result="reactivated"
    )
    session.commit()
    return ReactivateAccountResponse(detail="Account reactivated.")


registry.register_router(FEATURE_ID, router, stage="launched")
