"""Optional generic OIDC SSO, HTTP layer: the authorization-code +
PKCE redirect round trip against a self-hosted IdP (tested with Dex). Registered
``stage="dormant"`` by ``rag_app.api.features.sso`` -- neither route exists in the normal
(prod) shape; see that module and ``docs/SSO.md``.

Unauthenticated by design (there is no session yet) -- same reasoning as
``rag_app.api.auth.login``/``register``: no CSRF double-submit (there is no session cookie
to bind it to before the callback completes) and no ``require_origin`` (the callback is a
top-level browser navigation FROM the IdP, which never carries this app's own ``Origin``
header) -- the IdP-issued, single-use authorization ``code`` plus the signed, short-lived
``state``/PKCE cookie (``rag_app.sso.state``) are what the OAuth/OIDC spec itself relies on
instead."""

from __future__ import annotations

import secrets
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from rag_app import audit
from rag_app import sessions as session_service
from rag_app.admin_audit import record_admin_action
from rag_app.api.auth import CurrentUserDep, set_csrf_cookie, set_session_cookie
from rag_app.api.deps import SessionDep, rate_limit_account, rate_limit_sso
from rag_app.api.schemas import (
    AdminSsoGroupMapCreate,
    AdminSsoGroupMapResponse,
    MessageResponse,
    SsoGroupMapOut,
)
from rag_app.authz import require_permission_and_mfa
from rag_app.config import get_settings
from rag_app.csrf import require_csrf
from rag_app.db.models import Department, SsoGroupDepartmentMap
from rag_app.sso import claims, department_mapping, login, oidc, state

router = APIRouter()

LOGIN_PATH = "/auth/sso/login"
CALLBACK_PATH = "/auth/sso/callback"
STATE_COOKIE_NAME = "secrag_sso_state"
# The browser never talks to this backend directly -- it only ever sees these two routes
# through the BFF's "/api" prefix (frontend/app/api/[...path]/route.ts strips "/api" and
# forwards the rest unchanged, so "/auth/sso/login" here is "/api/auth/sso/login" to the
# browser). A cookie's Path attribute is matched against the BROWSER's own URL, not this
# router's mount point -- Path="/auth/sso" is never a prefix of "/api/auth/sso/callback",
# so the cookie set on login was silently dropped before every real callback.
STATE_COOKIE_PATH = "/api/auth/sso"
NOT_CONFIGURED_MESSAGE = "SSO is not configured on this deployment."


def _require_configured() -> None:
    settings = get_settings()
    if not (
        settings.sso_oidc_issuer_url
        and settings.sso_oidc_client_id
        and settings.sso_oidc_redirect_uri
    ):
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, NOT_CONFIGURED_MESSAGE)


@router.get(LOGIN_PATH, tags=["sso"], dependencies=[Depends(rate_limit_sso)])
def sso_login() -> RedirectResponse:
    """Starts the authorization-code + PKCE flow: discovers the IdP, stores a fresh
    verifier/nonce/state in a signed, short-lived cookie (``rag_app.sso.state`` -- no
    server-side storage), and redirects the browser to the IdP's own authorization
    endpoint."""
    settings = get_settings()
    _require_configured()
    provider = oidc.discover_provider(settings.sso_oidc_issuer_url)
    pkce = oidc.generate_pkce()
    login_state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    cookie_value = state.pack(
        settings.data_master_key, state=login_state, verifier=pkce.verifier, nonce=nonce
    )
    authorization_url = oidc.build_authorization_url(
        provider,
        client_id=settings.sso_oidc_client_id,
        redirect_uri=settings.sso_oidc_redirect_uri,
        state=login_state,
        nonce=nonce,
        pkce_challenge=pkce.challenge,
    )
    redirect = RedirectResponse(authorization_url, status_code=status.HTTP_302_FOUND)
    redirect.set_cookie(
        STATE_COOKIE_NAME,
        cookie_value,
        path=STATE_COOKIE_PATH,
        httponly=True,
        secure=True,
        samesite="lax",
        max_age=state.STATE_TTL_SECONDS,
    )
    return redirect


@router.get(CALLBACK_PATH, tags=["sso"], dependencies=[Depends(rate_limit_sso)])
def sso_callback(
    http: Request,
    session: SessionDep,
    code: str | None = Query(default=None),
    callback_state: str | None = Query(default=None, alias="state"),
    error: str | None = Query(default=None),
) -> RedirectResponse:
    """Completes the flow: verifies the `state`/PKCE cookie, exchanges `code` for an ID
    token, verifies it against the IdP's own JWKS, resolves the department from the
    configured group claim, optionally requires an IdP-reported MFA factor, then creates
    the local session exactly like a normal login -- see
    ``rag_app.sso.login.find_or_create_user`` for the account side (admin never
    comes from the IdP)."""
    settings = get_settings()
    _require_configured()
    cookie_raw = http.cookies.get(STATE_COOKIE_NAME)
    if error or not code or not callback_state or not cookie_raw:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "SSO login failed or was cancelled")
    try:
        verifier, nonce = state.unpack(
            settings.data_master_key, cookie_raw, expected_state=callback_state
        )
    except state.InvalidStateError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from None

    try:
        provider = oidc.discover_provider(settings.sso_oidc_issuer_url)
        id_token = oidc.exchange_code_for_id_token(
            provider,
            code=code,
            client_id=settings.sso_oidc_client_id,
            client_secret=settings.sso_oidc_client_secret,
            redirect_uri=settings.sso_oidc_redirect_uri,
            pkce_verifier=verifier,
        )
        id_claims = oidc.verify_id_token(
            id_token, provider=provider, client_id=settings.sso_oidc_client_id, nonce=nonce
        )
    except oidc.OidcError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from None

    # Optional setting -- refused BEFORE any account lookup/creation, so a login that does
    # not satisfy it never touches the database at all.
    if settings.sso_require_idp_mfa and not claims.claim_shows_mfa(id_claims):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "this login does not report multi-factor authentication"
        )

    group_values = claims.group_values(id_claims, settings.sso_group_claim)
    try:
        user, _created = login.find_or_create_user(
            session,
            issuer=id_claims["iss"],
            subject=id_claims["sub"],
            email=id_claims.get("email"),
            # Some identity providers send this claim as the STRING "false", not the JSON
            # boolean -- `bool("false")` is `True` in Python, which would treat it as
            # verified. Only the literal boolean `True` counts as verified.
            email_verified=id_claims.get("email_verified") is True,
            claim_group_values=group_values,
        )
    except department_mapping.NoDemoDepartmentError:
        session.rollback()
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "SSO is misconfigured") from None
    except login.RotationInProgressError as exc:
        session.rollback()
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from None
    except login.SsoLoginError as exc:
        session.rollback()
        raise HTTPException(status.HTTP_403_FORBIDDEN, str(exc)) from None

    device_hint = session_service.device_hint_from_user_agent(http.headers.get("user-agent"))
    raw_session = session_service.create_session(session, user, device_hint=device_hint)
    if claims.claim_shows_mfa(id_claims):
        # An IdP-reported MFA factor satisfies the app's own MFA step-up
        # for this session too, exactly like a local TOTP step-up would
        # (`rag_app.sessions.set_mfa_verified`) -- the one writer of this column.
        session_service.set_mfa_verified(session, raw_session)
    audit.record_event(session, audit.EVENT_SSO_LOGIN, user_id=user.id, result="success")
    session.commit()

    redirect = RedirectResponse("/", status_code=status.HTTP_302_FOUND)
    redirect.delete_cookie(STATE_COOKIE_NAME, path=STATE_COOKIE_PATH, httponly=True, secure=True)
    set_session_cookie(redirect, raw_session)
    set_csrf_cookie(redirect, raw_session)
    return redirect


# --- Admin-managed group -> department claim mapping --------------------------------------
# Moved here from ``rag_app.api.admin`` (its always-mounted router): these three routes
# were reachable on the backend even in the normal (prod) shape -- only the BFF's own
# allow-list hid them (X13 requires the ROUTE itself to not be mounted, not just the BFF
# layer). This router is registered ``stage="dormant"`` by ``rag_app.api.features.sso`` --
# same fate as `sso_login`/`sso_callback` above. The claim NAME itself (default "groups")
# is a setting (``rag_app.config.Settings.sso_group_claim``); this is only the VALUES
# table, same admin-only, step-up-MFA-gated surface as the departments endpoints
# (``rag_app.api.admin``).


def _sso_group_map_out(mapping: SsoGroupDepartmentMap, department: Department) -> SsoGroupMapOut:
    return SsoGroupMapOut(
        id=str(mapping.id),
        group_value=mapping.group_value,
        department_id=str(department.id),
        department_code=department.code,
    )


@router.get(
    "/admin/sso/group-map",
    response_model=AdminSsoGroupMapResponse,
    tags=["admin"],
    dependencies=[
        Depends(require_permission_and_mfa("admin:read", route=("GET", "/admin/sso/group-map"))),
        Depends(rate_limit_account("admin_list_sso_group_map")),
    ],
)
def admin_list_sso_group_map(session: SessionDep) -> AdminSsoGroupMapResponse:
    rows = session.execute(
        select(SsoGroupDepartmentMap, Department)
        .join(Department, Department.id == SsoGroupDepartmentMap.department_id)
        .order_by(SsoGroupDepartmentMap.group_value)
    ).all()
    return AdminSsoGroupMapResponse(
        mappings=[_sso_group_map_out(mapping, department) for mapping, department in rows]
    )


@router.post(
    "/admin/sso/group-map",
    response_model=SsoGroupMapOut,
    status_code=status.HTTP_201_CREATED,
    tags=["admin"],
    dependencies=[
        Depends(require_csrf),
        Depends(
            require_permission_and_mfa(
                "admin:users", route=("POST", "/admin/sso/group-map"), matrix=False
            )
        ),
        Depends(rate_limit_account("admin_create_sso_group_map")),
    ],
)
def admin_create_sso_group_map(
    request: AdminSsoGroupMapCreate, admin: CurrentUserDep, session: SessionDep
) -> SsoGroupMapOut:
    try:
        department_id = uuid.UUID(request.department_id)
    except ValueError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "unknown department") from None
    department = session.get(Department, department_id)
    if department is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "unknown department")
    mapping = SsoGroupDepartmentMap(group_value=request.group_value, department_id=department.id)
    session.add(mapping)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(
            status.HTTP_409_CONFLICT, "this group is already mapped to a department"
        ) from None
    record_admin_action(
        session,
        admin.id,
        "create_sso_group_map",
        target=f"{mapping.group_value}:{department.code}",
        result="success",
    )
    session.commit()
    return _sso_group_map_out(mapping, department)


@router.delete(
    "/admin/sso/group-map/{mapping_id}",
    response_model=MessageResponse,
    tags=["admin"],
    dependencies=[
        Depends(require_csrf),
        Depends(
            require_permission_and_mfa(
                "admin:users", route=("DELETE", "/admin/sso/group-map/{mapping_id}"), matrix=False
            )
        ),
        Depends(rate_limit_account("admin_delete_sso_group_map")),
    ],
)
def admin_delete_sso_group_map(
    mapping_id: uuid.UUID, admin: CurrentUserDep, session: SessionDep
) -> MessageResponse:
    mapping = session.get(SsoGroupDepartmentMap, mapping_id)
    if mapping is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such mapping")
    group_value = mapping.group_value
    session.delete(mapping)
    record_admin_action(
        session, admin.id, "delete_sso_group_map", target=group_value, result="success"
    )
    session.commit()
    return MessageResponse(detail="Mapping removed.")
