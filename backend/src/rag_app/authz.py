"""Role -> permission map (T12.3.2b, user idea 2026-11-09): routes declare a **permission**,
never a role string. ``require_role("admin")`` is a thin alias kept only for role-level (not
data-level) placeholder checks; new protected routes should prefer ``require_permission``
directly.

Roles stay ``user``/``admin`` in 12b (CHECK constraint, migration 0006) -- and stay exactly
those two values after Phase 21 too (migration 0024, block 21-B): a department (HR,
engineering, software, leadership in the fictitious Acme Ltd demo) is NOT a third value of
this column (this docstring's own earlier plan -- superseded, see migration 0024's docstring
for why: a user may belong to more than one department at once, and departments stay
data-driven/admin-addable, both incompatible with a fixed-value column). Department
membership is ``rag_app.db.models.UserDepartment`` (many-to-many); ``effective_permissions``
below is how a caller combines ``ROLE_PERMISSIONS`` with it. A role is never accepted from the
client (the admin bootstrap CLI, ``rag_app.admin``, is the only writer of ``role``) and never
cached in anything the client can read back -- the backend re-reads ``user.role`` from the
database on every request (``rag_app.sessions.authenticate``).

**Fail closed on an unknown permission (Done-when):** a route that names a permission not
present in ``ROLE_PERMISSIONS`` -- a coding mistake, e.g. a typo, or a permission a future
Phase 21 role needs that was never added here -- denies EVERY role, including admin, rather
than silently granting it (a bug that fails open) or silently denying only some roles (a bug
that is hard to notice). See ``test_authz.py::test_an_unknown_permission_denies_every_role``.

**T15.24.5 (block asvs-audit, V16.3.2, Repudiation).** Every 403 from ``require_permission``/
``require_permission_and_mfa`` writes an ``audit.EVENT_AUTHZ_DENIED`` row (deduped, see
``record_authz_denied`` below) -- a permission-probing/IDOR attempt no longer leaves zero
trace. ``session`` is injected via ``Depends(get_session)`` (reuses the SAME per-request
session ``CurrentUserDep`` already pulled, never a fresh connection per denial -- important
under a flood) with a DEFAULT, so the many existing unit tests that call a dependency
directly as plain Python (``dependency(_user(role))``, no FastAPI involved -- see
``test_authz.py``) keep working unchanged: with no real ``Session`` supplied, the audit
write is simply skipped (``isinstance`` guard), same "never let an observability side-effect
break the primary security control" tolerance ``rag_app.alerts.events.
record_security_event_safe`` already applies.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from rag_app import audit, metrics
from rag_app.api.auth import CurrentUserDep
from rag_app.api.deps import get_session
from rag_app.config import get_settings
from rag_app.db.models import Department, User

logger = logging.getLogger("rag_app.authz")

# T15.24.5: long enough that a fast scanner's burst collapses into ONE audit_events row (and
# one alert-threshold count), short enough that a slow, deliberate probe -- one request every
# few minutes -- still gets a fresh row every time, never silently unrecorded after the first
# hit (same back-off-reset trade-off `rag_app.lockout`'s own LOCKOUT_RESET_AFTER_SECONDS
# documents). Per-user only (every call site here runs AFTER authentication, so there is
# always a user_id to key by -- unlike the pre-auth login/lockout path, there is no separate
# IP axis needed; see the ADR for this scoping decision).
AUTHZ_DENIED_DEDUP_WINDOW_SECONDS = 60

# T15.24.5: fire the 15-H-alerts bridge once a SINGLE (user, permission) pair crosses this
# many denials inside one dedup window -- not on every occurrence (that would just rebuild a
# second alerting pipeline; `rag_app.alerts` already dedupes storm-wide and rate-limits
# sends, this only decides WHEN to hand it an occurrence at all).
AUTHZ_DENIED_ALERT_THRESHOLD = 5


def record_authz_denied(session: Session, *, user_id: object, target: str, result: str) -> None:
    """Writes (deduped) ``audit.EVENT_AUTHZ_DENIED`` for a denied ``user_id``/``target`` pair
    (``target`` is the permission string, or the owned-route's id-param NAME for the
    ownership-404 path -- see ``rag_app.api.conversations``/``rag_app.api.features.
    stream_v2`` -- never a raw path/body value), and bridges into ``rag_app.alerts`` once the
    SAME pair crosses ``AUTHZ_DENIED_ALERT_THRESHOLD`` occurrences inside the dedup window --
    see the module docstring. No-op if ``session`` is not a real ``Session`` (a direct,
    non-FastAPI unit-test call, see the module docstring)."""
    if not isinstance(session, Session):
        return
    dedup_key = audit.ip_hmac(
        get_settings().lockout_hmac_secret, f"authz_denied:{user_id}:{target}"
    )
    occurrence_count = audit.record_deduped_event(
        session,
        audit.EVENT_AUTHZ_DENIED,
        dedup_key=dedup_key,
        window_seconds=AUTHZ_DENIED_DEDUP_WINDOW_SECONDS,
        user_id=user_id,  # type: ignore[arg-type]
        target=target,
        result=result,
    )
    metrics.AUTHZ_DENIED_TOTAL.labels(reason=result).inc()
    if occurrence_count == AUTHZ_DENIED_ALERT_THRESHOLD:
        from rag_app.alerts import record_security_event_safe

        record_security_event_safe(
            session,
            kind="authz_denied",
            dedup_key="authz_denied",
            detail=f"{AUTHZ_DENIED_ALERT_THRESHOLD}+ authorisation denials in"
            f" {AUTHZ_DENIED_DEDUP_WINDOW_SECONDS}s for one account/permission pair",
        )
    session.commit()


@dataclass(frozen=True)
class ProtectedRoute:
    """One route gated by ``require_permission``/``require_permission_and_mfa`` -- the
    input to the T12.3.6 role x route tampering matrix. Populated by ``_register`` at the
    point each route is DEFINED (not guessed afterwards by walking the app), so a new
    admin route is covered the moment it declares its permission -- see
    ``PROTECTED_ROUTES``."""

    method: str
    path: str
    permission: str
    requires_mfa: bool


# T12.3.6: "generated from the permission map" -- every entry here comes from an ACTUAL
# require_permission/require_permission_and_mfa(..., route=(method, path)) call next to a
# route definition, never a hand-maintained parallel list a new route could fall outside of.
# Scoped to routes the T12.3.6 tampering matrix can safely probe with a bare request (no
# body, no CSRF token) -- admin-grade routes today. An ordinary authenticated route (chat,
# conversations, MFA enrol/confirm/step-up...) declares its permission with ``matrix=False``
# (still required -- see ``DECLARED_PERMISSION_ROUTES`` below) because a bare probe of it
# would 422/403 on body/CSRF grounds that have nothing to do with the permission check.
PROTECTED_ROUTES: list[ProtectedRoute] = []

# T12.5.2 (route walker): EVERY route that declares a permission through
# ``require_permission``/``require_role``/``require_permission_and_mfa`` with ``route=...``,
# admin-grade or not -- the walker (backend/tests/security/test_route_walker.py) checks
# membership here, never ``PROTECTED_ROUTES`` (kept narrower, see above).
DECLARED_PERMISSION_ROUTES: dict[tuple[str, str], str] = {}

# T15.1.2: whether a declared route needs MFA step-up, kept EVERY time (matrix=True or
# False) -- unlike ``PROTECTED_ROUTES`` (populated only for matrix=True) this also covers a
# ``matrix=False`` route (path-parametrised and/or CSRF-needing, e.g. the admin erasure/lab
# actions), which the T12.3.6 bare-probe matrix cannot reach but a generated test can still
# probe once its own path/CSRF needs are built (see
# backend/tests/security/test_ownership_function_level.py). Kept as its OWN dict rather than
# widening ``DECLARED_PERMISSION_ROUTES``'s value type, since ``test_route_walker.py``'s own
# self-test writes a bare permission string into that dict directly -- adding this tracking
# must never risk that file.
DECLARED_ROUTE_REQUIRES_MFA: dict[tuple[str, str], bool] = {}


def _register(method: str, path: str, permission: str, *, requires_mfa: bool, matrix: bool) -> None:
    DECLARED_PERMISSION_ROUTES[(method, path)] = permission
    DECLARED_ROUTE_REQUIRES_MFA[(method, path)] = requires_mfa
    if matrix:
        PROTECTED_ROUTES.append(ProtectedRoute(method, path, permission, requires_mfa))


def declare_permission(method: str, path: str, permission: str) -> None:
    """T12.5.2 (route walker): records that ``method path`` requires ``permission`` WITHOUT
    building a FastAPI dependency -- for a route whose own existing dependency (``rag_app.
    api.auth.CurrentUserDep``) already enforces authentication, and whose permission is
    ``user:base`` (granted to every role that exists today): there is nothing left to
    decide at request time, only to register for the walker.

    Only ``rag_app.api.auth``'s own routes (``/auth/me``, ``DELETE /account``) use this --
    everywhere else, call ``require_permission(..., matrix=False)`` as a real dependency
    instead (``rag_app.api.conversations``, ``rag_app.api.app``). ``rag_app.api.auth``
    cannot import THIS module at all: ``require_permission``'s own dependency needs
    ``CurrentUserDep``, which lives in ``rag_app.api.auth`` -- importing this module FROM
    there would be a cycle (auth -> authz -> auth). ``rag_app.api.app`` calls this once,
    right after it includes ``auth.router``, instead."""
    if permission not in ALL_PERMISSIONS:
        logger.warning(
            "declare_permission(%r): not in ROLE_PERMISSIONS -- every role is denied", permission
        )
    DECLARED_PERMISSION_ROUTES[(method, path)] = permission
    DECLARED_ROUTE_REQUIRES_MFA[(method, path)] = False


# Role -> the permissions it is granted. "user:base" / "admin:read" double as each role's
# own "is this role, at all" marker (used by require_role below) as well as ordinary
# permissions routes can declare directly.
ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "user": frozenset({"user:base"}),
    "admin": frozenset({"user:base", "admin:read", "admin:users"}),
}

# The union of every permission any role is actually granted -- the "known permissions"
# registry `require_permission` fails closed against.
ALL_PERMISSIONS: frozenset[str] = frozenset().union(*ROLE_PERMISSIONS.values())

# require_role(role) convenience: which permission stands for "is this role, at all".
_ROLE_BASE_PERMISSION: dict[str, str] = {"user": "user:base", "admin": "admin:read"}

# T21.1.2 (block 21-B): the permission name for a department's OWN documents -- one
# function, so the writer (here) and every future reader (21-C's retrieval ACL filter,
# 21-D's tool allow-list builder) build the exact same string from a department CODE,
# never a copy-pasted f-string. Deliberately NOT a member of ``ALL_PERMISSIONS`` (that set
# is the fixed, closed list ``require_permission`` fails closed against for ROLE-level
# checks) -- department codes are open-ended/admin-addable (``rag_app.db.models.
# Department``), so this is a template, not a registry entry.
DEPARTMENT_PERMISSION_PREFIX = "docs:"


def department_permission(code: str) -> str:
    """The permission name for department ``code``'s own documents, e.g. ``docs:hr``."""
    return f"{DEPARTMENT_PERMISSION_PREFIX}{code}"


def effective_permissions(role: str, departments: Iterable[Department]) -> frozenset[str]:
    """A user's FULL permission set: ``ROLE_PERMISSIONS[role]`` (the unchanged admin/user
    access tier) unioned with one ``department_permission(code)`` per department the user
    belongs to (``rag_app.db.models.UserDepartment``). The single place every future caller
    should read a user's complete permissions from, rather than re-deriving the union
    inline at each call site.

    DA-21-B-9: an ``is_demo`` placeholder department grants NOTHING (no ``docs:demo``) --
    it exists only so every account has a department (T21.1.4), and a demo account must get
    403 on every company document. Decided by the row's flag, never by its code, so a
    renamed placeholder stays inert."""
    granted = set(ROLE_PERMISSIONS.get(role, frozenset()))
    granted.update(department_permission(d.code) for d in departments if not d.is_demo)
    return frozenset(granted)


def require_permission(
    permission: str, *, route: tuple[str, str] | None = None, matrix: bool = True
) -> Callable[..., User]:
    """FastAPI dependency factory: 403 unless the caller's role is granted ``permission``.

    Deny-by-default (no permission means no access) and fail-closed on an unknown
    permission (see module docstring) -- both checked at REQUEST time, inside the returned
    dependency, so every call is covered, not just the ones exercised when the route was
    defined.

    ``route=(method, path)`` registers this call into ``DECLARED_PERMISSION_ROUTES``
    (T12.5.2, the route walker) -- pass it from every real route (not from a throwaway
    dependency built only for a test). ``matrix=False`` (T12.3.6's bare-probe limitation,
    see ``PROTECTED_ROUTES``'s docstring) keeps it OUT of the tampering matrix while still
    registering it for the walker -- pass it for an ordinary route that needs a body and/or
    a CSRF token to call for real (chat, conversations, MFA enrol/confirm/step-up); leave
    the default ``True`` for an admin-grade route a bare GET/empty-POST can safely probe.
    """
    if permission not in ALL_PERMISSIONS:
        logger.warning(
            "require_permission(%r): not in ROLE_PERMISSIONS -- every role is denied", permission
        )
    if route is not None:
        _register(route[0], route[1], permission, requires_mfa=False, matrix=matrix)

    # B008 (ruff): `Depends(...)` as a literal default is the standard FastAPI idiom (not the
    # mutable-call bugbear B008 is really about); needed here, unlike `api.deps.SessionDep`'s
    # `Annotated` form, so a direct non-FastAPI call with NO `session=` still has a usable
    # default to fall back on (see the module docstring).
    def _dependency(
        user: CurrentUserDep,
        session: Session = Depends(get_session),  # noqa: B008
    ) -> User:
        granted = ROLE_PERMISSIONS.get(user.role, frozenset())
        if permission not in ALL_PERMISSIONS or permission not in granted:
            record_authz_denied(
                session, user_id=user.id, target=permission, result="permission_denied"
            )
            raise HTTPException(status.HTTP_403_FORBIDDEN, "forbidden")
        return user

    return _dependency


def require_role(
    role: str, *, route: tuple[str, str] | None = None, matrix: bool = True
) -> Callable[..., User]:
    """Thin alias over ``require_permission`` (T12.3.2b): ``require_role("admin")`` is
    exactly ``require_permission("admin:read")``. Kept for role-level placeholder checks
    (``/admin/ping``); a route protecting real admin data should name its own permission."""
    permission = _ROLE_BASE_PERMISSION.get(role)
    if permission is None:
        logger.warning("require_role(%r): not a known role -- every role is denied", role)
        permission = f"__unknown_role__:{role}"
    return require_permission(permission, route=route, matrix=matrix)


def require_permission_and_mfa(
    permission: str, *, route: tuple[str, str] | None = None, matrix: bool = True
) -> Callable[..., User]:
    """Admin-grade routes (T12.3.5): ``permission`` AND MFA set AND still fresh on THIS
    session (``sessions.mfa_verified_at`` now decays on its own after
    ``MFA_STEP_UP_TTL_MINUTES``, T15.2.7/DEBT-055b -- DA-13-C-5's original gap, "there is no
    step-up TTL, only logout/rotation/a fresh session ever clears it", is closed: the TTL
    check lives inside ``sessions.mfa_verified_at`` itself, so every reader of it, including
    ``rag_app.api.auth.get_current_user`` (which puts the result on
    ``request.state.mfa_verified_at``) benefits without a separate check here). Cookie
    authentication is the only path (T12.5.3) -- no session cookie means no server-side
    session, so there is nothing to have stepped up.

    ``base`` is called EXPLICITLY in the body (not composed via a nested ``Depends``) so the
    permission check and the MFA check are both exercised by a single, direct call to the
    returned dependency -- in production (FastAPI resolves ``user: CurrentUserDep`` once and
    reuses it) and in a unit test that calls the dependency directly with a fake user/request.
    """
    # No route= on this inner call -- registered below instead, with requires_mfa=True and
    # this call's own matrix= (the inner call's default would register it wrong otherwise).
    base = require_permission(permission)
    if route is not None:
        _register(route[0], route[1], permission, requires_mfa=True, matrix=matrix)

    def _dependency(
        user: CurrentUserDep,
        http: Request,
        session: Session = Depends(get_session),  # noqa: B008
    ) -> User:
        checked = base(user, session)
        if getattr(http.state, "mfa_verified_at", None) is None:
            record_authz_denied(session, user_id=user.id, target=permission, result="mfa_required")
            raise HTTPException(status.HTTP_403_FORBIDDEN, "MFA step-up required")
        return checked

    return _dependency


@dataclass(frozen=True)
class OwnedRoute:
    """One route that loads a user-owned object by a path-parameter id and must 404 (never
    403 -- no existence leak, API-1/OWASP-A01) for anyone but the owner. The input to the
    T15.1.1 generated ownership suite (``backend/tests/security/test_ownership_suite.py``).
    Populated by ``declare_owned_route``, called next to the route's OWN
    ``require_permission(..., route=...)`` declaration -- e.g.
    ``rag_app.api.conversations`` -- so a future owned-object route on an already-supported
    object kind is picked up automatically (T15.1.1's literal Done-when), the same pattern
    ``PROTECTED_ROUTES``/``DECLARED_PERMISSION_ROUTES`` already use. A genuinely NEW object
    KIND still needs its own object-factory entry in the test suite -- synthesising an
    arbitrary future model's valid row generically is out of scope (documented boundary,
    see that file's module docstring)."""

    method: str
    path: str
    id_param: str


OWNED_OBJECT_ROUTES: list[OwnedRoute] = []


def declare_owned_route(method: str, path: str, id_param: str) -> None:
    """Register ``method path`` as loading a user-owned object keyed by the path parameter
    named ``id_param`` -- called once, at route-definition time (module import), next to
    that route's own ``require_permission(..., route=(method, path))`` call. Registration
    only: this performs no check itself (the route's own ownership-lookup helper, e.g.
    ``rag_app.api.conversations._get_owned_conversation``, still does the real 404), it only
    makes the route visible to the generated T15.1.1 suite."""
    OWNED_OBJECT_ROUTES.append(OwnedRoute(method, path, id_param))
