"""DA-15-modular-3: the route walker, the ownership walker and the tamper matrix must also
run against the PREVIEW-ALL shape (`create_app(preview_all=True)`), not only the normal
prod shape -- "two test shapes" (`docs/DORMANT_FEATURES.md`) means a dormant feature's own
route, once previewed, is held to exactly the same bar as a real feature's.

Deliberately self-contained (does not import from `backend/tests/security/test_route_walker.py`
/`test_ownership_route_walker.py`/`test_client_tampering.py` -- no precedent in this repo for
one test file importing another, and those three files are outside this block's `touches`):
each check below re-implements the SAME small rule those files already enforce for the prod
shape, against `preview_all=True` instead. A regression in either shape's walker logic is
still caught by its own, more complete file; this file's only job is proving the PREVIEW-ALL
shape is not a blind spot."""

from __future__ import annotations

import re
from typing import Any

import pytest
from fastapi.routing import APIRoute

from rag_app.api.app import create_app
from rag_app.api.auth import get_current_user
from rag_app.api.deps import RATE_LIMIT_DEPENDENCIES
from rag_app.authz import DECLARED_PERMISSION_ROUTES, OWNED_OBJECT_ROUTES, PROTECTED_ROUTES
from rag_app.features import iter_routes

pytestmark = pytest.mark.security

_SKIPPED_METHODS = {"HEAD", "OPTIONS"}
_ID_PARAM_RE = re.compile(r"\{(\w+)\}")

# Same closed allow-list discipline as test_route_walker.py's PUBLIC_ALLOWLIST -- the handful
# of routes that are genuinely public even previewed.
_PUBLIC_ALLOWLIST: frozenset[tuple[str, str]] = frozenset(
    {
        ("GET", "/health"),
        ("GET", "/health/ready"),
        ("GET", "/wake"),
        ("POST", "/auth/register"),
        ("POST", "/auth/login"),
        ("POST", "/auth/logout"),
        ("POST", "/auth/verify"),
        ("POST", "/auth/resend-verification"),
        ("POST", "/auth/forgot-password"),
        ("POST", "/auth/reset"),
        ("POST", "/csp-report"),
        # Optional SSO (dormant/X13): the IdP redirect round trip is unauthenticated
        # by design (there is no session yet) -- same reasoning as /auth/login above.
        ("GET", "/auth/sso/login"),
        ("GET", "/auth/sso/callback"),
        ("GET", "/docs"),
        ("GET", "/redoc"),
        ("GET", "/openapi.json"),
    }
)

# Same closed exception list as test_ownership_route_walker.py's NOT_OWNED_OBJECT_ALLOWLIST.
_NOT_OWNED_OBJECT_ALLOWLIST: frozenset[tuple[str, str]] = frozenset(
    {
        ("POST", "/admin/erasure/{request_id}/purge-now"),
        ("POST", "/admin/erasure/{request_id}/retry"),
        ("POST", "/admin/lab/run/{probe_id}"),
        ("POST", "/admin/invites/{invite_id}/revoke"),
        # T15.14.1 (block 15-switches-be): see test_ownership_route_walker.py's own copy of
        # this entry for the full reason (admin-only, no per-requester owner).
        ("DELETE", "/admin/switches/{switch_id}"),
        # T15.19.2 (block inactive-accounts): see test_ownership_route_walker.py's own copy
        # of this entry for the full reason (admin-only, no per-requester owner).
        ("POST", "/admin/inactive/accounts/{user_id}/reactivate"),
        # T15.15.1 (block 15-reqpanel-be): see test_ownership_route_walker.py's own copy of
        # this entry for the full reason (admin-only, no per-requester owner).
        ("POST", "/admin/requests/{request_id}/actions"),
        # T17.3b.6 (block docgen-bucket, dormant/X13): see test_ownership_route_walker.py's
        # own copy of these two entries for the full reason (admin-only, no per-requester
        # owner -- `user_id` names the target account being configured, never the requester).
        ("GET", "/admin/doc-bucket/{user_id}"),
        ("PUT", "/admin/doc-bucket/{user_id}/{channel}"),
        # T21.1.3 (block 21-B): see test_ownership_route_walker.py's own copy of these three
        # entries for the full reason (admin-only, no per-requester owner).
        ("POST", "/admin/users/{user_id}/departments"),
        ("POST", "/admin/users/{user_id}/departments/{department_id}/approve"),
        ("DELETE", "/admin/users/{user_id}/departments/{department_id}"),
        # Optional SSO (dormant/X13): the claim->department mapping table is
        # admin-only, no per-requester owner (`mapping_id` names a mapping ROW, never an
        # account) -- same shape as the switches delete route above.
        ("DELETE", "/admin/sso/group-map/{mapping_id}"),
    }
)


def _collect_calls(dependant: Any) -> set[Any]:
    calls: set[Any] = set()
    if dependant.call is not None:
        calls.add(dependant.call)
    for sub in dependant.dependencies:
        calls |= _collect_calls(sub)
    return calls


def test_route_walker_rule_holds_in_preview_all_shape() -> None:
    """Every non-public route mounted with preview_all=True -- including the normally-dormant
    dummy-feature route -- still declares auth + a permission + a rate limit."""
    app = create_app(preview_all=True)
    failures: list[str] = []
    for route in iter_routes(app):
        if not isinstance(route, APIRoute):
            continue
        for method in (route.methods or set()) - _SKIPPED_METHODS:
            if (method, route.path) in _PUBLIC_ALLOWLIST:
                continue
            calls = _collect_calls(route.dependant)
            problems = []
            if get_current_user not in calls:
                problems.append("no auth")
            if (method, route.path) not in DECLARED_PERMISSION_ROUTES:
                problems.append("no permission")
            if not calls & RATE_LIMIT_DEPENDENCIES:
                problems.append("no rate limit")
            if problems:
                failures.append(f"{method} {route.path}: {', '.join(problems)}")
    assert not failures, "\n".join(failures)


def test_route_walker_rule_sees_the_dormant_dummy_feature_route_when_previewed() -> None:
    """Non-vacuous floor: the preview-all walk above must have actually SEEN the dummy
    feature's route (proving it is not silently skipped) -- never mounted at all in the prod
    shape, by design (T15.10.1's own done-when)."""
    preview_app = create_app(preview_all=True)
    prod_app = create_app()
    preview_paths = {
        route.path for route in iter_routes(preview_app) if isinstance(route, APIRoute)
    }
    prod_paths = {route.path for route in iter_routes(prod_app) if isinstance(route, APIRoute)}
    assert "/dummy-feature/ping" in preview_paths
    assert "/dummy-feature/ping" not in prod_paths


def test_ownership_walker_rule_holds_in_preview_all_shape() -> None:
    app = create_app(preview_all=True)
    owned_keys = {(route.method, route.path) for route in OWNED_OBJECT_ROUTES}
    with_id_params: list[tuple[str, str]] = []
    for route in iter_routes(app):
        if not isinstance(route, APIRoute):
            continue
        for method in (route.methods or set()) - _SKIPPED_METHODS:
            if _ID_PARAM_RE.findall(route.path):
                with_id_params.append((method, route.path))
    assert with_id_params, "route discovery may be broken -- no id-param route found"
    unregistered = [
        key
        for key in with_id_params
        if key not in owned_keys and key not in _NOT_OWNED_OBJECT_ALLOWLIST
    ]
    assert not unregistered, unregistered


def test_tamper_unauthenticated_access_is_still_denied_in_preview_all_shape() -> None:
    """The tamper matrix's own floor (DA-15-modular-3): an unauthenticated caller must never
    get a 200 on a protected route, in EITHER shape -- previewing dormant features must
    never accidentally widen what an anonymous caller can reach."""
    app = create_app(preview_all=True)
    mounted = {
        (method, route.path)
        for route in iter_routes(app)
        if isinstance(route, APIRoute)
        for method in route.methods or set()
    }
    mounted_protected = [r for r in PROTECTED_ROUTES if (r.method, r.path) in mounted]
    assert mounted_protected, "no protected route mounted in preview-all -- discovery broken"
    from fastapi.testclient import TestClient

    client = TestClient(app, base_url="https://testserver")
    for route in mounted_protected:
        response = client.request(route.method, route.path)
        assert response.status_code in (401, 403), (route.method, route.path, response.status_code)
