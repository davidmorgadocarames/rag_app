"""Fail-closed ownership coverage walker (DA-15-A-1 fix): the project plan's section 15.1
(~line 1314) specifies "Ownership suite generated from the route walker (every route with an
object ID ... new routes picked up automatically)". `rag_app.authz.OWNED_OBJECT_ROUTES` /
`declare_owned_route` (T15.1.1) is, by itself, a purely OPT-IN registry: `test_ownership_suite.py`
only iterates routes already registered there -- a future route with an owned-object path
parameter (e.g. a new `conversation` route, or a new object kind) that forgets its
`declare_owned_route(...)` call is silently invisible to that suite. Nothing failed.

This file closes that gap the SAME way `test_route_walker.py` closes the analogous gap for
auth/permission/rate-limit: it walks every route this app actually mounts (`rag_app.features.
iter_routes`, the same flattening helper, for the same FastAPI `_IncludedRouter` reason
documented there) and FAILS when a mounted route has an id-like path parameter (``{..._id}``
etc.) that is neither in `OWNED_OBJECT_ROUTES` nor on the explicit, closed
`NOT_OWNED_OBJECT_ALLOWLIST` below -- same pattern as that file's `PUBLIC_ALLOWLIST`: a reviewed
exception named route by route, with a reason, never a wildcard.

No database needed: this only inspects route objects (``create_app()`` + a plain FastAPI app for
the self-tests), the same no-DB style as `test_route_walker.py` and `test_ownership_registry.py`.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute

from rag_app.api.app import create_app
from rag_app.authz import OWNED_OBJECT_ROUTES, declare_owned_route
from rag_app.features import iter_routes

pytestmark = pytest.mark.security

_SKIPPED_METHODS = {"HEAD", "OPTIONS"}

_ID_PARAM_RE = re.compile(r"\{(\w+)\}")

# Routes with an id-like path parameter that are deliberately NOT a per-requester owned
# object -- a CLOSED set (same discipline as test_route_walker.py's PUBLIC_ALLOWLIST): a
# genuine exception is added here on purpose, by exact (method, path), with a reason, never
# matched by a wildcard/prefix.
NOT_OWNED_OBJECT_ALLOWLIST: frozenset[tuple[str, str]] = frozenset(
    {
        # Admin-only action on ANY user's erasure request in the DSAR queue, by design --
        # not a per-requester ownership check: `admin:users` + MFA step-up gates WHO may
        # call it (proven by test_ownership_function_level.py's generated 403 suite for
        # every `matrix=False` admin route), not WHICH `request_id`. An admin is expected to
        # retry/purge any request in the queue; a 404 for "not my own erasure request" would
        # be meaningless here -- there is no "owner" among admins to compare against.
        ("POST", "/admin/erasure/{request_id}/purge-now"),
        ("POST", "/admin/erasure/{request_id}/retry"),
        # Admin-only defence-lab probe run (T13.3.1/T13.J4-fix): `probe_id` selects WHICH
        # built-in lab probe to execute, not a per-user database row -- there is no "owner"
        # at all, let alone a second user's. Same `admin:users` + MFA gate, same generated
        # 403 suite.
        ("POST", "/admin/lab/run/{probe_id}"),
        # T15.9.4 (DEC-072 = D1): admin-only revoke of ANY invite link, by design -- same
        # shape as the erasure actions above: `admin:users` + MFA step-up gates WHO may call
        # it, not WHICH `invite_id`. An invite has no per-requester "owner" among admins to
        # compare against (any admin may revoke any invite); see
        # backend/tests/security/test_invites.py for its own 404/409-free coverage.
        ("POST", "/admin/invites/{invite_id}/revoke"),
        # T15.14.1 (block 15-switches-be): admin-only clear of ANY emergency switch/rollout
        # row, by design -- same shape as the erasure/invite actions above: `admin:users` +
        # MFA step-up gates WHO may call it, not WHICH `switch_id`. A switch is a global
        # operational control (e.g. "chat:pause_all", "rollout:<feature_id>"), never a
        # per-requester owned object -- there is no "owner" among admins to compare against.
        ("DELETE", "/admin/switches/{switch_id}"),
        # T15.19.2 (block inactive-accounts): admin-only reactivate of ANY deactivated
        # account, by design -- same shape as the erasure/invite/switch actions above:
        # `admin:users` + MFA step-up gates WHO may call it, not WHICH `user_id`. An admin is
        # expected to reactivate any account in the "expiring accounts" list; there is no
        # "owner" among admins to compare against.
        ("POST", "/admin/inactive/accounts/{user_id}/reactivate"),
        # T15.15.1 (block 15-reqpanel-be): admin-only action on ANY request_log row, by
        # design -- same shape as the erasure/invite/switch actions above: `admin:users` +
        # MFA step-up gates WHO may call it, not WHICH `request_id`. The row only names
        # which user/IP/feature the action targets; there is no "owner" among admins to
        # compare against.
        ("POST", "/admin/requests/{request_id}/actions"),
        # T17.3b.6 (block docgen-bucket, dormant/X13): admin-only view/edit of ANY account's
        # document-request token bucket, same shape as the reactivate/switch actions above --
        # `admin:read`/`admin:users` (+ MFA step-up, + CSRF on the PUT) gates WHO may call it,
        # not WHICH `user_id`; `user_id` names the TARGET account being configured, never the
        # requester's own resource, so there is no "owner" among admins to compare against.
        ("GET", "/admin/doc-bucket/{user_id}"),
        ("PUT", "/admin/doc-bucket/{user_id}/{channel}"),
        # T21.1.3 (block 21-B): admin-only department assignment/approval/removal on ANY
        # user, same shape as the reactivate/switch actions above -- `admin:users` + MFA
        # step-up gates WHO may call it, not WHICH `user_id`; `user_id` names the TARGET
        # account being managed, never the requester's own resource (self-assignment and
        # self-approval are refused separately, 403, by the route itself -- a different
        # check from "is this id owned by the caller").
        ("POST", "/admin/users/{user_id}/departments"),
        ("POST", "/admin/users/{user_id}/departments/{department_id}/approve"),
        ("DELETE", "/admin/users/{user_id}/departments/{department_id}"),
        # ASVS V6.4.4: admin-assisted MFA reset on ANY user, same
        # shape as the department actions above -- `admin:users` + MFA step-up gates WHO
        # may call it, not WHICH `user_id`/`request_id`; `user_id` names the TARGET account
        # (self-request and self-approval are refused separately, 403, by the route itself).
        ("POST", "/admin/users/{user_id}/mfa-reset/request"),
        ("POST", "/admin/users/{user_id}/mfa-reset/{request_id}/approve"),
        ("POST", "/admin/users/{user_id}/mfa-reset/{request_id}/cancel"),
    }
)


def _id_params(path: str) -> set[str]:
    """Every ``{name}`` path parameter in ``path`` -- every one currently in this app happens
    to be an object/resource id (``conversation_id``, ``request_id``, ``probe_id``); this is
    deliberately not narrowed to a ``*_id`` suffix so a future non-``_id``-named id parameter
    is not silently exempt."""
    return set(_ID_PARAM_RE.findall(path))


def _unregistered(
    routes: Iterable[tuple[str, str]],
    owned_keys: set[tuple[str, str]],
    allowlist: frozenset[tuple[str, str]],
) -> list[tuple[str, str]]:
    """The walker's actual rule, factored out so the self-tests below can prove it has teeth
    without needing a real mounted app for every case -- same factoring as
    ``test_route_walker.py``'s ``_problems``/``_walk``."""
    problems: list[tuple[str, str]] = []
    for method, path in routes:
        if not _id_params(path):
            continue
        if (method, path) in owned_keys:
            continue
        if (method, path) in allowlist:
            continue
        problems.append((method, path))
    return problems


def _mounted_routes_with_id_params(app: FastAPI) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for route in iter_routes(app):
        if not isinstance(route, APIRoute):
            continue
        for method in (route.methods or set()) - _SKIPPED_METHODS:
            if _id_params(route.path):
                found.append((method, route.path))
    return found


def test_every_mounted_route_with_an_id_path_param_is_owned_or_allowlisted() -> None:
    app = create_app()
    with_id_params = _mounted_routes_with_id_params(app)
    # Non-vacuous floor (same discipline test_ownership_suite.py/test_ownership_function_level.py
    # already use, see DA-15-A's "no vacuous-pass risk found" note): an empty list here would
    # mean route discovery broke, not that every route is fine.
    assert with_id_params, (
        "no mounted route has an id-like path parameter -- route discovery may be broken"
        " (iter_routes/APIRoute filtering changed?)"
    )
    owned_keys = {(route.method, route.path) for route in OWNED_OBJECT_ROUTES}
    unregistered = _unregistered(with_id_params, owned_keys, NOT_OWNED_OBJECT_ALLOWLIST)
    assert not unregistered, (
        "these mounted routes have an id-like path parameter but are neither registered in"
        " rag_app.authz.OWNED_OBJECT_ROUTES (call declare_owned_route(...) next to their"
        " require_permission(route=...) declaration if they load a per-user owned object) nor"
        " on NOT_OWNED_OBJECT_ALLOWLIST above (add them there, with a reviewed reason, if they"
        " genuinely are not a per-requester ownership check):\n"
        + "\n".join(f"{method} {path}" for method, path in unregistered)
    )


def test_an_unregistered_owned_object_route_is_caught() -> None:
    """Negative control (self-test): proves the walker above is not a no-op, the same way
    ``test_route_walker.py::test_an_undeclared_route_fails_the_walker`` proves its own walker
    has teeth. A toy route with an id-like path parameter, mounted on a throwaway FastAPI app,
    never declared via ``declare_owned_route`` and not on the allow-list, must be reported.
    Nothing module-level is touched (a local app + local tuples only), so there is nothing to
    clean up."""
    app = FastAPI()

    @app.get("/toys/{toy_id}")
    def toy_probe(toy_id: str) -> dict[str, str]:
        return {"toy_id": toy_id}

    with_id_params = _mounted_routes_with_id_params(app)
    assert with_id_params == [("GET", "/toys/{toy_id}")]

    unregistered = _unregistered(
        with_id_params, owned_keys=set(), allowlist=NOT_OWNED_OBJECT_ALLOWLIST
    )
    assert unregistered == [("GET", "/toys/{toy_id}")]


def test_declaring_the_toy_route_clears_the_failure_and_cleans_up_after_itself() -> None:
    """Round-trip proof: the SAME toy route the test above flags stops being flagged the
    moment it calls ``declare_owned_route`` -- exactly the fix a real new route would apply --
    and the toy registration is removed again afterwards (``try``/``finally``) so it can never
    leak into the real suite's matrix, same discipline as
    ``test_ownership_registry.py::test_declare_owned_route_appends_exactly_one_entry``."""
    toy = ("GET", "/toys/{toy_id}")
    before = len(OWNED_OBJECT_ROUTES)
    declare_owned_route(toy[0], toy[1], "toy_id")
    try:
        owned_keys = {(route.method, route.path) for route in OWNED_OBJECT_ROUTES}
        assert not _unregistered([toy], owned_keys, NOT_OWNED_OBJECT_ALLOWLIST)
    finally:
        assert len(OWNED_OBJECT_ROUTES) == before + 1  # never silently pop the wrong entry
        OWNED_OBJECT_ROUTES.pop()
    assert len(OWNED_OBJECT_ROUTES) == before  # no toy entry leaked into the real matrix


def test_a_route_on_the_allowlist_is_not_flagged_even_though_unregistered() -> None:
    """Proves the allow-list branch itself has teeth (not just the registry branch above):
    every entry in NOT_OWNED_OBJECT_ALLOWLIST is, by construction, NOT in OWNED_OBJECT_ROUTES
    today -- confirms it is the allowlist membership, not an accidental registration, that
    clears the failure."""
    owned_keys = {(route.method, route.path) for route in OWNED_OBJECT_ROUTES}
    for method, path in NOT_OWNED_OBJECT_ALLOWLIST:
        assert (method, path) not in owned_keys, (
            f"{method} {path} is on NOT_OWNED_OBJECT_ALLOWLIST AND registered in"
            " OWNED_OBJECT_ROUTES -- remove it from one of the two, it cannot be both"
        )
        assert not _unregistered([(method, path)], owned_keys, NOT_OWNED_OBJECT_ALLOWLIST)
