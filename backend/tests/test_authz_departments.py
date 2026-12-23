"""T21.1.2 (block 21-B): the department-permission helpers in ``rag_app.authz`` -- pure
functions, no database needed. See ``backend/tests/security/test_admin_departments.py`` for
the route-level/four-eyes coverage and the migration's own seed data."""

from __future__ import annotations

from rag_app.authz import ROLE_PERMISSIONS, department_permission, effective_permissions
from rag_app.db.models import Department


def _dept(code: str, *, is_demo: bool = False) -> Department:
    return Department(code=code, name=code.title(), is_demo=is_demo, requires_approval=False)


def test_department_permission_is_a_simple_prefix_template() -> None:
    assert department_permission("hr") == "docs:hr"
    assert department_permission("engineering") == "docs:engineering"
    # Domain-agnostic (user 2026-12-21): works for ANY code, never a fixed set of names.
    assert department_permission("a-future-department") == "docs:a-future-department"


def test_effective_permissions_unions_role_and_department_permissions() -> None:
    granted = effective_permissions("user", [_dept("hr"), _dept("engineering")])
    assert granted == ROLE_PERMISSIONS["user"] | {"docs:hr", "docs:engineering"}


def test_effective_permissions_with_no_departments_is_just_the_role_set() -> None:
    assert effective_permissions("admin", []) == ROLE_PERMISSIONS["admin"]


def test_effective_permissions_with_an_unknown_role_grants_nothing_but_departments() -> None:
    # Same "deny by default" spirit as ROLE_PERMISSIONS.get(role, frozenset()) elsewhere in
    # this module -- an unknown role never raises here, it just contributes no role-level
    # permissions (the caller's own require_permission still fails closed on the role).
    assert effective_permissions("not-a-role", [_dept("sales")]) == frozenset({"docs:sales"})


def test_the_demo_placeholder_department_grants_no_document_permission() -> None:
    # DA-21-B-9: decided by the is_demo FLAG, not the code -- a placeholder under any name
    # stays inert, and a real department named "demo" would still grant docs:demo.
    demo_only = effective_permissions("user", [_dept("demo", is_demo=True)])
    assert demo_only == ROLE_PERMISSIONS["user"]
    mixed = effective_permissions("user", [_dept("visitors", is_demo=True), _dept("hr")])
    assert mixed == ROLE_PERMISSIONS["user"] | {"docs:hr"}


def test_every_admin_route_requires_mfa_step_up() -> None:
    # DA-21-B-1 walker: no /admin/* route may be declared without step-up (no allow-list
    # needed today -- add an explicit, justified entry here if one ever must be exempt).
    import rag_app.api.app  # noqa: F401  (registers every route's permission declaration)
    from rag_app.authz import DECLARED_ROUTE_REQUIRES_MFA

    admin_routes = {
        k: v for k, v in DECLARED_ROUTE_REQUIRES_MFA.items() if k[1].startswith("/admin")
    }
    assert ("GET", "/admin/users") in admin_routes
    assert [k for k, needs_mfa in admin_routes.items() if not needs_mfa] == []
