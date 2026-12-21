"""T21.1.2 (block 21-B): the department-permission helpers in ``rag_app.authz`` -- pure
functions, no database needed. See ``backend/tests/security/test_admin_departments.py`` for
the route-level/four-eyes coverage and the migration's own seed data."""

from __future__ import annotations

from rag_app.authz import ROLE_PERMISSIONS, department_permission, effective_permissions


def test_department_permission_is_a_simple_prefix_template() -> None:
    assert department_permission("hr") == "docs:hr"
    assert department_permission("engineering") == "docs:engineering"
    # Domain-agnostic (user 2026-12-21): works for ANY code, never a fixed set of names.
    assert department_permission("a-future-department") == "docs:a-future-department"


def test_effective_permissions_unions_role_and_department_permissions() -> None:
    granted = effective_permissions("user", ["hr", "engineering"])
    assert granted == ROLE_PERMISSIONS["user"] | {"docs:hr", "docs:engineering"}


def test_effective_permissions_with_no_departments_is_just_the_role_set() -> None:
    assert effective_permissions("admin", []) == ROLE_PERMISSIONS["admin"]


def test_effective_permissions_with_an_unknown_role_grants_nothing_but_departments() -> None:
    # Same "deny by default" spirit as ROLE_PERMISSIONS.get(role, frozenset()) elsewhere in
    # this module -- an unknown role never raises here, it just contributes no role-level
    # permissions (the caller's own require_permission still fails closed on the role).
    assert effective_permissions("not-a-role", ["demo"]) == frozenset({"docs:demo"})
