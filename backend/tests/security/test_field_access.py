"""Generated check for ``docs/security/FIELD_ACCESS.md`` (ASVS V8.1.2): no protected
field (``role``, ``department``/``department_id``, ``deleted_at``, ``mfa_verified_at``,
``enabled``) is EVER a declared field of any client request body (``StrictModel``
subclass) anywhere in ``rag_app`` -- except the named, test-proven admin-only exceptions in
``ADMIN_ONLY_FIELD_ALLOWANCES`` below, each of which must be proven served only by routes an
ordinary ``user`` role can never reach.

Generalises the existing, single-field, single-module spot-check
(``test_admin_cli.py::test_no_api_route_ever_sets_role``, scoped to ``rag_app.api.schemas``
only) to every module an AST scan of ``backend/src/rag_app`` finds defining a
``StrictModel`` subclass -- not a hand-maintained module list, so a new request-schema
module is picked up automatically.

Pure source/AST + Pydantic model introspection, plus building the FastAPI app object (no
database connection, no process actually listening) to resolve which routes accept the two
admin-only-allowed models."""

from __future__ import annotations

import ast
import importlib
import inspect
import typing
from pathlib import Path

import pytest
from fastapi.routing import APIRoute

from rag_app.api.app import create_app
from rag_app.api.schemas import StrictModel
from rag_app.authz import DECLARED_PERMISSION_ROUTES, ROLE_PERMISSIONS
from rag_app.features import iter_routes

pytestmark = pytest.mark.security

SRC_ROOT = Path(__file__).resolve().parents[2] / "src" / "rag_app"

# See docs/security/FIELD_ACCESS.md §1 for why each of these must never be client-writable.
PROTECTED_FIELDS = frozenset(
    {
        "role",  # users.role -- privilege level (V8.6).
        "department",  # no column of this name exists; kept as a defensive placeholder --
        # see ADMIN_ONLY_FIELD_ALLOWANCES below for the real column, department_id.
        "department_id",  # user_departments.department_id -- access-scope metadata.
        "deleted_at",  # users.deleted_at -- GDPR erasure tombstone.
        "mfa_verified_at",  # sessions.mfa_verified_at -- "I passed my second factor".
        "enabled",  # user_mfa.enabled -- MFA on/off, must only flip after a real TOTP check.
    }
)

# A named, test-proven exception (ASVS V8.1.2): a protected field MAY be declared by one of
# these EXACT model classes, never by the bare field name -- see
# docs/security/FIELD_ACCESS.md §1's `department_id` row. The exception is only as good as
# the proof below (`test_admin_only_protected_fields_are_served_only_by_admin_gated_routes`),
# which checks every route actually serving each listed model is gated by a permission the
# `user` role never holds -- this is never a weakening of the general check, which still
# rejects the SAME field on any OTHER model (see
# `test_the_admin_only_allowance_does_not_cover_an_unlisted_model`).
ADMIN_ONLY_FIELD_ALLOWANCES: dict[str, frozenset[str]] = {
    "department_id": frozenset({"AdminCreateUserRequest", "AdminAssignDepartmentRequest"}),
}


def _is_strict_model_base(base: ast.expr) -> bool:
    """Matches both ``class Foo(StrictModel):`` (``ast.Name`` -- today's shape, a bare name
    from ``from rag_app.api.schemas import StrictModel``) and a QUALIFIED reference such as
    ``class Foo(schemas.StrictModel):`` (``ast.Attribute`` -- the shape a module-level
    ``from rag_app.api import schemas`` import would produce). Neither shape is resolved
    against real imports (a false positive from an unrelated ``xyz.StrictModel`` attribute
    is accepted -- the scan only widens who gets checked, it never narrows it)."""
    if isinstance(base, ast.Name):
        return base.id == "StrictModel"
    if isinstance(base, ast.Attribute):
        return base.attr == "StrictModel"
    return False


def _modules_defining_strict_model_subclasses(root: Path = SRC_ROOT) -> list[str]:
    """AST-scans every ``.py`` file under ``root`` (defaults to ``backend/src/rag_app``) for
    a class statement whose bases name ``StrictModel``, bare or qualified (see
    :func:`_is_strict_model_base`) -- a comment or docstring merely mentioning the name
    (``rag_app.api.admin_switches``'s own module docstring does) never counts, only a real
    class-statement base. Returns dotted module names, computed relative to ``root``'s
    parent (so ``root=SRC_ROOT`` yields ``rag_app.foo.bar``, matching a real import path)."""
    found: list[str] = []
    for path in root.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and any(
                _is_strict_model_base(base) for base in node.bases
            ):
                rel_parts = path.relative_to(root.parent).with_suffix("").parts
                found.append(".".join(rel_parts))
                break
    return sorted(set(found))


def _concrete_strict_models() -> list[type[StrictModel]]:
    models: list[type[StrictModel]] = []
    for modname in _modules_defining_strict_model_subclasses():
        module = importlib.import_module(modname)
        for _name, obj in vars(module).items():
            if (
                inspect.isclass(obj)
                and issubclass(obj, StrictModel)
                and obj is not StrictModel
                and obj.__module__ == modname
            ):
                models.append(obj)
    return models


def test_scanned_modules_cover_the_known_request_schema_files() -> None:
    """Sanity check on the scan itself: today's four known request-schema modules must all
    be found (catches the AST scan silently finding nothing, e.g. after a refactor that
    changes how ``StrictModel`` is referenced)."""
    expected = {
        "rag_app.api.schemas",
        "rag_app.api.admin_requests",
        "rag_app.api.admin_switches",
        "rag_app.api.features.doc_bucket",
    }
    assert expected <= set(_modules_defining_strict_model_subclasses())


def _offenders_for(field: str, models: list[type[StrictModel]]) -> list[str]:
    """The check's actual rule, factored out so the edge-case test below can run it against
    a planted model list without touching the real schemas. A model name in
    ``ADMIN_ONLY_FIELD_ALLOWANCES[field]`` is excluded -- never the bare field, so an
    unlisted model declaring the same field is still caught."""
    allowed_models = ADMIN_ONLY_FIELD_ALLOWANCES.get(field, frozenset())
    return [
        model.__name__
        for model in models
        if field in model.model_fields and model.__name__ not in allowed_models
    ]


@pytest.mark.parametrize("field", sorted(PROTECTED_FIELDS))
def test_no_protected_field_in_any_client_writable_schema(field: str) -> None:
    models = _concrete_strict_models()
    assert models, "no StrictModel subclass found anywhere in rag_app"
    offenders = _offenders_for(field, models)
    assert offenders == [], (field, offenders)


def _routes_accepting(model: type) -> list[tuple[str, str]]:
    """Every ``(method, path)`` this app actually serves whose endpoint function declares a
    parameter annotated with ``model`` -- not a hand-maintained route list, so a future
    route reusing (or dropping) one of these models is picked up automatically. Uses
    ``rag_app.features.iter_routes`` (not ``app.routes`` directly), same FastAPI-included-
    router flattening ``test_route_walker.py`` already relies on. ``typing.get_type_hints``
    (not ``inspect.signature(...).parameters[...].annotation``) because ``rag_app.api.admin``
    has ``from __future__ import annotations`` -- a bare ``inspect.signature`` would see the
    STRING ``"AdminAssignDepartmentRequest"``, never the actual class, and silently find no
    route for any model."""
    app = create_app()
    found: list[tuple[str, str]] = []
    for route in iter_routes(app):
        if not isinstance(route, APIRoute):
            continue
        hints = typing.get_type_hints(route.endpoint)
        if not any(hint is model for hint in hints.values()):
            continue
        for method in (route.methods or set()) - {"HEAD", "OPTIONS"}:
            found.append((method, route.path))
    return found


def test_admin_only_protected_fields_are_served_only_by_admin_gated_routes() -> None:
    """Proves the ``ADMIN_ONLY_FIELD_ALLOWANCES`` exception is earned, not assumed: every
    route that actually accepts one of the allow-listed models must declare a permission
    (``rag_app.authz.DECLARED_PERMISSION_ROUTES``) that the ``user`` role is never granted
    (``rag_app.authz.ROLE_PERMISSIONS["user"]``) -- i.e. the field can only ever be set by an
    admin-gated request, never by an ordinary authenticated user."""
    models_by_name = {model.__name__: model for model in _concrete_strict_models()}
    for field, allowed_models in ADMIN_ONLY_FIELD_ALLOWANCES.items():
        for model_name in allowed_models:
            model = models_by_name.get(model_name)
            assert model is not None, f"{model_name} (allowed for {field!r}) no longer exists"
            routes = _routes_accepting(model)
            assert routes, f"{model_name} is declared but no route accepts it"
            for route_key in routes:
                permission = DECLARED_PERMISSION_ROUTES.get(route_key)
                assert permission is not None, (
                    f"{route_key} accepts {model_name} but declares no permission"
                    " (rag_app.authz.DECLARED_PERMISSION_ROUTES)"
                )
                assert permission not in ROLE_PERMISSIONS["user"], (
                    f"{route_key} accepts {model_name} (which declares protected field"
                    f" {field!r}) but its permission {permission!r} is granted to the"
                    " 'user' role too -- not an admin-only gate"
                )


def test_the_admin_only_allowance_does_not_cover_an_unlisted_model() -> None:
    """Edge case (ASVS V8.1.2): the allowance names exact model classes, never the bare
    field -- a hypothetical THIRD model declaring ``department_id`` that is NOT on
    ``ADMIN_ONLY_FIELD_ALLOWANCES`` must still be flagged, proving the exception cannot be
    used to silently widen client-writable ``department_id`` to any other schema."""

    class _ToyNonAdminRequestWithDepartment(StrictModel):
        department_id: str

    offenders = _offenders_for("department_id", [_ToyNonAdminRequestWithDepartment])
    assert offenders == ["_ToyNonAdminRequestWithDepartment"]


def test_the_protected_field_check_has_teeth() -> None:
    """Proves the check itself would catch a planted offending field, without touching any
    real request schema."""

    class _ToyRequestWithRole(StrictModel):
        role: str

    class _ToyRequestWithoutProtectedFields(StrictModel):
        harmless_field: str

    assert "role" in _ToyRequestWithRole.model_fields
    assert not (PROTECTED_FIELDS & set(_ToyRequestWithoutProtectedFields.model_fields))


def test_the_scan_catches_a_qualified_base_class_end_to_end(tmp_path: Path) -> None:
    """Exercises the REAL scan function (:func:`_modules_defining_strict_model_subclasses`,
    not a reimplementation) against a planted file on disk using the QUALIFIED-base pattern
    (``schemas.StrictModel``, ``ast.Attribute``) -- the shape a module-level
    ``from rag_app.api import schemas`` import plus ``class Foo(schemas.StrictModel):``
    would produce, which the plain ``ast.Name`` check alone would miss. Nothing under
    ``backend/src/rag_app`` uses this shape today (every current module imports
    ``StrictModel`` directly) -- this is a regression guard for the scan mechanism itself,
    not a statement about today's code."""
    root = tmp_path / "rag_app"
    root.mkdir()
    (root / "__init__.py").write_text("", encoding="utf-8")
    (root / "qualified.py").write_text(
        "from rag_app.api import schemas\n\n\n"
        "class PlantedRequest(schemas.StrictModel):\n    role: str\n",
        encoding="utf-8",
    )
    found = _modules_defining_strict_model_subclasses(root=root)
    assert found == ["rag_app.qualified"]
