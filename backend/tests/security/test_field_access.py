"""Generated check for ``docs/security/FIELD_ACCESS.md`` (ASVS V8.1.2, block
``asvs-data-docs``, T15.24.10): no protected field (``role``, ``department``/
``department_id``, ``deleted_at``, ``mfa_verified_at``, ``enabled``) is EVER a declared
field of any client request body (``StrictModel`` subclass) anywhere in ``rag_app``.

Generalises the existing, single-field, single-module spot-check
(``test_admin_cli.py::test_no_api_route_ever_sets_role``, scoped to ``rag_app.api.schemas``
only) to every module an AST scan of ``backend/src/rag_app`` finds defining a
``StrictModel`` subclass -- not a hand-maintained module list, so a new request-schema
module is picked up automatically.

Pure source/AST + Pydantic model introspection -- no database, no running app."""

from __future__ import annotations

import ast
import importlib
import inspect
from pathlib import Path

import pytest

from rag_app.api.schemas import StrictModel

pytestmark = pytest.mark.security

SRC_ROOT = Path(__file__).resolve().parents[2] / "src" / "rag_app"

# See docs/security/FIELD_ACCESS.md §1 for why each of these must never be client-writable.
PROTECTED_FIELDS = frozenset(
    {
        "role",  # users.role -- privilege level (V8.6).
        "department",  # planned 21-B column -- org-unit based authorization.
        "department_id",
        "deleted_at",  # users.deleted_at -- GDPR erasure tombstone.
        "mfa_verified_at",  # sessions.mfa_verified_at -- "I passed my second factor".
        "enabled",  # user_mfa.enabled -- MFA on/off, must only flip after a real TOTP check.
    }
)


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


@pytest.mark.parametrize("field", sorted(PROTECTED_FIELDS))
def test_no_protected_field_in_any_client_writable_schema(field: str) -> None:
    models = _concrete_strict_models()
    assert models, "no StrictModel subclass found anywhere in rag_app"
    offenders = [model.__name__ for model in models if field in model.model_fields]
    assert offenders == [], (field, offenders)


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
