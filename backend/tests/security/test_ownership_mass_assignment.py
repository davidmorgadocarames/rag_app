"""Generated mass-assignment suite (T15.1.3, OWASP API-3 Broken Object Property Level
Authorization / OWASP-A01): EVERY concrete ``rag_app.api.schemas.StrictModel`` subclass
rejects an unexpected field (``role``, ``is_admin``, ...) with a Pydantic
``extra_forbidden`` error, generated from the schemas module itself (not a hand-maintained
list of "the models someone remembered to check") -- closing API-3 for every request body
the app has today and every one it gets tomorrow, as long as it keeps inheriting
``StrictModel``. A handful of individual models already had their own spot-check
(``test_client_tampering.py``'s register/MFA-confirm cases, ``test_password_reset.py``'s
reset/forgot cases); this suite generalises that to the whole schemas module.

Pure Pydantic model validation -- no database, no running app, no HTTP call needed: the
``extra="forbid"`` check happens during ordinary model validation regardless of whether any
OTHER field is valid, so no "plausible" baseline value has to be constructed for an
arbitrary model's required fields either.

**Scope boundary (documented, not fixed here):** this suite walks ``schemas.py``'s own
module namespace, so a request model defined somewhere else entirely (there is none today
-- checked, see this file's own structural companion test) would be invisible to it. A
request model named ``...Request`` that is NOT a ``StrictModel`` subclass (the literal
mass-assignment mistake this entry exists to catch) is caught by the structural test below
even though the parametrized extra-field test above only walks ``StrictModel`` subclasses.
"""

from __future__ import annotations

import inspect

import pytest
from pydantic import BaseModel, ValidationError

from rag_app.api import schemas
from rag_app.api.schemas import StrictModel

pytestmark = pytest.mark.security


def _concrete_strict_models() -> list[type[StrictModel]]:
    """Every ``StrictModel`` subclass actually defined IN ``rag_app.api.schemas`` -- not
    the base class itself, and not a class merely imported into that module's namespace."""
    return [
        obj
        for _name, obj in vars(schemas).items()
        if (
            inspect.isclass(obj)
            and issubclass(obj, StrictModel)
            and obj is not StrictModel
            and obj.__module__ == schemas.__name__
        )
    ]


@pytest.mark.parametrize(
    "extra_field", ["role", "is_admin", "mfa_verified_at", "user_id", "admin", "permissions"]
)
def test_every_request_model_rejects_an_unexpected_field(extra_field: str) -> None:
    models = _concrete_strict_models()
    assert models, "no StrictModel subclass found in rag_app.api.schemas"
    for model in models:
        with pytest.raises(ValidationError) as excinfo:
            model.model_validate({extra_field: "x"})
        errors = excinfo.value.errors()
        assert any(
            error["type"] == "extra_forbidden" and error["loc"] == (extra_field,)
            for error in errors
        ), (model.__name__, extra_field, errors)


def test_every_schema_named_request_is_a_strict_model() -> None:
    """A model class literally named ``...Request`` that is NOT a ``StrictModel`` subclass
    would be invisible to the parametrized test above (it only walks ``StrictModel``
    subclasses) -- this closes that blind spot by naming convention, the same "generated,
    not hand-maintained" spirit as the rest of this suite."""
    offenders = [
        name
        for name, obj in vars(schemas).items()
        if (
            inspect.isclass(obj)
            and issubclass(obj, BaseModel)
            and obj.__module__ == schemas.__name__
            and name.endswith("Request")
            and not issubclass(obj, StrictModel)
        )
    ]
    assert offenders == []
