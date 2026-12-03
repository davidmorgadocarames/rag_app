"""Non-DB meta tests for ``rag_app.authz.OWNED_OBJECT_ROUTES`` / ``declare_owned_route``
(T15.1.1's registration mechanism, OWASP-A01 / API-1 BOLA): importing
``rag_app.api.conversations`` (which ``rag_app.api.app.create_app`` always does) must
populate the registry with the three conversation object routes; a toy call proves the
mechanism itself has teeth (appends exactly one entry, cleans up after itself) -- the same
style ``test_route_walker.py`` uses for its own phantom-route self-test. These tests need no
database: the registry is populated purely by importing the route-declaring module.

See the generated DB-backed suite, ``test_ownership_suite.py``, for the actual 404 proof.
"""

from __future__ import annotations

import pytest

import rag_app.api.conversations  # noqa: F401 -- import side effect: registers the 3 routes
from rag_app.authz import OWNED_OBJECT_ROUTES, OwnedRoute, declare_owned_route

pytestmark = pytest.mark.security


def test_the_three_conversation_object_routes_are_registered() -> None:
    expected = {
        ("GET", "/conversations/{conversation_id}"),
        ("PATCH", "/conversations/{conversation_id}"),
        ("DELETE", "/conversations/{conversation_id}"),
    }
    registered = {(route.method, route.path) for route in OWNED_OBJECT_ROUTES}
    assert expected <= registered, registered


def test_every_registered_conversation_route_uses_the_conversation_id_param() -> None:
    for route in OWNED_OBJECT_ROUTES:
        if route.path == "/conversations/{conversation_id}":
            assert route.id_param == "conversation_id", route


def test_declare_owned_route_appends_exactly_one_entry() -> None:
    """Proves the registration function itself has teeth against a toy route -- not just
    that the real app happens to already register the right things."""
    before = len(OWNED_OBJECT_ROUTES)
    declare_owned_route("GET", "/toy/{toy_id}", "toy_id")
    try:
        assert len(OWNED_OBJECT_ROUTES) == before + 1
        assert OWNED_OBJECT_ROUTES[-1] == OwnedRoute("GET", "/toy/{toy_id}", "toy_id")
    finally:
        OWNED_OBJECT_ROUTES.pop()  # never leak a toy entry into another test's matrix
