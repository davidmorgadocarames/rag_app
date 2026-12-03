"""Generated object-level ownership suite (T15.1.1, OWASP-A01 Broken Access Control / API-1
Broken Object Level Authorization): every route registered in
``rag_app.authz.OWNED_OBJECT_ROUTES`` is proven here -- a second user's object id is a 404,
never a 403 (no existence leak), through the real API and the real database. A single
hand-written test already proved this for one route
(``backend/tests/test_chat_stream.py::test_someone_elses_conversation_is_a_404_before_streaming``);
this suite GENERALISES that proof so a FUTURE route on an already-supported object kind
(conversations today) is covered automatically the moment it calls ``declare_owned_route``
next to its own permission declaration -- no new test code, only a new registry entry, the
same pattern the T12.3.6 role x route matrix already uses for admin routes.

**Scope boundary (documented, not fixed here):** a genuinely NEW object KIND (not
conversations) still needs its own entry in ``_OBJECT_FACTORIES`` below -- synthesising an
arbitrary future model's valid database row generically, without any app-specific
knowledge of its required columns, is out of scope. "New object routes picked up
automatically" (T15.1.1's literal wording) means new ROUTES on an already-supported kind;
a new KIND is one factory-function addition away, not zero.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from rag_app.api.app import create_app
from rag_app.authz import OWNED_OBJECT_ROUTES, OwnedRoute
from rag_app.features import iter_routes

pytestmark = [pytest.mark.db, pytest.mark.security]

# A request body for the methods one of today's owned routes needs beyond the path
# parameter itself (PATCH /conversations/{id} needs a valid RenameRequest). A future owned
# route needing a DIFFERENT body shape is the same documented boundary as the object
# factories below -- add its own entry here.
_BODY_FOR_METHOD: dict[str, dict[str, object]] = {"PATCH": {"title": "ownership-suite-probe"}}


def _create_conversation_for(engine: Engine, owner_id: uuid.UUID) -> str:
    from rag_app.db.models import Conversation

    with Session(engine) as session:
        conv = Conversation(user_id=owner_id)
        session.add(conv)
        session.commit()
        return str(conv.id)


# Which object-factory builds a valid, owned row for a given path-parameter name. The one
# documented place a NEW object kind needs a one-line addition (see module docstring).
_OBJECT_FACTORIES: dict[str, Callable[[Engine, uuid.UUID], str]] = {
    "conversation_id": _create_conversation_for,
}


def _make_user(engine: Engine) -> uuid.UUID:
    from rag_app.crypto import generate_user_key, wrap_key
    from rag_app.db.models import User, UserKey
    from rag_app.security import hash_password

    with Session(engine) as session:
        user = User(
            email=f"owner-{uuid.uuid4().hex[:10]}@example.test",
            password_hash=hash_password("correct horse battery"),
        )
        session.add(user)
        session.flush()
        session.add(UserKey(user_id=user.id, wrapped_key=wrap_key(generate_user_key())))
        session.commit()
        return user.id


def _auth(engine: Engine, user_id: uuid.UUID) -> dict[str, str]:
    from conftest import cookie_auth_headers

    return cookie_auth_headers(engine, user_id)


def _client() -> TestClient:
    return TestClient(create_app(), base_url="https://testserver")


def _mounted_owned_routes() -> list[OwnedRoute]:
    """``OWNED_OBJECT_ROUTES`` restricted to the routes a fresh ``create_app()`` actually
    mounts -- same order-independence reasoning as ``test_client_tampering.py``'s
    ``_mounted_protected_routes`` (DEC-038 / DA-13-D-1): a route-declaring module imported
    elsewhere in the same test session must never add a phantom entry this app never
    serves."""
    mounted = {
        (method, route.path)
        for route in iter_routes(create_app())
        if isinstance(route, APIRoute)
        for method in route.methods or set()
    }
    return [route for route in OWNED_OBJECT_ROUTES if (route.method, route.path) in mounted]


@pytest.fixture()
def api_env(db_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Engine:
    from cryptography.fernet import Fernet

    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")
    return db_engine


def test_a_second_users_id_is_a_404_never_a_403_on_every_owned_route(
    api_env: Engine, db_engine: Engine
) -> None:
    routes = _mounted_owned_routes()
    assert routes, "no owned-object route registered -- did conversations.py lose its calls?"
    client = _client()

    for route in routes:
        factory = _OBJECT_FACTORIES.get(route.id_param)
        assert factory is not None, (
            f"no object factory for id_param {route.id_param!r} (route {route.method} "
            f"{route.path}) -- see this file's documented scope boundary"
        )
        owner = _make_user(db_engine)
        other = _make_user(db_engine)
        object_id = factory(db_engine, owner)
        path = route.path.format(**{route.id_param: object_id})
        kwargs: dict[str, object] = {"headers": _auth(db_engine, other)}
        body = _BODY_FOR_METHOD.get(route.method)
        if body is not None:
            kwargs["json"] = body
        response = client.request(route.method, path, **kwargs)
        assert response.status_code == 404, (route, response.status_code, response.text)


def test_the_owner_itself_can_reach_every_owned_route_it_registers(
    api_env: Engine, db_engine: Engine
) -> None:
    """Sanity companion to the 404 test above: proves the suite would actually notice a
    broken route or a broken object factory (never a silent false pass because EVERY call,
    owner included, happened to 404)."""
    routes = _mounted_owned_routes()
    assert routes, "no owned-object route registered"
    client = _client()

    for route in routes:
        factory = _OBJECT_FACTORIES[route.id_param]
        owner = _make_user(db_engine)
        object_id = factory(db_engine, owner)
        path = route.path.format(**{route.id_param: object_id})
        kwargs: dict[str, object] = {"headers": _auth(db_engine, owner)}
        body = _BODY_FOR_METHOD.get(route.method)
        if body is not None:
            kwargs["json"] = body
        response = client.request(route.method, path, **kwargs)
        assert response.status_code < 400, (route, response.status_code, response.text)
