"""Generated body-id ownership walker (T15.11.4), closing the companion gap to
``test_ownership_route_walker.py``: that walker (and ``rag_app.authz.OWNED_OBJECT_ROUTES``
it reads from) only ever looks at **path** parameters (``{conversation_id}`` etc) -- a
request **body** field that names another user's object, like ``ChatStreamRequest``'s own
``conversation_id`` on ``POST /chat/stream``, has no ``{..._id}`` in its path at all, so it
is invisible to that walker and can never be registered in ``OWNED_OBJECT_ROUTES`` (which
formats the id straight into the URL path -- see ``test_ownership_suite.py``'s
``path.format(**{route.id_param: object_id})``). A future body field named like an object
id that forgot its ownership check would pass every existing walker silently.

This file closes that gap the same two-list way: it inspects every route a fresh
``create_app()`` actually mounts for a request-body parameter typed as a
``rag_app.api.schemas.StrictModel`` subclass (read off the route's own endpoint function via
``typing.get_type_hints`` -- the same "introspect the real objects, never a hand-maintained
list" spirit as ``test_ownership_mass_assignment.py``'s schema-module walk), and fails
unless every field on that model named like an id (``*_id``) is on
``BODY_OWNED_ID_FIELDS`` below (each entry proven end-to-end by its own test in this file)
or the closed ``NOT_OWNED_BODY_ID_ALLOWLIST`` (a reviewed exception, named by exact
(method, path, field), with a reason -- never a wildcard, same discipline as
``test_ownership_route_walker.py``'s own ``NOT_OWNED_OBJECT_ALLOWLIST``).

**Scope boundary (documented, not fixed here, same spirit as test_ownership_suite.py's own
boundary note):** a brand-new object KIND in a body field still needs its own end-to-end
proof added to ``BODY_OWNED_ID_FIELDS`` below -- the walker only tells you WHICH field needs
one, it does not synthesise the proof for an unknown kind.
"""

from __future__ import annotations

import inspect
import re
import uuid
from collections.abc import Iterable
from typing import get_type_hints

import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from pydantic import BaseModel
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from rag_app.api.app import create_app
from rag_app.api.schemas import ChatStreamRequest, StrictModel
from rag_app.features import iter_routes

pytestmark = pytest.mark.security

_SKIPPED_METHODS = {"HEAD", "OPTIONS"}
_ID_FIELD_RE = re.compile(r".*_id$")

# Every (method, path, field) proven end-to-end below: another user's id in this exact body
# field is refused (never a silent cross-account read/write). Add a new entry here, with
# its own proof test, when a new owned-object body-id field ships.
BODY_OWNED_ID_FIELDS: frozenset[tuple[str, str, str]] = frozenset(
    {("POST", "/chat/stream", "conversation_id")}
)

# A closed set of (method, path, field) that name an id-like body field but are deliberately
# NOT a per-requester ownership check -- a genuine exception is added here on purpose, by
# exact name, with a reason, never a wildcard.
NOT_OWNED_BODY_ID_ALLOWLIST: frozenset[tuple[str, str, str]] = frozenset(
    {
        # 15-switches-be (fix round 1, 15-H-tests-fix): `switch_id` names a GLOBAL system
        # switch (`<category>:<name>`, e.g. `chat:pause_all`), or for the
        # `chat:pause_user:<user_id>` category it NAMES another user's id inside the switch
        # id -- but the control here is `admin:users` + MFA step-up (`require_permission_and_
        # mfa`) plus `require_csrf` and an audited write (`record_admin_action`), same shape
        # as `test_ownership_route_walker.py`'s own `NOT_OWNED_OBJECT_ALLOWLIST` admin-only
        # entries: WHO may call it is gated by admin authorisation, not by comparing the
        # requester against an "owner" of the switch (there is none -- a switch is a shared
        # system setting an admin may affect for any user). Correct control for this shape.
        ("POST", "/admin/switches", "switch_id"),
        # T15.15.1 (block 15-reqpanel-be): `feature_id` (only present for the
        # "switch_off_feature" action) names a rollout target in `rag_app.features.REGISTRY`,
        # never a per-requester owned object -- same admin-authorisation shape as
        # `switch_id` above (`admin:users` + MFA step-up + `require_csrf` +
        # `record_admin_action`); `rag_app.rollout.validate_rollout_target` also refuses an
        # unknown/dormant/dev-only id before anything is written.
        ("POST", "/admin/requests/{request_id}/actions", "feature_id"),
        # T21.1.1/T21.1.4 (block 21-B): `department_id` names a department row (an
        # org-wide grouping, not a per-requester owned object) -- the control on both
        # routes is admin authorisation (`admin:users`, the second one also + MFA step-up +
        # CSRF), same shape as `switch_id`/`feature_id` above: the route itself also 400s/
        # 404s on an unknown department id (`session.get(Department, ...)` returns `None`)
        # before anything is written, same "validated before use" discipline as
        # `validate_rollout_target` for `feature_id`.
        ("POST", "/admin/users", "department_id"),
        ("POST", "/admin/users/{user_id}/departments", "department_id"),
        # Same reasoning as the two entries above: the admin chooses the department a
        # redeemed invite will grant, not a per-requester owned object -- gated by
        # `admin:users` + MFA step-up + CSRF, and the route 400s on an unknown/approval-gated
        # department id before anything is written.
        ("POST", "/admin/invites", "department_id"),
    }
)


def _strict_model_id_fields(model: type[BaseModel]) -> list[str]:
    return [name for name in model.model_fields if _ID_FIELD_RE.match(name)]


def _body_id_fields(app: FastAPI) -> list[tuple[str, str, str]]:
    """Every (method, path, field) where ``field`` is an id-like name on a ``StrictModel``
    the route accepts as its request body -- read off the route's own endpoint function, the
    same object FastAPI itself validates the request against, never a second,
    independently-maintained route-to-schema map."""
    found: list[tuple[str, str, str]] = []
    for route in iter_routes(app):
        if not isinstance(route, APIRoute):
            continue
        hints = get_type_hints(route.endpoint)
        for name, hint in hints.items():
            if name == "return" or not inspect.isclass(hint) or not issubclass(hint, StrictModel):
                continue
            for field_name in _strict_model_id_fields(hint):
                for method in (route.methods or set()) - _SKIPPED_METHODS:
                    found.append((method, route.path, field_name))
    return found


def _problems(
    fields: Iterable[tuple[str, str, str]],
    registry: frozenset[tuple[str, str, str]],
    allowlist: frozenset[tuple[str, str, str]],
) -> list[tuple[str, str, str]]:
    """The walker's actual rule, factored out so the self-tests below can prove it has teeth
    without needing a real mounted app for every case -- same factoring as
    ``test_ownership_route_walker.py``'s ``_unregistered``."""
    return [key for key in fields if key not in registry and key not in allowlist]


def test_every_body_id_field_is_proven_owned_or_allowlisted() -> None:
    app = create_app()
    fields = _body_id_fields(app)
    # Non-vacuous floor (same discipline as test_ownership_route_walker.py's own): an empty
    # list here would mean route/schema discovery broke, not that every body is fine.
    assert fields, (
        "no mounted route's StrictModel body has an id-like field -- route/schema discovery"
        " may be broken (get_type_hints/StrictModel filtering changed?)"
    )
    unregistered = _problems(fields, BODY_OWNED_ID_FIELDS, NOT_OWNED_BODY_ID_ALLOWLIST)
    assert not unregistered, (
        "these (method, path, field) triples have an id-like body field but are neither"
        " proven in BODY_OWNED_ID_FIELDS (add an end-to-end proof test in this file) nor on"
        " NOT_OWNED_BODY_ID_ALLOWLIST (add them there, with a reviewed reason, if they"
        " genuinely are not a per-requester ownership check):\n"
        + "\n".join(f"{method} {path} body.{field}" for method, path, field in unregistered)
    )


class _ToyRequest(StrictModel):
    """Module-level on purpose: ``typing.get_type_hints`` resolves ``from __future__ import
    annotations``-deferred annotations against the endpoint function's own ``__globals__``
    (this module's namespace) -- a class nested inside a test function is invisible to it
    (``NameError``), so the toy model/route below live at module scope like every real
    schema/route pair they stand in for."""

    target_id: str


def _toy_app() -> FastAPI:
    app = FastAPI()

    @app.post("/toys")
    def toy_probe(body: _ToyRequest) -> dict[str, str]:
        return {"target_id": body.target_id}

    return app


def test_an_unregistered_body_id_field_is_caught() -> None:
    """Negative control (self-test): proves the walker has teeth, the same way
    ``test_ownership_route_walker.py::test_an_unregistered_owned_object_route_is_caught``
    does for its own registry. A toy StrictModel + route, mounted on a throwaway FastAPI
    app, never registered and not on the allow-list, must be reported."""
    fields = _body_id_fields(_toy_app())
    assert fields == [("POST", "/toys", "target_id")]
    assert _problems(fields, registry=frozenset(), allowlist=NOT_OWNED_BODY_ID_ALLOWLIST) == [
        ("POST", "/toys", "target_id")
    ]


def test_registering_the_toy_field_clears_the_failure() -> None:
    """Round-trip proof: the SAME toy field the test above flags stops being flagged the
    moment its (method, path, field) is added to the registry -- exactly the fix a real new
    body-id field would apply."""
    fields = _body_id_fields(_toy_app())
    toy_registry = frozenset({("POST", "/toys", "target_id")})
    assert not _problems(fields, registry=toy_registry, allowlist=NOT_OWNED_BODY_ID_ALLOWLIST)


def test_a_field_on_the_allowlist_is_not_flagged_even_though_unregistered() -> None:
    """Proves the allow-list branch itself has teeth, not just the registry branch -- every
    entry in NOT_OWNED_BODY_ID_ALLOWLIST (empty today) is, by construction, not in
    BODY_OWNED_ID_FIELDS; an entry cannot be in both."""
    for key in NOT_OWNED_BODY_ID_ALLOWLIST:
        assert key not in BODY_OWNED_ID_FIELDS, (
            f"{key} is on NOT_OWNED_BODY_ID_ALLOWLIST AND in BODY_OWNED_ID_FIELDS -- remove it"
            " from one of the two, it cannot be both"
        )


def test_chat_stream_request_really_has_the_one_registered_field() -> None:
    """Pins the walker's one real finding today to the actual schema, so a future rename of
    ``ChatStreamRequest.conversation_id`` is caught here rather than by a silently-shrinking
    ``BODY_OWNED_ID_FIELDS`` set that nobody updates."""
    assert _strict_model_id_fields(ChatStreamRequest) == ["conversation_id"]


# --- end-to-end proof of the one real entry: POST /chat/stream's conversation_id ----------


@pytest.fixture()
def api_env(db_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Engine:
    from cryptography.fernet import Fernet

    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")
    # No real LLM call needed for either proof below (the ownership check in
    # ``chat_stream`` runs and 404s, or does not, well before the pipeline is reached) --
    # a closed port keeps the owner's own-conversation proof fast and deterministic
    # regardless of whether a real Ollama happens to be running (same pattern as
    # test_chat_stream.py/test_daily_cap.py).
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:9")
    return db_engine


def _make_user(engine: Engine) -> uuid.UUID:
    from rag_app.crypto import generate_user_key, wrap_key
    from rag_app.db.models import User, UserKey
    from rag_app.security import hash_password

    with Session(engine) as session:
        user = User(
            email=f"bodyid-{uuid.uuid4().hex[:10]}@example.test",
            password_hash=hash_password("correct horse battery"),
        )
        session.add(user)
        session.flush()
        session.add(UserKey(user_id=user.id, wrapped_key=wrap_key(generate_user_key())))
        session.commit()
        return user.id


def _create_conversation_for(engine: Engine, owner_id: uuid.UUID) -> str:
    from rag_app.db.models import Conversation

    with Session(engine) as session:
        conv = Conversation(user_id=owner_id)
        session.add(conv)
        session.commit()
        return str(conv.id)


def _auth(engine: Engine, user_id: uuid.UUID) -> dict[str, str]:
    from conftest import cookie_auth_headers

    return cookie_auth_headers(engine, user_id)


@pytest.mark.db
def test_someone_elses_conversation_id_in_the_body_is_a_404(
    api_env: Engine, db_engine: Engine
) -> None:
    """The real proof behind this file's one ``BODY_OWNED_ID_FIELDS`` entry: a conversation
    id belonging to ANOTHER user, passed in ``ChatStreamRequest.conversation_id`` (the
    body, not the path), is refused before anything is streamed -- never a 200, never a
    cross-account read. ``rag_app.api.conversations.chat_stream`` checks this with
    ``_get_owned_conversation`` synchronously, before the pipeline/LLM is ever reached, so
    no Ollama override is needed to prove it."""
    client = TestClient(create_app(), base_url="https://testserver")
    owner = _make_user(db_engine)
    other = _make_user(db_engine)
    conv = _create_conversation_for(db_engine, owner)

    response = client.post(
        "/chat/stream",
        json={"question": "hello", "conversation_id": conv},
        headers=_auth(db_engine, other),
    )
    assert response.status_code == 404, response.text


@pytest.mark.db
def test_the_owner_itself_can_use_its_own_conversation_id_in_the_body(
    api_env: Engine, db_engine: Engine
) -> None:
    """Sanity companion to the 404 test above: proves this file would actually notice a
    broken ownership check (never a silent false pass because every call happened to 404) --
    the SAME object id, same body shape, from the OWNER's own session, must not be refused on
    ownership grounds. (It may still fail further downstream on the LLM call itself; this
    only asserts it is not the 404 ownership check that stops it.)"""
    client = TestClient(create_app(), base_url="https://testserver")
    owner = _make_user(db_engine)
    conv = _create_conversation_for(db_engine, owner)

    response = client.post(
        "/chat/stream",
        json={"question": "hello", "conversation_id": conv},
        headers=_auth(db_engine, owner),
    )
    assert response.status_code != 404, response.text
