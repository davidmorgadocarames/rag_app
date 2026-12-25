"""The model catalogue's HTTP surface (T15.16.1, block 15-model-be): dormant-by-default
proof (same "two shapes" discipline as ``test_registry_dummy_feature.py``/
``test_stream_v2_api.py``) + the real done-when against a real database: "an un-evaluated
model is never offered and retire hides it."
"""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from rag_app.api import models as api_models
from rag_app.api.app import create_app
from rag_app.authz import OWNED_OBJECT_ROUTES
from rag_app.switches import store as switch_store


def test_models_routes_are_404_in_prod_shape() -> None:
    client = TestClient(create_app())
    assert client.get(api_models.LIST_PATH).status_code == 404
    conv_path = "/conversations/00000000-0000-0000-0000-000000000000/model"
    assert client.get(conv_path).status_code == 404
    assert client.patch(conv_path, json={"model_id": "x"}).status_code == 404


def test_models_list_route_exists_in_preview_all_shape_but_needs_auth() -> None:
    client = TestClient(create_app(preview_all=True))
    response = client.get(api_models.LIST_PATH)
    assert response.status_code == 401


def test_conversation_model_routes_declare_ownership() -> None:
    owned_keys = {(route.method, route.path) for route in OWNED_OBJECT_ROUTES}
    assert ("GET", api_models.CONVERSATION_MODEL_PATH) in owned_keys
    assert ("PATCH", api_models.CONVERSATION_MODEL_PATH) in owned_keys


# --- real done-when, against a real database -------------------------------------------


@pytest.fixture()
def env(monkeypatch: pytest.MonkeyPatch) -> None:
    from cryptography.fernet import Fernet

    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", "l" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:9")


@pytest.fixture()
def client(env: None) -> TestClient:
    # Deliberately NOT `with TestClient(app)` -- same reasoning as test_stream_v2_api.py's
    # own `client` fixture (never runs the lifespan's master-key fingerprint check against
    # the shared db-tests database).
    return TestClient(create_app(preview_all=True))


def _make_user(engine: Engine) -> uuid.UUID:
    from rag_app.crypto import generate_user_key, wrap_key
    from rag_app.db.models import User, UserKey
    from rag_app.security import hash_password

    with Session(engine) as session:
        user = User(
            email=f"models-catalog-{uuid.uuid4().hex[:10]}@example.test",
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


def _make_conversation(engine: Engine, user_id: uuid.UUID) -> uuid.UUID:
    from rag_app.db.models import Conversation

    with Session(engine) as session:
        conv = Conversation(user_id=user_id)
        session.add(conv)
        session.commit()
        return conv.id


def _clear_models_retire_switch(engine: Engine) -> None:
    """Every ``db``-marked test below starts with the real catalogue's one shipped model NOT
    retired -- a previous test in this file (or another worktree run against the same
    harness DB) must never leak a retire switch into the next one. Deliberately NOT an
    autouse fixture: it needs ``db_engine``, which would otherwise force the DB harness onto
    the plain route-shape tests above that have none."""
    with Session(engine) as session:
        switch_store.clear_switch(session, switch_store.models_retire_id("qwen2.5-7b"))
        session.commit()


@pytest.mark.db
def test_the_shipped_model_is_offered_and_settable(client: TestClient, db_engine: Engine) -> None:
    _clear_models_retire_switch(db_engine)
    user = _make_user(db_engine)
    conv = _make_conversation(db_engine, user)
    headers = _auth(db_engine, user)

    listed = client.get(api_models.LIST_PATH, headers=headers).json()
    assert {m["id"] for m in listed} == {"qwen2.5-7b"}
    assert "engine_model_name" not in listed[0]  # provider/engine never serialised

    res = client.patch(
        f"/conversations/{conv}/model", json={"model_id": "qwen2.5-7b"}, headers=headers
    )
    assert res.status_code == 200
    assert res.json() == {"model_id": "qwen2.5-7b"}

    got = client.get(f"/conversations/{conv}/model", headers=headers)
    assert got.json() == {"model_id": "qwen2.5-7b"}


@pytest.mark.db
def test_an_unknown_model_id_is_never_offered_or_settable(
    client: TestClient, db_engine: Engine
) -> None:
    _clear_models_retire_switch(db_engine)
    user = _make_user(db_engine)
    conv = _make_conversation(db_engine, user)
    headers = _auth(db_engine, user)

    res = client.patch(
        f"/conversations/{conv}/model", json={"model_id": "no-such-model"}, headers=headers
    )
    assert res.status_code == 404

    with db_engine.connect() as conn:
        stored = conn.execute(
            text("SELECT model_id FROM conversations WHERE id = :cid"), {"cid": conv}
        ).scalar_one()
    assert stored is None


@pytest.mark.db
def test_retiring_a_model_hides_it_from_the_list_and_refuses_a_new_choice(
    client: TestClient, db_engine: Engine
) -> None:
    _clear_models_retire_switch(db_engine)
    user = _make_user(db_engine)
    conv = _make_conversation(db_engine, user)
    headers = _auth(db_engine, user)

    with Session(db_engine) as session:
        switch_store.set_switch(
            session,
            switch_id=switch_store.models_retire_id("qwen2.5-7b"),
            category="models",
            mode="on",
            admin_user_id=None,
        )
        session.commit()

    assert client.get(api_models.LIST_PATH, headers=headers).json() == []

    res = client.patch(
        f"/conversations/{conv}/model", json={"model_id": "qwen2.5-7b"}, headers=headers
    )
    assert res.status_code == 404


@pytest.mark.db
def test_retiring_a_model_already_chosen_does_not_unset_it_but_hides_it_from_new_choices(
    client: TestClient, db_engine: Engine
) -> None:
    """Retiring is a forward-only gate on NEW choices (and on the offered list) -- it is not
    this block's job to silently reassign an existing conversation's stored preference (no
    code in this block reads `model_id` for generation yet, DEC-123)."""
    _clear_models_retire_switch(db_engine)
    user = _make_user(db_engine)
    conv = _make_conversation(db_engine, user)
    headers = _auth(db_engine, user)

    assert (
        client.patch(
            f"/conversations/{conv}/model", json={"model_id": "qwen2.5-7b"}, headers=headers
        ).status_code
        == 200
    )

    with Session(db_engine) as session:
        switch_store.set_switch(
            session,
            switch_id=switch_store.models_retire_id("qwen2.5-7b"),
            category="models",
            mode="on",
            admin_user_id=None,
        )
        session.commit()

    got = client.get(f"/conversations/{conv}/model", headers=headers)
    assert got.json() == {"model_id": "qwen2.5-7b"}


def _stored_model_id(engine: Engine, conv: uuid.UUID) -> str | None:
    with engine.connect() as conn:
        stored: str | None = conn.execute(
            text("SELECT model_id FROM conversations WHERE id = :cid"), {"cid": conv}
        ).scalar_one()
    return stored


@pytest.mark.db
def test_only_the_enabled_and_evaluated_entry_is_listed_or_settable(
    client: TestClient,
    db_engine: Engine,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DA-15-model-be-2: the core filter, end to end through the API, on a temporary
    catalogue holding one enabled+evaluated, one disabled and one un-evaluated entry."""
    from rag_app.models_catalog import catalog

    path = tmp_path / "catalogue.yaml"
    evidence = {"exam_date": "2026-12-22", "report": "gate-full status"}
    entries = [
        {"id": "tmp-evaluated", "enabled": True, "eval_passed": True, "evidence": evidence},
        {"id": "tmp-disabled", "enabled": False, "eval_passed": True, "evidence": evidence},
        {"id": "tmp-unevaluated", "enabled": True, "eval_passed": False},
    ]
    models = [{"label": "M", "engine_model_name": "m:latest", **entry} for entry in entries]
    path.write_text(yaml.safe_dump({"models": models}), encoding="utf-8")
    monkeypatch.setattr(catalog, "CATALOGUE_PATH", path)
    user = _make_user(db_engine)
    conv = _make_conversation(db_engine, user)
    headers = _auth(db_engine, user)

    listed = client.get(api_models.LIST_PATH, headers=headers).json()
    assert [m["id"] for m in listed] == ["tmp-evaluated"]

    for refused in ("tmp-disabled", "tmp-unevaluated"):
        res = client.patch(
            f"/conversations/{conv}/model", json={"model_id": refused}, headers=headers
        )
        assert res.status_code == 404
        assert _stored_model_id(db_engine, conv) is None

    ok = client.patch(
        f"/conversations/{conv}/model", json={"model_id": "tmp-evaluated"}, headers=headers
    )
    assert ok.status_code == 200
    assert _stored_model_id(db_engine, conv) == "tmp-evaluated"


@pytest.mark.db
def test_another_user_cannot_read_or_set_a_conversation_model(
    client: TestClient, db_engine: Engine
) -> None:
    """DA-15-model-be-7: the dormant routes are outside the prod-shape ownership suite, so
    the cross-user case is proven here -- user B gets 404 on user A's conversation and the
    stored choice is unchanged."""
    _clear_models_retire_switch(db_engine)
    owner = _make_user(db_engine)
    intruder = _make_user(db_engine)
    conv = _make_conversation(db_engine, owner)
    intruder_headers = _auth(db_engine, intruder)

    got = client.get(f"/conversations/{conv}/model", headers=intruder_headers)
    assert got.status_code == 404

    res = client.patch(
        f"/conversations/{conv}/model", json={"model_id": "qwen2.5-7b"}, headers=intruder_headers
    )
    assert res.status_code == 404
    assert _stored_model_id(db_engine, conv) is None
