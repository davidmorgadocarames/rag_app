"""Jobs HTTP surface (T17.2.3, block 17-D1): dormant-by-default proof + route-declaration
checks that need no database, plus db-marked ownership/create/cancel round trips -- same
"two shapes" discipline as `test_stream_v2_api.py`/`test_registry_dummy_feature.py`."""

from __future__ import annotations

import uuid

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from rag_app.api.app import create_app
from rag_app.api.features import jobs as jobs_api
from rag_app.authz import OWNED_OBJECT_ROUTES


def test_jobs_routes_are_404_in_prod_shape() -> None:
    client = TestClient(create_app())
    assert client.post(jobs_api.JOBS_PATH, json={"kind": "x"}).status_code == 404
    assert client.get("/jobs/00000000-0000-0000-0000-000000000000").status_code == 404
    assert client.get("/jobs/00000000-0000-0000-0000-000000000000/events").status_code == 404
    assert client.post("/jobs/00000000-0000-0000-0000-000000000000/cancel").status_code == 404


def test_jobs_create_route_exists_in_preview_all_shape_but_needs_auth() -> None:
    """Exists (gated by its own real auth+permission+CSRF) -- unauthenticated gets 401/403,
    never 404: the route is there, only the caller is not."""
    client = TestClient(create_app(preview_all=True))
    response = client.post(jobs_api.JOBS_PATH, json={"kind": "x"})
    assert response.status_code in (401, 403)


def test_job_routes_declare_ownership() -> None:
    owned_keys = {(route.method, route.path) for route in OWNED_OBJECT_ROUTES}
    assert ("GET", jobs_api.JOB_PATH) in owned_keys
    assert ("GET", jobs_api.EVENTS_PATH) in owned_keys
    assert ("POST", jobs_api.CANCEL_PATH) in owned_keys


# --- db-marked round trips -----------------------------------------------------------------


@pytest.fixture()
def env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", "l" * 48)
    monkeypatch.setenv("ENV", "dev")


@pytest.fixture()
def client(env: None, db_engine: Engine):
    # Deliberately NOT `with TestClient(app) as test_client` -- same reasoning as
    # `test_stream_v2_api.py`'s own `client` fixture: entering the lifespan would validate
    # the master-key fingerprint against every pre-existing `user_keys` row on the shared
    # db-tests database, wrapped under a DIFFERENT random key each test run.
    with db_engine.begin() as conn:
        conn.execute(text("DELETE FROM jobs"))
    app = create_app(preview_all=True)
    return TestClient(app)


def _make_user(engine: Engine) -> uuid.UUID:
    from rag_app.crypto import generate_user_key, wrap_key
    from rag_app.db.models import User, UserKey
    from rag_app.security import hash_password

    with Session(engine) as session:
        user = User(
            email=f"jobs-api-{uuid.uuid4().hex[:10]}@example.test",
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


@pytest.mark.db
def test_create_and_get_job_roundtrip(client: TestClient, db_engine: Engine) -> None:
    user = _make_user(db_engine)
    res = client.post(
        jobs_api.JOBS_PATH,
        json={"kind": "demo", "payload": {"question": "hi"}},
        headers=_auth(db_engine, user),
    )
    assert res.status_code == 200
    job_id = res.json()["id"]
    assert res.json()["status"] == "queued"

    got = client.get(f"/jobs/{job_id}", headers=_auth(db_engine, user))
    assert got.status_code == 200
    assert got.json()["id"] == job_id
    assert got.json()["status"] == "queued"


@pytest.mark.db
def test_create_job_rejects_an_unexpected_field(client: TestClient, db_engine: Engine) -> None:
    user = _make_user(db_engine)
    res = client.post(
        jobs_api.JOBS_PATH,
        json={"kind": "demo", "payload": {}, "user_id": "someone-else"},
        headers=_auth(db_engine, user),
    )
    assert res.status_code == 422


@pytest.mark.db
def test_get_another_users_job_is_404(client: TestClient, db_engine: Engine) -> None:
    owner = _make_user(db_engine)
    other = _make_user(db_engine)
    created = client.post(
        jobs_api.JOBS_PATH, json={"kind": "demo"}, headers=_auth(db_engine, owner)
    )
    job_id = created.json()["id"]

    res = client.get(f"/jobs/{job_id}", headers=_auth(db_engine, other))
    assert res.status_code == 404


@pytest.mark.db
def test_cancelling_another_users_job_is_404_and_does_not_cancel_it(
    client: TestClient, db_engine: Engine
) -> None:
    owner = _make_user(db_engine)
    other = _make_user(db_engine)
    created = client.post(
        jobs_api.JOBS_PATH, json={"kind": "demo"}, headers=_auth(db_engine, owner)
    )
    job_id = created.json()["id"]

    res = client.post(f"/jobs/{job_id}/cancel", headers=_auth(db_engine, other))
    assert res.status_code == 404

    still_queued = client.get(f"/jobs/{job_id}", headers=_auth(db_engine, owner))
    assert still_queued.json()["status"] == "queued"


@pytest.mark.db
def test_cancel_button_on_a_queued_job_cancels_it_immediately(
    client: TestClient, db_engine: Engine
) -> None:
    user = _make_user(db_engine)
    created = client.post(jobs_api.JOBS_PATH, json={"kind": "demo"}, headers=_auth(db_engine, user))
    job_id = created.json()["id"]

    res = client.post(f"/jobs/{job_id}/cancel", headers=_auth(db_engine, user))
    assert res.status_code == 200
    assert res.json()["status"] == "cancelled"

    got = client.get(f"/jobs/{job_id}", headers=_auth(db_engine, user))
    assert got.json()["status"] == "cancelled"


@pytest.mark.db
def test_events_sse_replays_the_current_state_once_for_a_terminal_job(
    client: TestClient, db_engine: Engine
) -> None:
    """`Last-Event-ID` reconnect on an already-terminal job: the stream emits the current
    state once (id = revision) and closes, rather than hanging (T17.2.3)."""
    user = _make_user(db_engine)
    created = client.post(jobs_api.JOBS_PATH, json={"kind": "demo"}, headers=_auth(db_engine, user))
    job_id = created.json()["id"]
    client.post(f"/jobs/{job_id}/cancel", headers=_auth(db_engine, user))

    with client.stream("GET", f"/jobs/{job_id}/events", headers=_auth(db_engine, user)) as response:
        assert response.status_code == 200
        body = "".join(response.iter_text())
    assert "event: cancelled" in body
    assert "id: " in body
