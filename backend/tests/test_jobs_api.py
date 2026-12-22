"""Jobs HTTP surface (T17.2.3, block 17-D1): dormant-by-default proof + route-declaration
checks that need no database, plus db-marked ownership/create/cancel round trips -- same
"two shapes" discipline as `test_stream_v2_api.py`/`test_registry_dummy_feature.py`."""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from rag_app.api.app import create_app
from rag_app.api.features import jobs as jobs_api
from rag_app.authz import OWNED_OBJECT_ROUTES
from rag_app.jobs.queue import JobRecord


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


# --- _follow (pure, no database -- DA-17-D1 low, fix round 1) ------------------------------


def _fresh_job(**overrides: object) -> JobRecord:
    now = dt.datetime.now(dt.UTC)
    base: dict[str, object] = {
        "id": uuid.uuid4(),
        "user_id": uuid.uuid4(),
        "kind": "demo",
        "status": "queued",
        "cancel_requested": False,
        "lease_owner": None,
        "lease_expires_at": None,
        "attempts": 0,
        "next_run_at": None,
        "progress": 0,
        "revision": 0,
        "error": None,
        "v": 1,
        "created_at": now,
        "updated_at": now,
    }
    base.update(overrides)
    return JobRecord(**base)  # type: ignore[arg-type]


class _NullSession:
    """`_follow` only opens `with _session_factory()() as session: ...` to pass `session` on
    to `queue.get_job`, which this test monkeypatches out entirely -- a no-op context manager
    is all that is needed, no real database connection."""

    def __enter__(self) -> _NullSession:
        return self

    def __exit__(self, *exc: object) -> bool:
        return False


def test_follow_emits_the_fresh_queued_state_once_with_no_last_event_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A client opening `/jobs/{id}/events` right after `POST /jobs`, with no `Last-Event-ID`
    header (`since_revision == 0`), on a job that has not been claimed yet (`revision == 0`,
    the migration default) must see an explicit "queued" event on the very first poll --
    never silence until the job happens to be claimed (RED on the old code: `job.revision >
    last_revision` was `0 > 0`, always false, so nothing was ever yielded for this job)."""
    job = _fresh_job()
    responses: list[JobRecord | None] = [job, None]  # `None` ends the generator cleanly.

    def fake_get_job(session: object, job_id: uuid.UUID) -> JobRecord | None:
        return responses.pop(0)

    monkeypatch.setattr(jobs_api.queue, "get_job", fake_get_job)
    monkeypatch.setattr(jobs_api, "_session_factory", lambda: _NullSession)
    monkeypatch.setattr(jobs_api.time, "sleep", lambda _seconds: None)

    events = list(jobs_api._follow(job.id, since_revision=0))

    assert len(events) == 1
    assert "event: queued" in events[0]
    assert "id: 0" in events[0]


def test_follow_does_not_replay_the_same_state_on_a_genuine_reconnect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A client reconnecting WITH a real `Last-Event-ID` (`since_revision > 0`) that already
    matches the job's current `revision` must see no event at all -- the fresh-connection
    exception above is scoped to `since_revision == 0` only, never a broader `>=`."""
    job = _fresh_job(revision=3, status="running")
    responses: list[JobRecord | None] = [job, None]

    def fake_get_job(session: object, job_id: uuid.UUID) -> JobRecord | None:
        return responses.pop(0)

    monkeypatch.setattr(jobs_api.queue, "get_job", fake_get_job)
    monkeypatch.setattr(jobs_api, "_session_factory", lambda: _NullSession)
    monkeypatch.setattr(jobs_api.time, "sleep", lambda _seconds: None)

    events = list(jobs_api._follow(job.id, since_revision=3))

    assert events == []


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
