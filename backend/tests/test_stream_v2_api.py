"""Streaming v2 HTTP surface (T15.13.1): dormant-by-default proof + route-declaration checks
that need no database -- same "two shapes" discipline as ``test_registry_dummy_feature.py``.

**DEBT-098 fix (gaps-sec, 2026-12-15).** `db`-marked tests below prove `start_chat_task`
reuses `api.conversations._reserve_stream_answer` BEFORE creating a task: a user over the
per-user daily token budget or the global daily answer cap gets a refusal (429) and no
`stream_tasks` row is written -- the gap DEBT-098 named (only `rate_limit_chat`, no budget
check, Denial-of-Wallet the moment this dormant route launches)."""

from __future__ import annotations

import time
import uuid

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from rag_app.api.app import create_app
from rag_app.api.features import stream_v2
from rag_app.authz import OWNED_OBJECT_ROUTES
from rag_app.token_budget import DAILY_TOKEN_BUDGET_MESSAGE
from rag_app.usage_cap import DAILY_CAP_MESSAGE


def test_stream_v2_routes_are_404_in_prod_shape() -> None:
    client = TestClient(create_app())
    assert client.post(stream_v2.CHAT_PATH, json={"question": "q"}).status_code == 404
    assert client.get("/stream/v2/00000000-0000-0000-0000-000000000000").status_code == 404
    assert client.post("/stream/v2/00000000-0000-0000-0000-000000000000/stop").status_code == 404


def test_stream_v2_chat_route_exists_in_preview_all_shape_but_needs_auth() -> None:
    """Exists (gated by its own real auth+permission+rate-limit+CSRF, same as a real feature
    would be if previewed) -- unauthenticated gets 401/403, never 404: the route is there,
    only the caller is not."""
    client = TestClient(create_app(preview_all=True))
    response = client.post(stream_v2.CHAT_PATH, json={"question": "q"})
    assert response.status_code in (401, 403)


def test_stream_v2_task_routes_declare_ownership() -> None:
    """The generated ownership-coverage walker (T15.1.1,
    ``test_ownership_route_walker.py``/``test_dormant_two_shape_walkers.py``) needs every
    ``{task_id}`` route registered via ``declare_owned_route`` -- proven directly here
    (no DB needed) rather than only indirectly through those shared files."""
    owned_keys = {(route.method, route.path) for route in OWNED_OBJECT_ROUTES}
    assert ("GET", stream_v2.EVENTS_PATH) in owned_keys
    assert ("POST", stream_v2.STOP_PATH) in owned_keys


def test_stream_v2_sse_event_formatting_carries_id_and_event_type() -> None:
    line = stream_v2._sse_event(3, "token", {"text": "hi"})
    assert line.startswith("id: 3\n")
    assert "event: token\n" in line
    assert '"text": "hi"' in line
    assert line.endswith("\n\n")


# --- DA-asvs-crypto-1: a pre-block PLAINTEXT stream_events row must degrade, never raise ---


def test_decrypted_degrades_a_pre_block_plaintext_payload_without_a_ciphertext_key() -> None:
    """Pure unit test, no DB needed. A ``stream_events`` row written BEFORE this block has
    no ``"ciphertext"`` key at all -- its real field names instead (e.g. ``{"text": ...}``).
    ``_decrypted`` must return ``_UNREADABLE_EVENT`` for that shape, never raise, regardless
    of whether a user key is available."""
    plaintext_row: dict[str, object] = {"text": "pre-block plaintext event", "stage": "answer"}
    assert stream_v2._decrypted(None, plaintext_row) == stream_v2._UNREADABLE_EVENT
    assert stream_v2._decrypted(Fernet.generate_key(), plaintext_row) == stream_v2._UNREADABLE_EVENT


# --- DEBT-098 fix: the daily token budget / answer cap gate task creation -------------------


@pytest.fixture()
def env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    # T11.2.2 (validate_api_settings, run at lifespan start-up): required whenever the
    # TestClient is entered via `with` (unlike test_daily_cap.py's own `client` fixture,
    # which never enters the lifespan at all) -- both at least SECRET_MIN_LENGTH characters.
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", "l" * 48)
    monkeypatch.setenv("AUDIT_CHAIN_HMAC_SECRET", "a" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:9")  # any real LLM call would fail
    monkeypatch.setenv("DAILY_ANSWER_CAP", "3")
    monkeypatch.setenv("DAILY_TOKEN_BUDGET_PER_USER", "0")  # off unless a test turns it on


@pytest.fixture()
def client(env: None, db_engine: Engine):
    from rag_app.api.deps import get_rate_limiter
    from rag_app.ratelimit import RateLimiter

    with db_engine.begin() as conn:
        conn.execute(text("DELETE FROM usage_daily"))
        conn.execute(text("DELETE FROM daily_token_budget"))
        conn.execute(text("DELETE FROM stream_tasks"))
    app = create_app(preview_all=True)
    app.dependency_overrides[get_rate_limiter] = lambda: RateLimiter(100_000, 1_000.0)
    # Deliberately NOT `with TestClient(app) as test_client` (same reasoning as
    # test_daily_cap.py's own `client` fixture): entering the context manager runs the
    # lifespan, which calls `check_master_key_fingerprint` -- on the SHARED db-tests
    # session database, that is the FIRST-EVER call for whichever random `DATA_MASTER_KEY`
    # a test happens to generate, and it would then validate EVERY pre-existing `user_keys`
    # row from every OTHER already-run test (wrapped under THEIR own random keys) against
    # THIS one, always failing (`UnreadableKeysError`, confirmed by a live repro: "51 of 51
    # stored user keys do not unwrap"). Never entering `with` skips the lifespan entirely,
    # same as every other test file that shares this database.
    return TestClient(app)


def _make_user(engine: Engine) -> uuid.UUID:
    from rag_app.crypto import generate_user_key, wrap_key
    from rag_app.db.models import User, UserKey
    from rag_app.security import hash_password

    with Session(engine) as session:
        user = User(
            email=f"stream-v2-budget-{uuid.uuid4().hex[:10]}@example.test",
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


def _task_count(engine: Engine) -> int:
    with engine.connect() as conn:
        return int(conn.execute(text("SELECT count(*) FROM stream_tasks")).scalar_one())


@pytest.mark.db
def test_global_daily_cap_blocks_task_creation(client: TestClient, db_engine: Engine) -> None:
    """At the cap (DAILY_ANSWER_CAP=3): the SAME global reservation `/chat/stream` uses
    refuses the request with 429 BEFORE any `stream_tasks` row is written -- the exact
    Denial-of-Wallet gap DEBT-098 named for this dormant route."""
    user = _make_user(db_engine)
    with db_engine.begin() as conn:
        conn.execute(
            text("INSERT INTO usage_daily (day, answers, tokens) VALUES (CURRENT_DATE, 3, 0)")
        )
    res = client.post(
        stream_v2.CHAT_PATH,
        json={"question": "How do I prevent SQL injection?"},
        headers=_auth(db_engine, user),
    )
    assert res.status_code == 429
    assert res.json()["detail"] == DAILY_CAP_MESSAGE
    assert _task_count(db_engine) == 0


@pytest.mark.db
def test_per_user_token_budget_blocks_task_creation(
    client: TestClient, db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Per-user daily token budget (distinct from the global cap above): over budget ->
    429 + the token-budget message, no task row -- this is the check the old code never ran
    at all (only `rate_limit_chat`). `get_settings()` is never cached (a plain `Settings()`
    call, config.py) -- `monkeypatch.setenv` alone is enough, no `cache_clear`."""
    monkeypatch.setenv("DAILY_TOKEN_BUDGET_PER_USER", "100")
    user = _make_user(db_engine)
    with db_engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO daily_token_budget (user_id, day, tokens_used)"
                " VALUES (:uid, CURRENT_DATE, 1000)"
            ),
            {"uid": user},
        )
    res = client.post(
        stream_v2.CHAT_PATH,
        json={"question": "How do I prevent SQL injection?"},
        headers=_auth(db_engine, user),
    )
    assert res.status_code == 429
    assert res.json()["detail"] == DAILY_TOKEN_BUDGET_MESSAGE
    assert _task_count(db_engine) == 0


@pytest.mark.db
def test_a_canned_greeting_is_exempt_and_still_creates_a_task_at_the_cap(
    client: TestClient, db_engine: Engine
) -> None:
    """Chit-chat is exempt from the cap (same `match_fast_path` exemption `/chat/stream`
    uses) -- proves the fix does not over-block: a greeting at the cap still creates a task."""
    user = _make_user(db_engine)
    with db_engine.begin() as conn:
        conn.execute(
            text("INSERT INTO usage_daily (day, answers, tokens) VALUES (CURRENT_DATE, 3, 0)")
        )
    res = client.post(
        stream_v2.CHAT_PATH,
        json={"question": "hello"},
        headers=_auth(db_engine, user),
    )
    assert res.status_code == 200
    assert _task_count(db_engine) == 1


# --- block asvs-crypto: stream_events.data is encrypted at rest, never plaintext -----------


@pytest.mark.db
def test_stream_events_data_is_encrypted_at_rest_never_a_plain_json_payload(
    client: TestClient, db_engine: Engine
) -> None:
    """RED-on-old-code proof (asvs-data-docs finding, 2026-12-22): before this block,
    ``stream_events.data`` stored each event's real payload (``{"text": ...}``,
    ``{"stage": ...}``, …) in the clear, unlike ``messages.content_encrypted``. Post-block,
    every row for this task is the ONE opaque ``{"ciphertext": ...}`` shape
    ``rag_app.streaming.runner`` writes -- never any of the real field names a plaintext
    event would have carried (``text``/``stage``/``step``/``answer``)."""
    user = _make_user(db_engine)
    res = client.post(
        stream_v2.CHAT_PATH, json={"question": "hello"}, headers=_auth(db_engine, user)
    )
    assert res.status_code == 200
    task_id = res.json()["task_id"]

    deadline = time.monotonic() + 10.0
    status = None
    while time.monotonic() < deadline:
        with db_engine.connect() as conn:
            status = conn.execute(
                text("SELECT status FROM stream_tasks WHERE id = :t"), {"t": task_id}
            ).scalar_one()
        if status in ("done", "stopped", "error"):
            break
        time.sleep(0.05)
    assert status == "done", f"task never finished (status={status!r})"

    with db_engine.connect() as conn:
        rows = conn.execute(
            text("SELECT data FROM stream_events WHERE task_id = :t"), {"t": task_id}
        ).all()
    assert rows, "no stream_events rows were written"
    for (data,) in rows:
        assert set(data.keys()) == {"ciphertext"}, data
        assert isinstance(data["ciphertext"], str) and data["ciphertext"]


@pytest.mark.db
def test_stream_v2_replay_of_a_pre_block_plaintext_event_returns_placeholder_not_500(
    client: TestClient, db_engine: Engine
) -> None:
    """DA-asvs-crypto-1 fix: seeds a ``stream_events`` row DIRECTLY (bypassing the write
    path, which can no longer produce this shape itself) in the pre-block PLAINTEXT shape
    (``{"text": ...}``, no ``"ciphertext"`` key) and replays it through the real
    ``GET /stream/v2/{task_id}`` route. The exact regression this block's own change
    introduces -- an existing row no longer matching the new shape -- must degrade to the
    placeholder, never a 500 that would tear down the whole SSE connection."""
    from rag_app.db.models import Conversation, StreamEvent, StreamTask

    user = _make_user(db_engine)
    with Session(db_engine) as session:
        conv = Conversation(user_id=user)
        session.add(conv)
        session.flush()
        task = StreamTask(conversation_id=conv.id, status="done")
        session.add(task)
        session.flush()
        session.add(
            StreamEvent(task_id=task.id, seq=1, event_type="token", data={"text": "hi there"})
        )
        session.commit()
        task_id = task.id

    res = client.get(f"/stream/v2/{task_id}", headers=_auth(db_engine, user))
    assert res.status_code == 200
    body = res.text
    assert "cannot be decrypted" in body
    assert "hi there" not in body
