"""T15.4.6 (block 15-D): per-user daily LLM token budget.

Unit tests (no database): the ``cap <= 0`` off-switch never touches the database.
``db`` tests on the harness database, through the real API (mirrors
``tests/test_daily_cap.py``'s own fixtures/helpers for the GLOBAL cap): a user already at
their per-day token budget is refused on ``/chat/stream`` with the friendly message, and a
real turn's tokens accumulate into ``daily_token_budget``.
"""

from __future__ import annotations

import datetime as dt
import json
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from rag_app.token_budget import (
    DAILY_TOKEN_BUDGET_CODE,
    DAILY_TOKEN_BUDGET_MESSAGE,
    add_user_tokens,
    user_tokens_used_today,
    utc_today,
    within_daily_token_budget,
)

QUESTION = "How do I prevent SQL injection?"


class _ExplodingSession:
    def __getattr__(self, name: str) -> object:
        raise RuntimeError(f"session touched ({name}) -- the cap==0 off-switch must not")


# --- unit: the off-switch never touches the database ----------------------------------------


def test_within_daily_token_budget_is_always_true_when_the_cap_is_off() -> None:
    assert within_daily_token_budget(_ExplodingSession(), uuid.uuid4(), 0) is True  # type: ignore[arg-type]
    assert within_daily_token_budget(_ExplodingSession(), uuid.uuid4(), -1) is True  # type: ignore[arg-type]


def test_add_user_tokens_is_a_no_op_for_non_positive_tokens() -> None:
    add_user_tokens(_ExplodingSession(), uuid.uuid4(), 0)  # type: ignore[arg-type]
    add_user_tokens(_ExplodingSession(), uuid.uuid4(), -5)  # type: ignore[arg-type]


def test_utc_today_uses_utc_not_the_local_date() -> None:
    # 01:00 UTC+2 is 23:00 UTC the day before.
    tz_plus_2 = dt.timezone(dt.timedelta(hours=2))
    local = dt.datetime(2026, 9, 30, 1, 0, tzinfo=tz_plus_2)
    assert utc_today(local) == dt.date(2026, 9, 29)


# --- db: real table round-trip ---------------------------------------------------------------
#
# DATA_MASTER_KEY is deliberately UNSET in CI's "Pytest (DB tests)" step (DEBT-076/F52 --
# catches a test relying on the ambient local backend/.env instead of its own fixture); every
# test below that creates a real user (``_make_user``, which wraps a data key) needs its OWN
# valid Fernet key, same shape as ``tests/test_daily_cap.py``'s own ``env``/``client`` pair.


@pytest.fixture(autouse=True)
def env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:9")  # any real LLM call would fail


@pytest.fixture()
def client(env: None, db_engine: Engine) -> Iterator[Any]:
    from fastapi.testclient import TestClient

    from rag_app.api.app import create_app
    from rag_app.api.deps import get_rate_limiter
    from rag_app.ratelimit import RateLimiter

    app = create_app()
    app.dependency_overrides[get_rate_limiter] = lambda: RateLimiter(100_000, 1_000.0)
    yield TestClient(app)


def _set_user_tokens(engine: Engine, user_id: uuid.UUID, tokens: int) -> None:
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO daily_token_budget (user_id, day, tokens_used)"
                " VALUES (:uid, :d, :t)"
                " ON CONFLICT (user_id, day) DO UPDATE SET tokens_used = :t"
            ),
            {"uid": user_id, "d": utc_today(), "t": tokens},
        )


def _user_tokens(engine: Engine, user_id: uuid.UUID) -> int:
    with engine.connect() as conn:
        row = conn.execute(
            text("SELECT tokens_used FROM daily_token_budget WHERE user_id = :uid AND day = :d"),
            {"uid": user_id, "d": utc_today()},
        ).first()
    return int(row[0]) if row else 0


def _make_user(engine: Engine) -> uuid.UUID:
    from rag_app.crypto import generate_user_key, wrap_key
    from rag_app.db.models import User, UserKey
    from rag_app.security import hash_password

    with Session(engine) as session:
        user = User(
            email=f"budget-{uuid.uuid4().hex[:10]}@example.test",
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


def _events(res: Any) -> list[dict]:
    assert res.status_code == 200
    return [
        json.loads(frame[len("data: ") :])
        for frame in res.text.split("\n\n")
        if frame.startswith("data: ")
    ]


@pytest.mark.db
def test_within_daily_token_budget_reads_the_real_table(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    assert user_tokens_used_today(Session(db_engine), user_id) == 0
    assert within_daily_token_budget(Session(db_engine), user_id, 1000) is True

    _set_user_tokens(db_engine, user_id, 1000)
    assert user_tokens_used_today(Session(db_engine), user_id) == 1000
    assert within_daily_token_budget(Session(db_engine), user_id, 1000) is False


@pytest.mark.db
def test_add_user_tokens_accumulates_across_calls(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        add_user_tokens(session, user_id, 100)
    with Session(db_engine) as session:
        add_user_tokens(session, user_id, 50)
    assert _user_tokens(db_engine, user_id) == 150


@pytest.mark.db
def test_chat_stream_refuses_a_user_already_at_their_token_budget(
    client: Any, db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fails on pre-15-D code: there was no per-user token check at all -- the turn would
    reach the pipeline (an LLM call) regardless of how many tokens this user already spent
    today."""
    from rag_app.api import conversations
    from rag_app.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(conversations, "get_settings", lambda: settings)
    object.__setattr__(settings, "daily_token_budget_per_user", 100)

    user = _make_user(db_engine)
    _set_user_tokens(db_engine, user, 100)

    res = client.post(
        "/chat/stream",
        json={"question": QUESTION},
        headers=_auth(db_engine, user),
    )
    events = _events(res)
    assert [e["type"] for e in events] == ["conversation", "error"]
    assert events[-1]["code"] == DAILY_TOKEN_BUDGET_CODE
    assert events[-1]["detail"] == DAILY_TOKEN_BUDGET_MESSAGE
