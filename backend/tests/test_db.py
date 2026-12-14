"""The DB URL must resolve to the psycopg v3 driver, never psycopg2.

Guards the "container runs its own migrations" path: a bare cloud Postgres URL
(no ``+driver``) must not fall back to the unshipped psycopg2 dialect, which
crash-loops the backend on ``alembic upgrade head``. No live database required —
the engine is built but never connects.
"""

from __future__ import annotations

import pytest

from rag_app.config import Settings
from rag_app.db.session import make_engine


@pytest.mark.parametrize(
    "raw",
    ["postgresql://u:p@host:5432/db", "postgres://u:p@host:5432/db"],
)
def test_bare_postgres_url_normalized_to_psycopg3(raw: str) -> None:
    assert Settings(database_url=raw).database_url == "postgresql+psycopg://u:p@host:5432/db"


def test_query_string_is_preserved() -> None:
    raw = "postgresql://u:p@host:5432/db?sslmode=require"
    assert Settings(database_url=raw).database_url == (
        "postgresql+psycopg://u:p@host:5432/db?sslmode=require"
    )


def test_explicit_driver_is_left_untouched() -> None:
    url = "postgresql+asyncpg://u:p@host/db"
    assert Settings(database_url=url).database_url == url


def test_engine_from_bare_url_uses_psycopg3_not_psycopg2() -> None:
    # Regression guard: this raises ModuleNotFoundError('psycopg2') if the driver
    # normalization is ever removed — exactly the Azure crash-loop we hit.
    settings = Settings(database_url="postgresql://u:p@host:5432/db")
    engine = make_engine(settings.database_url)
    assert engine.dialect.driver == "psycopg"


def test_pool_size_defaults_are_unchanged_without_db_pool_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T15.14.2 fix round 5: with DB_POOL_SIZE/DB_MAX_OVERFLOW unset (every existing
    deployment, incl. Azure), `make_engine` must pass NO pool kwarg at all, so the engine's
    pool keeps SQLAlchemy's own QueuePool defaults -- proves the production shape is
    unchanged by the gate-only env override `scripts/gate.sh`'s e2e step sets (see
    `rag_app.db.session.make_engine`'s own docstring)."""
    monkeypatch.delenv("DB_POOL_SIZE", raising=False)
    monkeypatch.delenv("DB_MAX_OVERFLOW", raising=False)
    engine = make_engine("postgresql+psycopg://u:p@host:5432/db")
    assert engine.pool.size() == 5  # SQLAlchemy's own QueuePool default
    assert engine.pool._max_overflow == 10  # noqa: SLF001 -- no public getter exists


def test_pool_size_env_override_is_applied(monkeypatch: pytest.MonkeyPatch) -> None:
    """The gate-only override path: with the env vars set, `make_engine` must actually use
    them (otherwise a larger gate-only pool would be a silent no-op)."""
    monkeypatch.setenv("DB_POOL_SIZE", "20")
    monkeypatch.setenv("DB_MAX_OVERFLOW", "25")
    engine = make_engine("postgresql+psycopg://u:p@host:5432/db")
    assert engine.pool.size() == 20
    assert engine.pool._max_overflow == 25  # noqa: SLF001 -- no public getter exists
