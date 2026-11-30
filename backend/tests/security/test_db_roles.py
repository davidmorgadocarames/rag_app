"""T15.3.3 (DEBT-007): the restricted app role (``secrag_app``) genuinely CANNOT tamper with
the security audit log -- not just "``has_table_privilege`` says no"
(``test_startup_db.py::test_0010_grants_follow_the_migration_map``, static), but a REAL
connection as ``secrag_app`` that gets a REAL ``permission denied`` error from Postgres
itself when it tries.

``secrag_app`` has no real LOGIN password anywhere in this phase (compose/CI/the gate still
run the backend as the DB owner -- see the 15-C block report's disclosed deviation); the
fixture below grants it a throwaway, per-test password and revokes LOGIN again afterwards,
never touching ``db/roles.sql``'s own NOLOGIN-by-default contract. First test in this
codebase to connect AS a non-owner role rather than only asking Postgres what it WOULD
allow -- documented here so a later author does not have to rediscover the pattern."""

from __future__ import annotations

import secrets
from collections.abc import Iterator

import pytest
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import DBAPIError

pytestmark = pytest.mark.db

# secrets.token_urlsafe only ever produces [A-Za-z0-9_-] -- safe to interpolate directly into
# a SQL literal (never attacker-controlled, generated here) without a separate escaping step.
_PASSWORD_BYTES = 24


@pytest.fixture()
def secrag_app_url(db_engine: Engine, db_url: URL) -> Iterator[URL]:
    password = secrets.token_urlsafe(_PASSWORD_BYTES)
    with db_engine.begin() as conn:
        conn.execute(text(f"ALTER ROLE secrag_app LOGIN PASSWORD '{password}'"))
    try:
        yield db_url.set(username="secrag_app", password=password)
    finally:
        with db_engine.begin() as conn:
            conn.execute(text("ALTER ROLE secrag_app NOLOGIN"))


def test_secrag_app_can_insert_and_select_audit_events(secrag_app_url: URL) -> None:
    engine = create_engine(secrag_app_url, future=True)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO audit_events (event_type, result)"
                    " VALUES ('login_success', 'success')"
                )
            )
        with engine.connect() as conn:
            count = conn.execute(text("SELECT count(*) FROM audit_events")).scalar_one()
        assert count >= 1
    finally:
        engine.dispose()


def test_secrag_app_cannot_update_audit_events(secrag_app_url: URL) -> None:
    engine = create_engine(secrag_app_url, future=True)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO audit_events (event_type, result)"
                    " VALUES ('login_success', 'success')"
                )
            )
        with pytest.raises(DBAPIError, match="permission denied"):
            with engine.begin() as conn:
                conn.execute(text("UPDATE audit_events SET result = 'tampered'"))
    finally:
        engine.dispose()


def test_secrag_app_cannot_delete_audit_events(secrag_app_url: URL) -> None:
    engine = create_engine(secrag_app_url, future=True)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO audit_events (event_type, result)"
                    " VALUES ('login_success', 'success')"
                )
            )
        with pytest.raises(DBAPIError, match="permission denied"):
            with engine.begin() as conn:
                conn.execute(text("DELETE FROM audit_events"))
    finally:
        engine.dispose()


def test_secrag_app_can_still_update_an_ordinary_table(secrag_app_url: URL) -> None:
    """Negative control: the append-only restriction is specific to ``audit_events`` --
    ``secrag_app`` keeps the broad CRUD the blanket grant gives every other table (here,
    ``usage_daily``, PK ``day``). A manual transaction, ROLLED BACK rather than committed
    (``db_url`` is session-scoped and shared with every other ``db`` test -- a committed
    row for ``CURRENT_DATE`` could collide with one another test leaves behind)."""
    engine = create_engine(secrag_app_url, future=True)
    try:
        with engine.connect() as conn:
            trans = conn.begin()
            try:
                conn.execute(
                    text(
                        "INSERT INTO usage_daily (day, answers, tokens)"
                        " VALUES (CURRENT_DATE, 1, 1) ON CONFLICT (day) DO NOTHING"
                    )
                )
                conn.execute(text("UPDATE usage_daily SET answers = 2 WHERE day = CURRENT_DATE"))
                conn.execute(text("DELETE FROM usage_daily WHERE day = CURRENT_DATE"))
            finally:
                trans.rollback()
    finally:
        engine.dispose()
