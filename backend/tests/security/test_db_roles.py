"""T15.3.3 (DEBT-007): the restricted app role (``secrag_app``) genuinely CANNOT tamper with
the security audit log -- not just "``has_table_privilege`` says no"
(``test_startup_db.py::test_0010_grants_follow_the_migration_map``, static), but a REAL
connection as ``secrag_app`` that gets a REAL ``permission denied`` error from Postgres
itself when it tries.

T15.3.7/15-C2: ``secrag_app`` now has a real (throwaway) LOGIN password for the whole
pytest session -- granted ONCE by ``conftest.py``'s own ``db_url`` fixture (never here any
more: this file used to grant+revoke its OWN per-test password, which silently stole and
then fully revoked LOGIN out from under any other test running later in the same session --
see ``db_url``'s docstring). ``secrag_app_url`` below just reads the CURRENT
``DATABASE_URL`` env var, which ``db_url`` already points at ``secrag_app`` for every ``db``
test. First test in this codebase to connect AS a non-owner role rather than only asking
Postgres what it WOULD allow -- documented here so a later author does not have to
rediscover the pattern."""

from __future__ import annotations

import os

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import DBAPIError

pytestmark = pytest.mark.db


@pytest.fixture()
def secrag_app_url(db_url: URL) -> URL:
    """``DATABASE_URL`` is already the ``secrag_app`` connection to this SAME harness
    database for the whole session (``conftest.py``'s ``db_url`` fixture) -- ``db_url``
    itself (requested here only to guarantee it has already run) stays the OWNER URL."""
    return make_url(os.environ["DATABASE_URL"])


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


def test_secrag_app_can_update_only_the_target_column_on_audit_events(
    secrag_app_url: URL,
) -> None:
    """T15.3.1/15-C-fix3/15-C2: ``secrag_app`` needs ``UPDATE (target)`` on ``audit_events``
    for the erasure request path's own scrub (``rag_app.erasure._short_step``, which runs
    through the API's own session -- now genuinely ``secrag_app`` end to end). Column-level
    only: ``result``/``event_type``/etc. on the SAME row stay blocked (fails on a migration
    that only re-widened the whole table)."""
    engine = create_engine(secrag_app_url, future=True)
    try:
        with engine.begin() as conn:
            row_id = conn.execute(
                text(
                    "INSERT INTO audit_events (event_type, target, result)"
                    " VALUES ('login_failure', 'some-hmac-target', 'failure')"
                    " RETURNING id"
                )
            ).scalar_one()
        with engine.begin() as conn:
            conn.execute(
                text("UPDATE audit_events SET target = NULL WHERE id = :id"), {"id": row_id}
            )
        with engine.connect() as conn:
            target = conn.execute(
                text("SELECT target FROM audit_events WHERE id = :id"), {"id": row_id}
            ).scalar_one()
        assert target is None
        with pytest.raises(DBAPIError, match="permission denied"):
            with engine.begin() as conn:
                conn.execute(
                    text("UPDATE audit_events SET result = 'tampered' WHERE id = :id"),
                    {"id": row_id},
                )
    finally:
        engine.dispose()


def test_secrag_app_cannot_delete_audit_event_dedup(secrag_app_url: URL) -> None:
    """T15.24.5 (migration 0027, renumbered from 0024, then 0026): ``secrag_app`` can
    insert/update its own dedup rows (the atomic upsert, see
    ``rag_app.audit.record_deduped_event``) but never DELETE one -- only
    ``secrag_retention``'s age-based sweep does."""
    engine = create_engine(secrag_app_url, future=True)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO audit_event_dedup (dedup_key, occurrence_count)"
                    " VALUES ('test_secrag_app_cannot_delete_audit_event_dedup', 1)"
                    " ON CONFLICT (dedup_key) DO UPDATE SET occurrence_count ="
                    " audit_event_dedup.occurrence_count + 1"
                )
            )
        with pytest.raises(DBAPIError, match="permission denied"):
            with engine.begin() as conn:
                conn.execute(text("DELETE FROM audit_event_dedup"))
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
