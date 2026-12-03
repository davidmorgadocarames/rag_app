"""App code under a DB test only ever reaches the harness database (DA-B-3), and Alembic
keeps taking its URL from ``DATABASE_URL`` (DA-B-12)."""

from __future__ import annotations

import configparser
import os
import subprocess
import sys

import pytest
from sqlalchemy import text
from sqlalchemy.engine import make_url

import conftest
from db_harness import BACKEND_DIR, DB_PREFIX, HarnessRefusal, check_app_url

DEV_URL = "postgresql+psycopg://rag:rag@localhost:5432/rag"


# --- unit (no database) -----------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        DEV_URL,  # the development database
        "postgresql+psycopg://secrag_gate:x@127.0.0.1:15432/secrag_gate",  # gate DB, not harness
        "postgresql+psycopg://u:p@db.example.com:15432/secrag_test_abc",  # remote host
        "postgresql+psycopg://u:p@localhost/secrag_test_abc",  # default port = 5432
    ],
)
def test_app_urls_other_than_a_harness_database_are_refused(url: str) -> None:
    with pytest.raises(HarnessRefusal):
        check_app_url(url)


def test_a_harness_database_url_is_accepted() -> None:
    check_app_url("postgresql+psycopg://u:p@127.0.0.1:15432/secrag_test_0123456789ab")


def test_alembic_ini_keeps_sqlalchemy_url_empty() -> None:
    """migrations/env.py uses DATABASE_URL only when alembic.ini's sqlalchemy.url is empty;
    a value there would make CI, the gate and the migrations Job ignore DATABASE_URL."""
    parser = configparser.ConfigParser(interpolation=None)
    parser.read(BACKEND_DIR / "alembic.ini", encoding="utf-8")
    assert parser.has_option("alembic", "sqlalchemy.url")
    assert parser.get("alembic", "sqlalchemy.url").strip() == ""


# --- live-DB guard self-test (DA-15-C2-1, no database) ----------------------------------
#
# These drive conftest.py's `_non_db_tests_never_reach_a_live_database_body` directly (the
# EXACT code the real autouse fixture wraps, not a reimplementation of its logic) by
# capturing the real `_on_connect` listener it installs via a monkeypatched
# `sqlalchemy.event.listen` (which still forwards to the real `event.listen`/`event.remove`,
# so no listener is ever left registered after a test). No live database is opened anywhere
# -- the "connection" fed to the listener is a bare fake object with a chosen `__module__`.


def _capture_on_connect(monkeypatch: pytest.MonkeyPatch) -> dict[str, object]:
    captured: dict[str, object] = {}
    real_listen = conftest.event.listen

    def capturing_listen(target: object, identifier: str, fn: object) -> object:
        if identifier == "connect":
            captured["on_connect"] = fn
        return real_listen(target, identifier, fn)

    monkeypatch.setattr(conftest.event, "listen", capturing_listen)
    return captured


def test_guard_fires_when_a_non_db_test_opens_a_real_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Positive control. Without @pytest.mark.db / live_db_optional, the guard must fail the
    test the moment a non-sqlite3 DBAPI connection is seen."""
    captured = _capture_on_connect(monkeypatch)
    gen = conftest._non_db_tests_never_reach_a_live_database_body(None, None)
    next(gen)  # advances to the yield: installs the real `_on_connect` listener
    assert "on_connect" in captured, "the guard never installed its connect listener"

    class _FakeLiveConnection:  # a fake psycopg2-shaped DBAPI connection, no real I/O
        pass

    _FakeLiveConnection.__module__ = "psycopg2"
    captured["on_connect"](_FakeLiveConnection(), None)  # type: ignore[operator]

    with pytest.raises(pytest.fail.Exception, match="DA-B-3"):
        next(gen)  # resumes past the yield -> teardown removes the listener -> pytest.fail


def test_guard_allows_a_sqlite3_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    """Module-name negative control: the one DBAPI module non-db tests may use freely."""
    captured = _capture_on_connect(monkeypatch)
    gen = conftest._non_db_tests_never_reach_a_live_database_body(None, None)
    next(gen)

    class _FakeSqliteConnection:
        pass

    _FakeSqliteConnection.__module__ = "sqlite3"
    captured["on_connect"](_FakeSqliteConnection(), None)  # type: ignore[operator]

    with pytest.raises(StopIteration):
        next(gen)


def test_guard_allows_a_db_marked_test(monkeypatch: pytest.MonkeyPatch) -> None:
    """Negative control (DA-15-C2-1): a db-marked test is exempt entirely -- the guard body
    must never even install the connect listener for it."""
    installed: list[str] = []
    real_listen = conftest.event.listen
    monkeypatch.setattr(
        conftest.event,
        "listen",
        lambda target, identifier, fn: installed.append(identifier)
        or real_listen(target, identifier, fn),
    )

    gen = conftest._non_db_tests_never_reach_a_live_database_body(object(), None)
    next(gen)
    with pytest.raises(StopIteration):
        next(gen)
    assert installed == [], "a db-marked test must never have the live-DB guard installed"


def test_guard_allows_a_live_db_optional_test(monkeypatch: pytest.MonkeyPatch) -> None:
    """Same exemption as the db marker, for the rare `live_db_optional` opt-out."""
    installed: list[str] = []
    real_listen = conftest.event.listen
    monkeypatch.setattr(
        conftest.event,
        "listen",
        lambda target, identifier, fn: installed.append(identifier)
        or real_listen(target, identifier, fn),
    )

    gen = conftest._non_db_tests_never_reach_a_live_database_body(None, object())
    next(gen)
    with pytest.raises(StopIteration):
        next(gen)
    assert installed == []


# --- SECRAG_APP_PASSWORD fallback warning (DA-15-C2-2, no database) ----------------------


def test_db_url_fallback_without_app_password_warns_without_leaking_secrets() -> None:
    with pytest.warns(UserWarning) as record:
        conftest._warn_app_password_fallback_if_needed(None)
    assert len(record) == 1
    message = str(record[0].message)
    assert "SECRAG_APP_PASSWORD" in message
    assert "://" not in message  # never a connection URL (with or without credentials)


def test_db_url_with_app_password_set_emits_no_fallback_warning(
    recwarn: pytest.WarningsChecker,
) -> None:
    conftest._warn_app_password_fallback_if_needed("throwaway-test-literal-not-a-secret")
    assert len(recwarn) == 0


# --- DB tests (harness) -----------------------------------------------------------------


@pytest.mark.db
def test_app_code_reaches_only_the_harness_database() -> None:
    from rag_app.api import deps
    from rag_app.config import get_settings
    from rag_app.db.session import make_engine

    url = make_url(get_settings().database_url)
    assert (url.database or "").startswith(DB_PREFIX)
    assert url.port != 5432 and url.database != "rag"

    engine = make_engine()
    try:
        with engine.connect() as conn:
            name = conn.execute(text("SELECT current_database()")).scalar_one()
    finally:
        engine.dispose()
    assert name == url.database

    session_gen = deps.get_session()  # what every API endpoint gets injected
    session = next(session_gen)
    try:
        assert session.execute(text("SELECT current_database()")).scalar_one() == name
    finally:
        session_gen.close()


@pytest.mark.db
def test_a_dev_database_url_in_the_environment_is_overridden() -> None:
    """Run a DB test in a fresh pytest with DATABASE_URL = the development database (as a
    shell with backend/.env would have): app code must still get the harness database."""
    env = {**os.environ, "DATABASE_URL": DEV_URL, "SECRAG_REQUIRE_DB_TESTS": "1"}
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            "-o",
            "addopts=",
            f"{BACKEND_DIR / 'tests' / 'test_db_isolation.py'}::"
            "test_app_code_reaches_only_the_harness_database",
        ],
        cwd=BACKEND_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=240,
    )
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]
    assert "1 passed" in proc.stdout
