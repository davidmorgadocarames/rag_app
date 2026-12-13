"""Signup cap atomic reservation race (T15.9.1, DEC-072 = E1 + D1; T15.11.4, X10).

``rag_app.signup_cap.reserve_new_account`` uses the same one-statement
``INSERT ... ON CONFLICT ... RETURNING`` shape as ``rag_app.usage_cap.reserve_answer``
(proved under concurrency in ``test_daily_cap.py``) and the token-consume functions proved
under concurrency in ``test_password_reset.py``/``test_lockout.py``/``test_mfa_lockout.py``
-- ``test_invites.py``/``test_auth_modes.py`` already prove the cap's SEQUENTIAL behaviour
(an admin-create or invite-redeem at cap=1 gets exactly one success, the next a 429); this
file is ``reserve_new_account``'s own dedicated X10 proof: N callers racing for the LAST
slot of the day get exactly one success, never an off-by-one overshoot past the cap, and a
release under concurrency never drives the counter negative.

A fixed, far-future UTC day (never "today") keeps this file's row in ``new_accounts_daily``
independent from every other module that also writes that table for "today"
(test_invites.py, test_auth_modes.py) -- same discipline as
``test_daily_cap.py::test_the_counter_starts_again_every_utc_day``'s own pinned dates.
"""

from __future__ import annotations

import datetime as dt
import inspect
import threading

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from rag_app.signup_cap import release_new_account, reserve_new_account

pytestmark = [pytest.mark.db, pytest.mark.security]

_RACE_DAY = dt.datetime(2033, 6, 15, 12, 0, tzinfo=dt.UTC)


@pytest.fixture(autouse=True)
def _clean_race_day(db_engine: Engine) -> None:
    with db_engine.begin() as conn:
        conn.execute(
            text("DELETE FROM new_accounts_daily WHERE day = :d"), {"d": _RACE_DAY.date()}
        )


def _count(engine: Engine) -> int:
    with engine.connect() as conn:
        row = conn.execute(
            text("SELECT created_count FROM new_accounts_daily WHERE day = :d"),
            {"d": _RACE_DAY.date()},
        ).first()
    return int(row[0]) if row else 0


def test_concurrent_reservations_at_cap_minus_one_let_exactly_one_through(
    db_engine: Engine,
) -> None:
    cap = 3
    with Session(db_engine) as session:
        for _ in range(cap - 1):  # spend every slot but the last one, sequentially
            assert reserve_new_account(session, cap, now=_RACE_DAY) is True

    thread_count = 8
    barrier = threading.Barrier(thread_count)
    results: list[bool] = []
    lock = threading.Lock()

    def attempt() -> None:
        barrier.wait()
        with Session(db_engine) as session:
            ok = reserve_new_account(session, cap, now=_RACE_DAY)
        with lock:
            results.append(ok)

    threads = [threading.Thread(target=attempt) for _ in range(thread_count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)

    assert len(results) == thread_count
    assert sum(results) == 1, "more than one concurrent reservation got the last slot of the day"
    assert _count(db_engine) == cap, "the counter overshot or undershot the cap under concurrency"


def test_reserve_new_account_is_a_single_atomic_statement() -> None:
    """Same structural proof ``test_password_reset.py`` uses for its own token-consume
    functions: exactly one ``session.execute(...)`` -- never a SELECT followed by a separate
    UPDATE, which would reopen the TOCTOU window the race test above would otherwise have to
    catch by luck alone."""
    source = inspect.getsource(reserve_new_account)
    assert source.count("session.execute(") == 1, (
        "reserve_new_account must issue exactly one DB statement (INSERT ... ON CONFLICT ... "
        "RETURNING), not a SELECT followed by a separate UPDATE"
    )
    assert "_RESERVE_SQL" in source


def test_concurrent_releases_never_drop_the_counter_below_zero(db_engine: Engine) -> None:
    """``release_new_account`` gives a reservation back when account creation then fails for
    an unrelated reason (T15.9.1's docstring); its ``WHERE created_count > 0`` floor must
    hold even when more releases race than reservations were ever made."""
    cap = 10
    with Session(db_engine) as session:
        for _ in range(3):
            assert reserve_new_account(session, cap, now=_RACE_DAY) is True
    assert _count(db_engine) == 3

    thread_count = 8  # more concurrent releases than reservations exist
    barrier = threading.Barrier(thread_count)

    def release() -> None:
        barrier.wait()
        with Session(db_engine) as session:
            release_new_account(session, cap, now=_RACE_DAY)

    threads = [threading.Thread(target=release) for _ in range(thread_count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)

    assert _count(db_engine) == 0, "concurrent releases drove the counter negative"
