"""``rag_app.purger.run_one_in_background`` (T13.1.5; DEBT-048/T15.3.8 least-privilege fix):
admin purge-now/retry must run the purger's batch-delete SQL through a secrag_purger-scoped
connection (``Settings.purger_database_url``), never through the API's own ``database_url`` --
and must fail CLOSED (do nothing, log a warning) when that setting is unset, rather than
silently falling back to the wider credential.

Also covers (DEC-128, block dsar-sweep): the hourly ``Purger.run()`` pass sweeps expired,
never-downloaded ``data_exports`` rows via ``rag_app.privacy.export.purge_expired_exports``
(unit-level proofs of that function itself live in ``test_data_export.py``)."""

from __future__ import annotations

import datetime as dt
import logging
import uuid

import pytest
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

from rag_app.config import get_settings
from rag_app.db.models import DataExport, DeletionRequest, UserKey
from rag_app.erasure import request_erasure
from rag_app.purger import Purger, run_one_in_background

pytestmark = pytest.mark.db


def _open_tombstone(engine: Engine) -> uuid.UUID:
    user_id = uuid.uuid4()
    with Session(engine) as session:
        session.execute(
            text("INSERT INTO users (id, email, password_hash) VALUES (:u, :e, 'x')"),
            {"u": user_id, "e": f"{user_id.hex}@example.test"},
        )
        session.add(UserKey(user_id=user_id, wrapped_key=b"wrapped"))
        session.commit()
        assert request_erasure(session, user_id) is True
        request_id = session.scalar(
            select(DeletionRequest.id).where(DeletionRequest.user_id == user_id)
        )
    assert request_id is not None
    return request_id


def _make_export_user(engine: Engine, *, expires_at: dt.datetime, downloaded: bool) -> uuid.UUID:
    user_id = uuid.uuid4()
    now = dt.datetime.now(dt.UTC)
    with Session(engine) as session:
        session.execute(
            text("INSERT INTO users (id, email, password_hash) VALUES (:u, :e, 'x')"),
            {"u": user_id, "e": f"{user_id.hex}@example.test"},
        )
        session.add(
            DataExport(
                user_id=user_id,
                status="done",
                requested_at=now - dt.timedelta(hours=1),
                completed_at=now - dt.timedelta(hours=1),
                expires_at=expires_at,
                download_token_hash=f"tok-{uuid.uuid4().hex}",
                download_token_encrypted=b"enc",
                file_encrypted=None if downloaded else b"zip-bytes",
                downloaded_at=(now - dt.timedelta(minutes=30)) if downloaded else None,
            )
        )
        session.commit()
    return user_id


def test_run_sweeps_expired_never_downloaded_exports_and_keeps_the_rest(db_engine: Engine) -> None:
    """DEC-128: one real ``Purger.run()`` pass (the hourly Job/compose loop) must sweep an
    expired, never-downloaded export and report it in ``exports_purged`` + the summary line
    -- fails on pre-fix code, which never calls ``purge_expired_exports`` at all and has no
    ``exports_purged`` field. A fresh (not yet expired) and an already-downloaded export are
    both left untouched."""
    now = dt.datetime.now(dt.UTC)
    expired_user = _make_export_user(
        db_engine, expires_at=now - dt.timedelta(minutes=5), downloaded=False
    )
    fresh_user = _make_export_user(
        db_engine, expires_at=now + dt.timedelta(minutes=10), downloaded=False
    )
    downloaded_user = _make_export_user(
        db_engine, expires_at=now - dt.timedelta(minutes=5), downloaded=True
    )

    result = Purger(db_engine, sleep=lambda _s: None).run()

    assert result.exports_purged == 1
    assert "data exports purged (expired, never downloaded): 1" in result.summary()
    with Session(db_engine) as session:
        remaining = {row.user_id for row in session.scalars(select(DataExport))}
    assert expired_user not in remaining
    assert fresh_user in remaining
    assert downloaded_user in remaining

    # idempotent: a second real pass finds nothing left to sweep
    again = Purger(db_engine, sleep=lambda _s: None).run()
    assert again.exports_purged == 0


def test_run_one_in_background_is_a_noop_without_purger_database_url(
    db_engine: Engine, caplog: pytest.LogCaptureFixture
) -> None:
    """DEBT-048: fails CLOSED -- never falls back to database_url (the API's own, wider
    credential)."""
    assert get_settings().purger_database_url is None
    request_id = _open_tombstone(db_engine)
    with caplog.at_level(logging.WARNING, logger="rag_app.purger"):
        run_one_in_background(request_id)
    assert any("PURGER_DATABASE_URL is not set" in r.message for r in caplog.records)
    with db_engine.connect() as conn:
        status = conn.execute(
            text("SELECT status FROM deletion_requests WHERE id = :i"), {"i": request_id}
        ).scalar_one()
    assert status == "pending"  # untouched -- nothing ran


def test_run_one_in_background_uses_the_purger_scoped_url_when_set(
    db_engine: Engine, db_url: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Positive control: once ``PURGER_DATABASE_URL`` is set, the purge actually runs --
    through that URL, not the default engine. The harness database's OWNER url stands in
    for a real secrag_purger URL here (the harness never grants secrag_purger a LOGIN
    password, see backend/tests/security/test_db_roles.py's own docstring on that gap) --
    the point of this test is the CODE PATH (which URL `Purger` is built from), not the
    role's own grants (covered separately by test_startup_db.py's grants test)."""
    purger_url = db_url.render_as_string(hide_password=False)  # type: ignore[attr-defined]
    monkeypatch.setenv("PURGER_DATABASE_URL", purger_url)
    assert get_settings().purger_database_url == purger_url  # Settings() reads env live, no cache

    request_id = _open_tombstone(db_engine)
    run_one_in_background(request_id)
    with db_engine.connect() as conn:
        status = conn.execute(
            text("SELECT status FROM deletion_requests WHERE id = :i"), {"i": request_id}
        ).scalar_one()
    assert status == "done"


def test_a_completed_purge_invalidates_the_answer_cache_unconditionally(
    db_engine: Engine, db_url: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    """T15.7.3/cache-A follow-up (block 15-D): "admin purge" is one of the three
    UNCONDITIONAL answer-cache flush triggers. Fails on pre-15-D code: nothing called
    invalidate_all() here at all."""
    from rag_app import cache as cache_module

    purger_url = db_url.render_as_string(hide_password=False)  # type: ignore[attr-defined]
    monkeypatch.setenv("PURGER_DATABASE_URL", purger_url)

    calls: list[bool] = []
    real_cache = cache_module.get_answer_cache()
    original_invalidate_all = real_cache.invalidate_all
    monkeypatch.setattr(
        real_cache, "invalidate_all", lambda: (calls.append(True), original_invalidate_all())
    )

    request_id = _open_tombstone(db_engine)
    run_one_in_background(request_id)

    assert calls == [True]


def test_a_completed_purge_bumps_the_cross_process_generation_counter(
    db_engine: Engine, db_url: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M-1 (cache-A-fix, 2026-12-05 audit): fails on pre-fix code -- ``invalidate_all()``
    above only ever clears the PURGER's own process cache, never the backend's (a
    different OS process). ``bump_cache_generation`` is what the backend itself polls on
    its NEXT cache lookup (migration ``0017_answer_cache_generation``)."""
    purger_url = db_url.render_as_string(hide_password=False)  # type: ignore[attr-defined]
    monkeypatch.setenv("PURGER_DATABASE_URL", purger_url)

    with db_engine.connect() as conn:
        before = conn.execute(
            text("SELECT generation FROM answer_cache_generation WHERE id = 1")
        ).scalar_one()

    request_id = _open_tombstone(db_engine)
    run_one_in_background(request_id)

    with db_engine.connect() as conn:
        after = conn.execute(
            text("SELECT generation FROM answer_cache_generation WHERE id = 1")
        ).scalar_one()
    assert after == before + 1


def test_a_purge_never_crashes_when_the_answer_cache_itself_is_broken(
    db_engine: Engine, db_url: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M-3 (cache-A-fix): a broken answer cache (bad config, a DB hiccup bumping the
    generation counter) must never turn an otherwise-successful purge into a reported
    failure -- the deletion request is already marked ``done`` by the time either cache
    call runs. Fails on pre-fix code: both calls were unguarded."""
    from rag_app import cache as cache_module

    def _explode(*_a: object, **_kw: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(cache_module, "bump_cache_generation", _explode)
    monkeypatch.setattr(cache_module, "get_answer_cache", _explode)

    purger_url = db_url.render_as_string(hide_password=False)  # type: ignore[attr-defined]
    monkeypatch.setenv("PURGER_DATABASE_URL", purger_url)

    request_id = _open_tombstone(db_engine)
    run_one_in_background(request_id)  # must not raise

    with db_engine.connect() as conn:
        status = conn.execute(
            text("SELECT status FROM deletion_requests WHERE id = :i"), {"i": request_id}
        ).scalar_one()
    assert status == "done"  # the purge itself stood despite the broken cache


def test_a_run_also_runs_the_inactivity_cycle(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """T15.19.2 (block inactive-accounts): the SAME hourly-purger locked section as the
    alerts/lockout/invite sweeps also runs ``rag_app.accounts.inactivity.
    run_inactivity_cycle`` -- fails on pre-block code (the fields/call did not exist)."""
    monkeypatch.setenv("INACTIVE_USER_WARN_DAYS", "90")
    monkeypatch.setenv("INACTIVE_USER_DEACTIVATE_DAYS", "120")
    monkeypatch.setenv("INACTIVE_USER_ERASE_DAYS", "180")
    monkeypatch.setenv("INACTIVE_ADMIN_WARN_DAYS", "30")
    monkeypatch.setenv("INACTIVE_ADMIN_DEACTIVATE_DAYS", "45")
    user_id = uuid.uuid4()
    with Session(db_engine) as session:
        session.execute(
            text(
                "INSERT INTO users (id, email, password_hash, created_at)"
                " VALUES (:u, :e, 'x', now() - interval '91 days')"
            ),
            {"u": user_id, "e": f"{user_id.hex}@example.test"},
        )
        session.commit()
    result = Purger(db_engine).run()
    # >= 1, not == 1: the harness database is shared across test files with no automatic
    # per-test rollback (see test_alerts_service.py's own cleanup-fixture precedent) -- a
    # leftover live user from another file could in principle also be in its warn window.
    # The result object HAVING these fields at all is the real done-when (they did not exist
    # on pre-block code); MY account's own marker is checked directly below for certainty.
    assert result.inactive_warned >= 1
    with db_engine.connect() as conn:
        suspended = conn.execute(
            text("SELECT switch_id FROM switches WHERE switch_id = :s"),
            {"s": f"accounts:suspend_user:{user_id}"},
        ).first()
        warned = conn.execute(
            text("SELECT switch_id FROM switches WHERE switch_id = :s"),
            {"s": f"accounts:inactivity_warned:{user_id}"},
        ).first()
    assert suspended is None  # 91 days: warned, not yet deactivated (120)
    assert warned is not None
    with db_engine.begin() as conn:
        conn.execute(text("DELETE FROM security_alerts"))
        conn.execute(text("DELETE FROM switches"))
        conn.execute(text("DELETE FROM users WHERE id = :u"), {"u": user_id})
