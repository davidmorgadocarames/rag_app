"""``rag_app.privacy.export`` (T15.19.1, block dsar-export, dormant/X13): direct, DB-backed
proofs of the X10 (no-TOCTOU) mechanics this feature relies on -- the HTTP-level happy path,
schema/category checks and the dormant two-shape proof live in ``test_data_export_api.py``.
Same ``threading.Barrier`` concurrency template as REC-04/REC-17/REC-19/REC-20
(``docs/security/THREAT_MODEL.md``). ``purge_expired_exports`` (DEC-128, block dsar-sweep) is
covered here too; the hourly-purger wiring itself lives in ``test_purger.py``."""

from __future__ import annotations

import datetime as dt
import logging
import threading
import uuid

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import Engine, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from rag_app.crypto import generate_user_key, unwrap_key, wrap_key
from rag_app.db.models import DataExport, User, UserKey
from rag_app.privacy import export as export_module
from rag_app.privacy.export import consume_download, purge_expired_exports, request_export
from rag_app.security import generate_verification_token, hash_token

pytestmark = [pytest.mark.db]


@pytest.fixture()
def master_key(monkeypatch: pytest.MonkeyPatch) -> str:
    """A THROWAWAY master key for the app code under test (same fixture as
    ``test_erasure.py``'s own -- not shared via conftest, defined per file there too)."""
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("DATA_MASTER_KEY", key)
    monkeypatch.setenv("ENV", "dev")
    return key


def _make_user(db_engine: Engine) -> uuid.UUID:
    with Session(db_engine) as session:
        key = generate_user_key()
        user = User(email=f"export-direct-{uuid.uuid4().hex[:10]}@example.test")
        session.add(user)
        session.flush()
        session.add(UserKey(user_id=user.id, wrapped_key=wrap_key(key)))
        session.commit()
        return user.id


def test_concurrent_requests_from_the_same_user_let_exactly_one_through(
    db_engine: Engine, master_key: str
) -> None:
    """X10: the per-user advisory-lock + existence check inside ``request_export`` serialises
    N threads racing the SAME user's 24h cap -- exactly one must create a row, same "race test
    for the Done-when" shape as REC-19's own concurrent-lockout test."""
    user_id = _make_user(db_engine)
    thread_count = 8
    barrier = threading.Barrier(thread_count)
    results: list[bool] = []
    lock = threading.Lock()

    def attempt() -> None:
        barrier.wait()
        with Session(db_engine) as session:
            result = request_export(session, user_id)
        with lock:
            results.append(not result.refused)

    threads = [threading.Thread(target=attempt) for _ in range(thread_count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)

    assert sum(results) == 1, "more than one request won the race -- the advisory lock regressed"
    with db_engine.connect() as conn:
        count = conn.execute(
            text("SELECT count(*) FROM data_exports WHERE user_id = :u"), {"u": user_id}
        ).scalar_one()
    assert count == 1


def test_concurrent_downloads_of_the_same_token_let_exactly_one_through(
    db_engine: Engine, master_key: str
) -> None:
    """X10: ``consume_download`` is one atomic statement -- N threads racing the SAME raw
    token must let exactly one through with the real ZIP bytes; every other thread gets
    ``None``, never a partial/garbled read."""
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        key = unwrap_key(user.key.wrapped_key)
    raw_token = generate_verification_token()
    zip_bytes = b"PK\x03\x04-fake-zip-bytes-for-the-race-test"
    now = dt.datetime.now(dt.UTC)
    with Session(db_engine) as session:
        session.add(
            DataExport(
                user_id=user_id,
                status="done",
                requested_at=now,
                completed_at=now,
                expires_at=now + dt.timedelta(minutes=15),
                download_token_hash=hash_token(raw_token),
                download_token_encrypted=Fernet(key).encrypt(raw_token.encode()),
                file_encrypted=Fernet(key).encrypt(zip_bytes),
            )
        )
        session.commit()

    thread_count = 8
    barrier = threading.Barrier(thread_count)
    results: list[bytes | None] = []
    lock = threading.Lock()

    def attempt() -> None:
        barrier.wait()
        with Session(db_engine) as session:
            user = session.get(User, user_id)
            assert user is not None
            result = consume_download(session, user, raw_token)
        with lock:
            results.append(result)

    threads = [threading.Thread(target=attempt) for _ in range(thread_count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)

    successes = [r for r in results if r is not None]
    assert len(successes) == 1, "more than one download won the race -- the atomic claim regressed"
    assert successes[0] == zip_bytes


def _make_export_row(
    engine: Engine, user_id: uuid.UUID, *, expires_at: dt.datetime, downloaded: bool
) -> uuid.UUID:
    now = dt.datetime.now(dt.UTC)
    with Session(engine) as session:
        export = DataExport(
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
        session.add(export)
        session.commit()
        return export.id


def test_purge_expired_exports_removes_only_expired_never_downloaded_rows(
    db_engine: Engine, master_key: str
) -> None:
    """DEC-128: the proactive sweep -- fails on pre-fix code, which has no such function at
    all. An expired, never-downloaded export is swept (ciphertext + row); a fresh one and an
    already-downloaded one (its blob is already nulled by ``consume_download``) are both
    untouched; a second pass at the same frozen moment is a no-op (idempotent)."""
    user_id = _make_user(db_engine)
    now = dt.datetime.now(dt.UTC)

    expired_id = _make_export_row(
        db_engine, user_id, expires_at=now - dt.timedelta(minutes=5), downloaded=False
    )
    fresh_id = _make_export_row(
        db_engine, user_id, expires_at=now + dt.timedelta(minutes=10), downloaded=False
    )
    downloaded_id = _make_export_row(
        db_engine, user_id, expires_at=now - dt.timedelta(minutes=5), downloaded=True
    )

    deleted = purge_expired_exports(db_engine, now=now)
    assert deleted == 1

    with Session(db_engine) as session:
        assert session.get(DataExport, expired_id) is None
        assert session.get(DataExport, fresh_id) is not None
        assert session.get(DataExport, downloaded_id) is not None

    assert purge_expired_exports(db_engine, now=now) == 0  # idempotent


def test_purge_expired_exports_does_not_abort_on_one_failing_row(
    db_engine: Engine,
    master_key: str,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A single row whose delete fails (unexpected DB error) must never abort the rest of
    the batch, and the warning it logs must carry no PII (no id, no e-mail) -- fails on
    pre-fix code, which has no per-row isolation (or the function) at all."""
    user_a = _make_user(db_engine)
    user_b = _make_user(db_engine)
    now = dt.datetime.now(dt.UTC)
    bad_id = _make_export_row(
        db_engine, user_a, expires_at=now - dt.timedelta(minutes=5), downloaded=False
    )
    good_id = _make_export_row(
        db_engine, user_b, expires_at=now - dt.timedelta(minutes=5), downloaded=False
    )

    real_delete = export_module._delete_one_expired_export

    def _flaky(engine: Engine, export_id: uuid.UUID, moment: dt.datetime) -> int:
        if export_id == bad_id:
            raise OperationalError("DELETE ...", {}, Exception("boom"))
        return real_delete(engine, export_id, moment)

    monkeypatch.setattr(export_module, "_delete_one_expired_export", _flaky)

    with caplog.at_level(logging.WARNING, logger="rag_app.privacy.export"):
        deleted = export_module.purge_expired_exports(db_engine, now=now)

    assert deleted == 1
    with Session(db_engine) as session:
        assert session.get(DataExport, bad_id) is not None  # the failing delete never applied
        assert session.get(DataExport, good_id) is None  # the OTHER row still got purged

    for record in caplog.records:
        assert str(bad_id) not in record.message
        assert str(user_a) not in record.message
        assert "@example.test" not in record.message
