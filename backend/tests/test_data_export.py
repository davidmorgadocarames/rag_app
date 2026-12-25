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
from sqlalchemy import Engine, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from rag_app.crypto import encrypt, generate_user_key, unwrap_key, wrap_key
from rag_app.db.models import (
    Base,
    Conversation,
    DailyTokenBudget,
    DataExport,
    Department,
    RequestLog,
    User,
    UserDepartment,
    UserKey,
    UserSession,
)
from rag_app.privacy import export as export_module
from rag_app.privacy.export import (
    EXPORT_EXCLUDED_USER_TABLES,
    build_export_payload,
    consume_download_for_user,
    purge_expired_exports,
    request_export,
)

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


def _make_done_export(
    engine: Engine, user_id: uuid.UUID, key: bytes, *, session_hash: str, zip_bytes: bytes
) -> uuid.UUID:
    now = dt.datetime.now(dt.UTC)
    with Session(engine) as session:
        export = DataExport(
            user_id=user_id,
            status="done",
            requested_at=now,
            completed_at=now,
            expires_at=now + dt.timedelta(minutes=15),
            session_hash=session_hash,
            file_encrypted=Fernet(key).encrypt(zip_bytes),
        )
        session.add(export)
        session.commit()
        return export.id


def test_concurrent_downloads_of_the_same_export_let_exactly_one_through(
    db_engine: Engine, master_key: str
) -> None:
    """X10 (block sec-dsar-export): ``consume_download_for_user`` is one atomic statement --
    N threads racing the SAME export id + session hash must let exactly one through with the
    real ZIP bytes; every other thread gets ``None``, never a partial/garbled read."""
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        key = unwrap_key(user.key.wrapped_key)
    session_hash = "session-hash-under-test"
    zip_bytes = b"PK\x03\x04-fake-zip-bytes-for-the-race-test"
    export_id = _make_done_export(
        db_engine, user_id, key, session_hash=session_hash, zip_bytes=zip_bytes
    )

    thread_count = 8
    barrier = threading.Barrier(thread_count)
    results: list[bytes | None] = []
    lock = threading.Lock()

    def attempt() -> None:
        barrier.wait()
        with Session(db_engine) as session:
            user = session.get(User, user_id)
            assert user is not None
            result = consume_download_for_user(session, user, export_id, session_hash)
            session.commit()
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


def test_download_refuses_a_non_matching_session_hash(db_engine: Engine, master_key: str) -> None:
    """P10 part 2: a download whose presented session hash does not match the one
    ``request_export`` recorded is refused the SAME generic way as an unknown export id --
    fails on pre-fix code, which had no ``session_hash`` column/check at all."""
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        key = unwrap_key(user.key.wrapped_key)
    export_id = _make_done_export(
        db_engine, user_id, key, session_hash="the-real-session", zip_bytes=b"secret-zip"
    )

    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        assert consume_download_for_user(session, user, export_id, "a-different-session") is None
        session.commit()

    # The SAME session hash that requested it still works -- the row was never claimed above.
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        result = consume_download_for_user(session, user, export_id, "the-real-session")
        session.commit()
    assert result == b"secret-zip"


def test_download_refuses_another_users_export(db_engine: Engine, master_key: str) -> None:
    """A different user's call, even with the exact right export id and session hash, is
    refused the SAME generic way -- the query is scoped by ``user_id`` too."""
    owner_id = _make_user(db_engine)
    other_id = _make_user(db_engine)
    with Session(db_engine) as session:
        owner = session.get(User, owner_id)
        assert owner is not None
        key = unwrap_key(owner.key.wrapped_key)
    export_id = _make_done_export(
        db_engine, owner_id, key, session_hash="shared-hash", zip_bytes=b"owner-only-zip"
    )

    with Session(db_engine) as session:
        other = session.get(User, other_id)
        assert other is not None
        assert consume_download_for_user(session, other, export_id, "shared-hash") is None
        session.commit()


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


# --- DL-M4 (block sec-dsar-export): export completeness ------------------------------------


def test_every_user_linked_table_has_an_export_section_or_a_documented_exclusion() -> None:
    """DL-M4's own guard: every table with a column literally named ``user_id`` must be
    either read by ``build_export_payload`` (name it in ``_INCLUDED_USER_ID_TABLES`` below)
    or listed in ``EXPORT_EXCLUDED_USER_TABLES`` with a reason -- fails the moment a NEW
    table/migration adds a ``user_id`` column that is neither, same discipline as
    ``rag_app.erasure``'s own X3 scan. Pure schema introspection -- no database needed."""
    _INCLUDED_USER_ID_TABLES = frozenset(
        {
            "conversations",
            "sessions",  # UserSession
            "user_departments",
            "department_grants_pending",  # the "departments" section's pending_grants
            "daily_token_budget",
            "request_log",
            "audit_events",
            "user_mfa",  # the "mfa" section (enabled/confirmed_at only)
        }
    )
    covered = _INCLUDED_USER_ID_TABLES | EXPORT_EXCLUDED_USER_TABLES
    uncovered = [
        table.name
        for table in Base.metadata.tables.values()
        if "user_id" in table.columns and table.name != "users" and table.name not in covered
    ]
    assert uncovered == [], (
        f"table(s) {uncovered} have a user_id column but no export section and no documented "
        "exclusion in rag_app.privacy.export.EXPORT_EXCLUDED_USER_TABLES"
    )


def test_export_payload_contains_the_dl_m4_sections(db_engine: Engine, master_key: str) -> None:
    """DL-M4: the new sections (sessions, departments incl. a pending grant, request_log,
    usage, the decrypted conversation summary, the new profile fields) are present and
    correctly scoped to the one user -- fails on pre-fix code, which has none of them."""
    user_id = _make_user(db_engine)
    now = dt.datetime.now(dt.UTC)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        session.add(
            UserSession(
                id="session-hash-fixture",
                user_id=user_id,
                created_at=now,
                last_seen_at=now,
                idle_expires_at=now + dt.timedelta(minutes=15),
                absolute_expires_at=now + dt.timedelta(hours=12),
                device_hint="Chrome on Linux",
            )
        )
        dept_code = f"export-test-{uuid.uuid4().hex[:8]}"
        dept = Department(code=dept_code, name="Engineering")
        session.add(dept)
        session.flush()
        session.add(UserDepartment(user_id=user_id, department_id=dept.id))
        session.add(RequestLog(user_id=user_id, kind="chat", result="ok"))
        session.add(DailyTokenBudget(user_id=user_id, day=now.date(), tokens_used=42))
        session.execute(
            text(
                "INSERT INTO doc_token_buckets"
                " (user_id, channel, capacity, refill_seconds, tokens, refill_anchor)"
                " VALUES (:uid, 'web', 10, 60, 7, :now)"
            ),
            {"uid": user_id, "now": now},
        )
        session.commit()

    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        payload = build_export_payload(session, user)

    assert payload["profile"]["role"] == "user"
    assert payload["profile"]["must_change_password"] is False

    assert len(payload["sessions"]) == 1
    assert payload["sessions"][0]["device_hint"] == "Chrome on Linux"

    member_of = payload["departments"]["member_of"]
    assert len(member_of) == 1
    assert member_of[0]["code"] == dept_code
    assert member_of[0]["name"] == "Engineering"

    assert len(payload["request_log"]) == 1
    assert payload["request_log"][0]["kind"] == "chat"

    assert payload["usage"]["daily_token_budget"] == [
        {"day": now.date().isoformat(), "tokens_used": 42}
    ]
    assert payload["usage"]["doc_token_buckets"][0]["channel"] == "web"
    assert payload["usage"]["doc_token_buckets"][0]["tokens"] == 7


def test_export_payload_conversation_summary_decrypts_or_falls_back(
    db_engine: Engine, master_key: str
) -> None:
    """DL-M4: ``conversations.summary_encrypted`` decrypts with the user's own key, same
    "cannot be decrypted" fallback as a message's own content on a wrong/missing key --
    fails on pre-fix code, which never read this column at all (no ``summary`` key)."""
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        key = unwrap_key(user.key.wrapped_key)
        session.add(
            Conversation(user_id=user_id, summary_encrypted=encrypt(key, "a running summary"))
        )
        session.commit()

    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        payload = build_export_payload(session, user)
    assert payload["conversations"][0]["summary"] == "a running summary"

    # A corrupted/undecryptable summary falls back, never raises past the response.
    with Session(db_engine) as session:
        conv = session.scalars(select(Conversation).where(Conversation.user_id == user_id)).one()
        conv.summary_encrypted = b"not-a-real-fernet-token"
        session.commit()

    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        payload = build_export_payload(session, user)
    assert payload["conversations"][0]["summary"] == "[this summary cannot be decrypted]"
