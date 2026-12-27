"""``rag_app.keyrewrap`` (T15.2.11, DEBT-041): ``DATA_MASTER_KEY`` rotation.

"Test on a restored backup" (Changes-since-plan note, 15-B2): a local harness database
seeded with data wrapped under key A, the tool run A -> B, then proof that the OLD key is
refused (exactly as ``rag_app.keycheck`` would refuse it at the next API start-up) and the
data reads back correctly with the NEW key -- no Azure, no real backup blob.

Every test here uses its OWN, freshly created and migrated database (``rewrap_engine``
below) -- never the shared session ``db_engine``/``db_url`` from ``conftest.py``: this
tool's own target rows (``master_key_fingerprint``'s single row, every ``user_keys``/
``user_mfa`` row) would otherwise collide with whatever every OTHER test file in the same
pytest session has already seeded into that one shared database. Connects as the OWNER role
-- what this tool itself is meant to run as, per its own module docstring's "Role" note."""

from __future__ import annotations

import os
import threading
import uuid
from collections.abc import Iterator

import pytest
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import URL
from sqlalchemy.orm import Session

from db_harness import apply_roles, create_database, drop_database, migrate
from rag_app.crypto import unwrap_key
from rag_app.keycheck import MasterKeyMismatchError, check_master_key_fingerprint, fingerprint
from rag_app.keyrewrap import (
    DATABASE_URL_ENV,
    NEW_KEY_ENV,
    OLD_KEY_ENV,
    RewrapRefusal,
    rewrap,
)
from rag_app.keyrewrap_guard import MAINTENANCE_LOCK_KEY, acquire_writer_lock, rotation_in_progress

pytestmark = [pytest.mark.db, pytest.mark.security]


@pytest.fixture()
def rewrap_engine(admin_url: URL) -> Iterator[Engine]:
    """A fresh, isolated, fully migrated database -- see the module docstring for why this
    is never the shared session ``db_engine``."""
    url = create_database(admin_url)
    engine = create_engine(url, future=True)
    try:
        apply_roles(engine)
        migrate(url)
        yield engine
    finally:
        engine.dispose()
        drop_database(admin_url, url)


def _wrap(master_key: str, plaintext: bytes) -> bytes:
    return Fernet(master_key.encode()).encrypt(plaintext)


def _unwrap(master_key: str, token: bytes) -> bytes:
    return Fernet(master_key.encode()).decrypt(token)


def _seed_user(
    engine: Engine, *, key_wrap_master: str, mfa_wrap_master: str | None = None
) -> tuple[uuid.UUID, bytes, bytes]:
    """A user with BOTH a ``user_keys`` row and a ``user_mfa`` row, each wrapped under
    ``key_wrap_master`` (or, if given, a DIFFERENT key for the MFA row -- used by the
    all-or-nothing test below). Returns ``(user_id, data_key_plaintext, totp_secret_plaintext)``
    so the caller can assert the real plaintext round-trips, not just that SOME bytes come
    back."""
    user_id = uuid.uuid4()
    data_key = Fernet.generate_key()
    totp_secret = b"ABCDEFGHIJKLMNOPQRST"
    with engine.begin() as conn:
        conn.execute(
            text("INSERT INTO users (id, email, password_hash) VALUES (:id, :e, 'h')"),
            {"id": user_id, "e": f"{user_id.hex}@example.test"},
        )
        conn.execute(
            text("INSERT INTO user_keys (user_id, wrapped_key) VALUES (:id, :w)"),
            {"id": user_id, "w": _wrap(key_wrap_master, data_key)},
        )
        conn.execute(
            text(
                "INSERT INTO user_mfa (user_id, secret_encrypted, enabled) VALUES (:id, :s, true)"
            ),
            {"id": user_id, "s": _wrap(mfa_wrap_master or key_wrap_master, totp_secret)},
        )
    return user_id, data_key, totp_secret


def _set_env(monkeypatch: pytest.MonkeyPatch, engine: Engine, old_key: str, new_key: str) -> None:
    monkeypatch.setenv(DATABASE_URL_ENV, engine.url.render_as_string(hide_password=False))
    monkeypatch.setenv(OLD_KEY_ENV, old_key)
    monkeypatch.setenv(NEW_KEY_ENV, new_key)


def test_rewrap_end_to_end_old_key_refused_new_key_readable(
    rewrap_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The DEBT-041 "restored backup" drill: seed with key A, run A -> B, prove the old key
    is refused and the data (a data key AND an MFA secret) is readable with the new one."""
    key_a = Fernet.generate_key().decode()
    key_b = Fernet.generate_key().decode()

    user_id, data_key, totp_secret = _seed_user(rewrap_engine, key_wrap_master=key_a)
    assert check_master_key_fingerprint(rewrap_engine, key_a) == "stored"

    _set_env(monkeypatch, rewrap_engine, key_a, key_b)
    assert rewrap(dry_run=False) == 0

    # (a) the OLD key is refused -- exactly what the API's own start-up check would do.
    with pytest.raises(MasterKeyMismatchError):
        check_master_key_fingerprint(rewrap_engine, key_a)
    assert check_master_key_fingerprint(rewrap_engine, key_b) == "match"

    # (b) the data reads back correctly under the NEW key, and no longer under the old one.
    with rewrap_engine.connect() as conn:
        wrapped_key, mfa_secret = conn.execute(
            text(
                "SELECT uk.wrapped_key, um.secret_encrypted FROM user_keys uk"
                " JOIN user_mfa um ON um.user_id = uk.user_id WHERE uk.user_id = :u"
            ),
            {"u": user_id},
        ).one()
    assert _unwrap(key_b, bytes(wrapped_key)) == data_key
    assert _unwrap(key_b, bytes(mfa_secret)) == totp_secret
    with pytest.raises(InvalidToken):
        _unwrap(key_a, bytes(wrapped_key))
    with pytest.raises(InvalidToken):
        _unwrap(key_a, bytes(mfa_secret))


def test_rewrap_is_idempotent_after_a_successful_run(
    rewrap_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A re-run after the rotation already committed (e.g. the operator's own connection
    dropped before they saw the confirmation) reports success and changes nothing further."""
    key_a = Fernet.generate_key().decode()
    key_b = Fernet.generate_key().decode()
    user_id, data_key, _ = _seed_user(rewrap_engine, key_wrap_master=key_a)
    check_master_key_fingerprint(rewrap_engine, key_a)

    _set_env(monkeypatch, rewrap_engine, key_a, key_b)
    assert rewrap(dry_run=False) == 0
    assert rewrap(dry_run=False) == 0  # idempotent re-run, not a refusal

    with rewrap_engine.connect() as conn:
        wrapped_key = conn.execute(
            text("SELECT wrapped_key FROM user_keys WHERE user_id = :u"), {"u": user_id}
        ).scalar_one()
    assert _unwrap(key_b, bytes(wrapped_key)) == data_key


def test_rewrap_refuses_when_the_old_key_fingerprint_does_not_match(
    rewrap_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    key_a = Fernet.generate_key().decode()
    key_b = Fernet.generate_key().decode()
    wrong_old = Fernet.generate_key().decode()
    user_id, data_key, _ = _seed_user(rewrap_engine, key_wrap_master=key_a)
    check_master_key_fingerprint(rewrap_engine, key_a)

    _set_env(monkeypatch, rewrap_engine, wrong_old, key_b)
    with pytest.raises(RewrapRefusal, match="does not match"):
        rewrap(dry_run=False)

    # Nothing changed: the row still unwraps with the ORIGINAL key A, not key_b or wrong_old.
    with rewrap_engine.connect() as conn:
        wrapped_key = conn.execute(
            text("SELECT wrapped_key FROM user_keys WHERE user_id = :u"), {"u": user_id}
        ).scalar_one()
    assert _unwrap(key_a, bytes(wrapped_key)) == data_key


def test_rewrap_refuses_when_no_fingerprint_is_stored_yet(
    rewrap_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nothing to rotate FROM if the API has never started under the old key (no row in
    master_key_fingerprint yet)."""
    key_a = Fernet.generate_key().decode()
    key_b = Fernet.generate_key().decode()
    _seed_user(rewrap_engine, key_wrap_master=key_a)

    _set_env(monkeypatch, rewrap_engine, key_a, key_b)
    with pytest.raises(RewrapRefusal, match="nothing to rotate"):
        rewrap(dry_run=False)


def test_rewrap_is_all_or_nothing_when_one_row_fails_to_unwrap(
    rewrap_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A second account whose row is (for whatever reason -- corruption, a half-finished
    manual fix) wrapped under a DIFFERENT key than the one the fingerprint says is current
    makes the WHOLE run abort -- including the FIRST account's otherwise-valid row, which
    must still read back under the ORIGINAL key afterwards, never half-migrated."""
    key_a = Fernet.generate_key().decode()
    key_b = Fernet.generate_key().decode()
    stray_key = Fernet.generate_key().decode()

    # The fingerprint is stored while only the GOOD account exists (the real sequencing: a
    # row gets corrupted/mis-wrapped some time AFTER the API already started once under
    # key_a, never before -- `check_master_key_fingerprint`'s own first-boot scan would
    # otherwise refuse to store a fingerprint over an already-unreadable row, which is a
    # different, earlier-stage refusal than the one this test is about).
    good_id, good_data_key, _ = _seed_user(rewrap_engine, key_wrap_master=key_a)
    check_master_key_fingerprint(rewrap_engine, key_a)
    bad_id, _, _ = _seed_user(rewrap_engine, key_wrap_master=stray_key)  # wrong wrap, on purpose

    _set_env(monkeypatch, rewrap_engine, key_a, key_b)
    with pytest.raises(RewrapRefusal, match="failed to unwrap"):
        rewrap(dry_run=False)

    with rewrap_engine.connect() as conn:
        good_wrapped, bad_wrapped = (
            conn.execute(
                text("SELECT wrapped_key FROM user_keys WHERE user_id = :u"), {"u": uid}
            ).scalar_one()
            for uid in (good_id, bad_id)
        )
    # Nothing committed: the FIRST (valid) row is still under key_a, not key_b.
    assert _unwrap(key_a, bytes(good_wrapped)) == good_data_key
    assert _unwrap(stray_key, bytes(bad_wrapped))  # still the stray key, untouched
    assert check_master_key_fingerprint(rewrap_engine, key_a) == "match"  # untouched


# --- block asvs-crypto: the app's own MultiFernet registry across a real rotation ----------


def test_multifernet_registry_reads_every_ciphertext_before_and_after_a_real_rotation(
    rewrap_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The single most important test in this block (see the brief's own risk note: a bug
    here means real data loss). ``rag_app.crypto.unwrap_key`` -- the SAME function the
    running app calls for every ``user_keys``/``user_mfa`` row -- must keep reading the
    user's wrapped key THROUGHOUT a real rotation, never only before or only after:

    - BEFORE ``rewrap()`` runs: the row is still wrapped under the OLD key; the app's
      ``DATA_MASTER_KEY_PREVIOUS`` already lists it (an operator sets this the moment they
      start rotating, before running the offline tool) -- the row must decrypt.
    - AFTER ``rewrap()`` commits: the SAME row is now wrapped under the NEW (current) key --
      it must still decrypt, and the registry must ALSO still list the old key (dropping it
      is a separate, deliberate operator action -- never automatic, see
      docs/security/KEY_MANAGEMENT.md): a DIFFERENT row that for any reason never got
      rewrapped would otherwise become permanently unreadable the instant the old key is
      dropped."""
    key_a = Fernet.generate_key().decode()
    key_b = Fernet.generate_key().decode()
    user_id, data_key, totp_secret = _seed_user(rewrap_engine, key_wrap_master=key_a)
    check_master_key_fingerprint(rewrap_engine, key_a)

    monkeypatch.setenv("DATA_MASTER_KEY", key_b)
    monkeypatch.setenv("DATA_MASTER_KEY_PREVIOUS", key_a)

    def _load() -> tuple[bytes, bytes]:
        with rewrap_engine.connect() as conn:
            wrapped_key, mfa_secret = conn.execute(
                text(
                    "SELECT uk.wrapped_key, um.secret_encrypted FROM user_keys uk"
                    " JOIN user_mfa um ON um.user_id = uk.user_id WHERE uk.user_id = :u"
                ),
                {"u": user_id},
            ).one()
            return bytes(wrapped_key), bytes(mfa_secret)

    # BEFORE: still wrapped under key_a, read through the registry (key_b current, key_a
    # listed as previous) -- never through a single, current-only Fernet.
    wrapped_key, mfa_secret = _load()
    assert unwrap_key(wrapped_key) == data_key
    assert unwrap_key(mfa_secret) == totp_secret

    # `rewrap()` reads its OWN env vars (OLD_DATA_MASTER_KEY/NEW_DATA_MASTER_KEY,
    # KEY_REWRAP_DATABASE_URL -- an operator's explicit owner connection for the offline
    # tool) -- distinct names from the app's own DATA_MASTER_KEY/DATA_MASTER_KEY_PREVIOUS
    # set above, so this never touches the registry env already in place.
    _set_env(monkeypatch, rewrap_engine, key_a, key_b)
    assert rewrap(dry_run=False) == 0

    # AFTER: now wrapped under key_b -- still reads through the SAME registry, and the old
    # key is still LISTED (never auto-dropped).
    wrapped_key, mfa_secret = _load()
    assert unwrap_key(wrapped_key) == data_key
    assert unwrap_key(mfa_secret) == totp_secret


def test_rewrap_dry_run_changes_nothing(
    rewrap_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    key_a = Fernet.generate_key().decode()
    key_b = Fernet.generate_key().decode()
    user_id, data_key, _ = _seed_user(rewrap_engine, key_wrap_master=key_a)
    check_master_key_fingerprint(rewrap_engine, key_a)

    _set_env(monkeypatch, rewrap_engine, key_a, key_b)
    assert rewrap(dry_run=True) == 0

    with rewrap_engine.connect() as conn:
        wrapped_key = conn.execute(
            text("SELECT wrapped_key FROM user_keys WHERE user_id = :u"), {"u": user_id}
        ).scalar_one()
    assert _unwrap(key_a, bytes(wrapped_key)) == data_key  # still the OLD key
    assert check_master_key_fingerprint(rewrap_engine, key_a) == "match"  # untouched


@pytest.mark.parametrize("missing", [DATABASE_URL_ENV, OLD_KEY_ENV, NEW_KEY_ENV])
def test_rewrap_refuses_without_a_required_env_var(
    rewrap_engine: Engine, monkeypatch: pytest.MonkeyPatch, missing: str
) -> None:
    key_a = Fernet.generate_key().decode()
    key_b = Fernet.generate_key().decode()
    _seed_user(rewrap_engine, key_wrap_master=key_a)
    _set_env(monkeypatch, rewrap_engine, key_a, key_b)
    monkeypatch.delenv(missing)
    with pytest.raises(RewrapRefusal, match=missing):
        rewrap(dry_run=False)


def test_rewrap_never_prints_key_material_or_the_fingerprint(
    rewrap_engine: Engine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    key_a = Fernet.generate_key().decode()
    key_b = Fernet.generate_key().decode()
    _seed_user(rewrap_engine, key_wrap_master=key_a)
    assert check_master_key_fingerprint(rewrap_engine, key_a) == "stored"
    fingerprint_hex = fingerprint(key_a)

    _set_env(monkeypatch, rewrap_engine, key_a, key_b)
    assert rewrap(dry_run=False) == 0

    captured = capsys.readouterr()
    for secret in (key_a, key_b, fingerprint_hex):
        assert secret not in captured.out
        assert secret not in captured.err


def test_rewrap_says_which_role_it_connects_as(
    rewrap_engine: Engine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    key_a = Fernet.generate_key().decode()
    key_b = Fernet.generate_key().decode()
    _seed_user(rewrap_engine, key_wrap_master=key_a)
    check_master_key_fingerprint(rewrap_engine, key_a)

    _set_env(monkeypatch, rewrap_engine, key_a, key_b)
    assert rewrap(dry_run=False) == 0
    out = capsys.readouterr().out
    assert "connected as role:" in out


# --- gaps-sec fix (2026-12-15, DEBT/ADR ~865-870): mid-rotation write guard ------------------


def test_rotation_in_progress_reflects_a_held_lock_and_never_acquires_it_itself(
    rewrap_engine: Engine,
) -> None:
    """``rotation_in_progress`` must fail on the pre-fix code (the function/module did not
    exist at all): a held lock on ``MAINTENANCE_LOCK_KEY`` makes the probe report ``True``,
    releasing it makes the probe report ``False`` again -- and, since this is a read-only
    ``pg_locks`` check (fix, 2026-12-15: an earlier `pg_try_advisory_lock`/
    `pg_advisory_unlock` version DID briefly acquire it), the probe itself never shows up as
    a holder: a SECOND, concurrent probe (a fresh session) run while the first one's query is
    conceptually "in flight" sees the SAME answer, never interfering with it."""
    holder = rewrap_engine.connect()
    holder.execute(text("SELECT pg_advisory_lock(:k)"), {"k": MAINTENANCE_LOCK_KEY})
    try:
        with Session(rewrap_engine) as probe_session, Session(rewrap_engine) as probe_session_2:
            assert rotation_in_progress(probe_session) is True
            assert rotation_in_progress(probe_session_2) is True
    finally:
        holder.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": MAINTENANCE_LOCK_KEY})
        holder.close()
    with Session(rewrap_engine) as probe_session:
        assert rotation_in_progress(probe_session) is False


def test_two_concurrent_probes_never_make_each_other_see_a_rotation(
    rewrap_engine: Engine,
) -> None:
    """Regression test for the exact bug a live gate `--full` run caught (2026-12-15): the
    FIRST version of `rotation_in_progress` used `pg_try_advisory_lock`/
    `pg_advisory_unlock` as a "try then release" probe -- a REAL mutual-exclusion attempt on
    the SAME key, so two unrelated callers probing at the same instant could make ONE of them
    see "rotation in progress" even though no rotation was running (confirmed by e2e
    flakiness: concurrent register/admin-create/MFA-enrol requests colliding with each
    other). With NO rotation running, many concurrent probes (here, a thread per probe,
    hammering the check at once) must ALL report ``False`` -- not even one false positive."""
    results: list[bool] = []
    lock = threading.Lock()

    def _probe() -> None:
        with Session(rewrap_engine) as probe_session:
            result = rotation_in_progress(probe_session)
        with lock:
            results.append(result)

    threads = [threading.Thread(target=_probe) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    assert len(results) == 20
    assert all(
        result is False for result in results
    ), "a probe with no rotation running reported `True` -- the exact collision bug"


def test_rewrap_genuinely_blocks_until_the_maintenance_lock_is_free(
    rewrap_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DEBT/ADR ~865-870 fix: ``rewrap`` must take the SAME maintenance advisory lock a write
    path probes, for the whole of its own transaction -- proven by holding that lock
    ourselves (a separate connection) and watching the tool genuinely wait until we release
    it (a mocked "was it called" assertion could not prove real mutual exclusion; this uses a
    background thread and a real Postgres lock)."""
    key_a = Fernet.generate_key().decode()
    key_b = Fernet.generate_key().decode()
    _seed_user(rewrap_engine, key_wrap_master=key_a)
    check_master_key_fingerprint(rewrap_engine, key_a)
    _set_env(monkeypatch, rewrap_engine, key_a, key_b)

    holder = rewrap_engine.connect()
    holder.execute(text("SELECT pg_advisory_lock(:k)"), {"k": MAINTENANCE_LOCK_KEY})

    result: dict[str, int] = {}

    def _run() -> None:
        result["code"] = rewrap(dry_run=False)

    thread = threading.Thread(target=_run)
    thread.start()
    try:
        thread.join(timeout=1.0)
        assert thread.is_alive(), "rewrap() returned without waiting for the held lock"
    finally:
        holder.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": MAINTENANCE_LOCK_KEY})
        holder.close()
    thread.join(timeout=10)
    assert not thread.is_alive(), "rewrap() never finished after the lock was released"
    assert result["code"] == 0


# --- gaps-sec fix round 1 (2026-12-16, DA-gaps-sec-2): closes the probe's own gap for real ---


def test_acquire_writer_lock_genuinely_blocks_while_a_rotation_holds_the_exclusive_lock(
    rewrap_engine: Engine,
) -> None:
    """DA-gaps-sec-2: `rotation_in_progress`'s probe alone only NARROWS the TOCTOU window
    (a rotation can still start between the probe and the write's own commit). This proves
    the real fix -- `acquire_writer_lock`'s SHARED `pg_advisory_xact_lock_shared` request
    genuinely waits for real while a separate connection holds the EXCLUSIVE lock (the exact
    `thread.join(timeout=...)` + `is_alive()` idiom `test_rewrap_genuinely_blocks_until_the_
    maintenance_lock_is_free` above already uses for `acquire_rotation_lock` -- a mocked
    "was it called" assertion could not prove real mutual exclusion here either). Fails on
    the pre-fix code: `acquire_writer_lock` did not exist, so this is a new capability, not a
    regression guard on an existing one."""
    holder = rewrap_engine.connect()
    holder.execute(text("SELECT pg_advisory_lock(:k)"), {"k": MAINTENANCE_LOCK_KEY})

    result: dict[str, bool] = {}

    def _writer() -> None:
        with Session(rewrap_engine) as session:
            acquire_writer_lock(session)
            result["acquired"] = True
            session.rollback()  # release the SHARED lock -- this test only proves the wait

    thread = threading.Thread(target=_writer)
    thread.start()
    try:
        thread.join(timeout=1.0)
        assert thread.is_alive(), (
            "acquire_writer_lock() returned while an EXCLUSIVE lock was held -- the "
            "writer/rotation race is not actually closed"
        )
    finally:
        holder.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": MAINTENANCE_LOCK_KEY})
        holder.close()
    thread.join(timeout=10)
    assert not thread.is_alive(), "acquire_writer_lock() never returned after the lock was released"
    assert result.get("acquired") is True


# --- gaps-sec fix round 2 (2026-12-16, DA-gaps-sec-r1-1): probe must ignore SHARED holders --


def test_rotation_in_progress_ignores_shared_writer_locks_but_still_sees_an_exclusive_rotation(
    rewrap_engine: Engine,
) -> None:
    """DA-gaps-sec-r1-1 fix: two ordinary concurrent writers holding the SHARED
    ``acquire_writer_lock`` (gaps-sec fix round 1) -- no rotation running at all -- must never
    make ``rotation_in_progress`` report ``True``. Fails on the pre-fix code: the probe's
    ``granted`` check matched ANY lock mode on the key, including ``ShareLock``, so two
    unrelated concurrent writers alone (confirmed directly against Postgres by the DA's
    re-check) made every OTHER caller's probe wrongly see "rotation in progress". An
    EXCLUSIVE rotation holder must still report ``True`` -- the ``mode`` filter narrows what
    counts as "a rotation", it does not blind the probe to a real one."""
    writer_1 = rewrap_engine.connect()
    writer_2 = rewrap_engine.connect()
    writer_1.execute(text("SELECT pg_advisory_lock_shared(:k)"), {"k": MAINTENANCE_LOCK_KEY})
    writer_2.execute(text("SELECT pg_advisory_lock_shared(:k)"), {"k": MAINTENANCE_LOCK_KEY})
    try:
        with Session(rewrap_engine) as probe_session:
            # Checked twice -- session-level advisory locks stay held until explicitly
            # released below, so both reads are deterministically "throughout" the window
            # both SHARED holders are held; no sleep-as-sync needed.
            assert rotation_in_progress(probe_session) is False
            assert rotation_in_progress(probe_session) is False
    finally:
        writer_1.execute(text("SELECT pg_advisory_unlock_shared(:k)"), {"k": MAINTENANCE_LOCK_KEY})
        writer_2.execute(text("SELECT pg_advisory_unlock_shared(:k)"), {"k": MAINTENANCE_LOCK_KEY})
        writer_1.close()
        writer_2.close()

    rotation_holder = rewrap_engine.connect()
    rotation_holder.execute(text("SELECT pg_advisory_lock(:k)"), {"k": MAINTENANCE_LOCK_KEY})
    try:
        with Session(rewrap_engine) as probe_session:
            assert rotation_in_progress(probe_session) is True
    finally:
        rotation_holder.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": MAINTENANCE_LOCK_KEY})
        rotation_holder.close()


def test_rewrap_refuses_when_connected_as_secrag_app(
    rewrap_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Changes-since-plan note (15-B2): never widen ``secrag_app``'s grants to make this
    tool work -- it must refuse outright if, by misconfiguration, it finds itself connected
    as the app's own restricted role instead of the database owner."""
    app_password = os.environ.get("SECRAG_APP_PASSWORD")
    if not app_password:
        pytest.skip("SECRAG_APP_PASSWORD not set (ad-hoc run outside gate.sh/CI)")

    key_a = Fernet.generate_key().decode()
    key_b = Fernet.generate_key().decode()
    _seed_user(rewrap_engine, key_wrap_master=key_a)
    check_master_key_fingerprint(rewrap_engine, key_a)

    app_url = rewrap_engine.url.set(username="secrag_app", password=app_password)
    monkeypatch.setenv(DATABASE_URL_ENV, app_url.render_as_string(hide_password=False))
    monkeypatch.setenv(OLD_KEY_ENV, key_a)
    monkeypatch.setenv(NEW_KEY_ENV, key_b)
    with pytest.raises(RewrapRefusal, match="secrag_app"):
        rewrap(dry_run=False)
