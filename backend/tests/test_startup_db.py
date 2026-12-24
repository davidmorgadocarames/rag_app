"""Migrations 0005 (T11.2.3), 0006 (T12.1.1), 0007 "part 1" (T12.3.4), 0008 (T13.1.6) and
0009 (T14.2.4, block 14-C1), and the master-key fingerprint at start-up (T11.2.4), on harness
databases (marker ``db``: gate --full / CI)."""

from __future__ import annotations

import datetime as dt
import importlib.util
import os
import shutil
import subprocess
import sys
import uuid
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

import pytest
from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic.script import ScriptDirectory
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import URL

from db_harness import BACKEND_DIR, apply_roles, create_database, drop_database
from rag_app.api.app import create_app
from rag_app.config import Settings
from rag_app.keycheck import (
    MasterKeyMismatchError,
    UnreadableKeysError,
    check_master_key_fingerprint,
    fingerprint,
)

pytestmark = pytest.mark.db

MIGRATION_0005 = BACKEND_DIR / "migrations" / "versions" / "0005_persistence_erasure.py"


def _alembic(url: URL, script_location: Path | None = None) -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(script_location or BACKEND_DIR / "migrations"))
    cfg.set_main_option(
        "sqlalchemy.url", url.render_as_string(hide_password=False).replace("%", "%%")
    )
    cfg.attributes["configure_logger"] = False
    return cfg


def _revision_by_slug(script_location: Path, slug: str):
    """Resolve a migration's current revision by its filename slug instead of a hardcoded
    ``NNNN_<slug>`` id -- the merge train renumbers a block's own new migrations onto the
    current head at merge time, so a literal id breaks the moment the number shifts
    underneath it (``revision.endswith(f"_{slug}")`` survives that renumbering)."""
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(script_location))
    script = ScriptDirectory.from_config(cfg)
    matches = [s for s in script.walk_revisions() if s.revision.endswith(f"_{slug}")]
    assert len(matches) == 1, f"expected exactly one revision ending in _{slug}, got {matches}"
    return matches[0]


def _head_revision() -> str:
    """The real migrations' current head -- read dynamically so a fake test-only revision
    (``test_a_broken_downgrade_fails_the_round_trip``) always stacks on top of it instead of
    silently branching the moment a new migration becomes head."""
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    head = ScriptDirectory.from_config(cfg).get_current_head()
    assert head is not None
    return head


@pytest.fixture()
def fresh_db(admin_url: URL) -> Iterator[URL]:
    """A new harness database with the roles applied but NOT migrated."""
    url = create_database(admin_url)
    engine = create_engine(url, future=True)
    try:
        apply_roles(engine)
    finally:
        engine.dispose()
    try:
        yield url
    finally:
        drop_database(admin_url, url)


def _engine(url: URL) -> Engine:
    return create_engine(url, future=True)


def _version(engine: Engine) -> str:
    with engine.connect() as conn:
        return str(conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one())


def _seed_user(engine: Engine, *, erased: bool = False, master: str | None = None) -> uuid.UUID:
    user_id = uuid.uuid4()
    wrapped = Fernet((master or Fernet.generate_key().decode()).encode()).encrypt(b"user-key")
    with engine.begin() as conn:
        conn.execute(
            text("INSERT INTO users (id, email, password_hash) VALUES (:id, :e, 'h')"),
            {"id": user_id, "e": f"{user_id.hex}@example.test"},
        )
        conn.execute(
            text("INSERT INTO user_keys (user_id, wrapped_key) VALUES (:id, :w)"),
            {"id": user_id, "w": wrapped},
        )
        conn.execute(
            text("INSERT INTO conversations (id, user_id) VALUES (:c, :id)"),
            {"c": uuid.uuid4(), "id": user_id},
        )
        conn.execute(
            text("INSERT INTO deletion_requests (id, user_id) VALUES (:d, :u)"),
            {"d": uuid.uuid4(), "u": uuid.uuid4()},  # an old Phase-6 tombstone
        )
        if erased:
            conn.execute(
                text("UPDATE users SET deleted_at = now(), email = NULL WHERE id = :id"),
                {"id": user_id},
            )
    return user_id


# --- 0005 -------------------------------------------------------------------------------


def test_0005_round_trip_on_an_empty_database(fresh_db: URL) -> None:
    """0005's OWN round trip, in isolation from 0006 (head since 12a): targets the revision
    by name rather than "head" on purpose."""
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0005_persistence_erasure")
    engine = _engine(fresh_db)
    try:
        assert _version(engine) == "0005_persistence_erasure"
        command.downgrade(cfg, "-1")
        assert _version(engine) == "0004_conv_titles_tokens"
        command.upgrade(cfg, "0005_persistence_erasure")
        assert _version(engine) == "0005_persistence_erasure"
    finally:
        engine.dispose()


def test_0005_round_trip_on_a_seeded_database_without_erased_users(fresh_db: URL) -> None:
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0004_conv_titles_tokens")
    engine = _engine(fresh_db)
    try:
        user_id = _seed_user(engine)
        command.upgrade(cfg, "0005_persistence_erasure")
        with engine.connect() as conn:
            status, completed = conn.execute(
                text("SELECT status, completed_at IS NOT NULL FROM deletion_requests")
            ).one()
            assert (status, completed) == ("done", True)  # old tombstones are complete
        command.downgrade(cfg, "-1")
        command.upgrade(cfg, "0005_persistence_erasure")
        with engine.connect() as conn:
            assert (
                conn.execute(
                    text("SELECT count(*) FROM users WHERE id = :id AND email IS NOT NULL"),
                    {"id": user_id},
                ).scalar_one()
                == 1
            )
            assert conn.execute(text("SELECT count(*) FROM user_keys")).scalar_one() == 1
            assert conn.execute(text("SELECT count(*) FROM conversations")).scalar_one() == 1
            # new tombstones default to pending (the purger's queue, 11.2b)
            conn.execute(
                text("INSERT INTO deletion_requests (id, user_id) VALUES (:d, :u)"),
                {"d": uuid.uuid4(), "u": uuid.uuid4()},
            )
            assert (
                conn.execute(
                    text("SELECT count(*) FROM deletion_requests WHERE status = 'pending'")
                ).scalar_one()
                == 1
            )
            conn.rollback()
    finally:
        engine.dispose()


def test_0005_downgrade_refuses_while_erased_users_exist(fresh_db: URL) -> None:
    """Targets 0005 directly (not "head", now 0006, T12.1.1): isolates 0005's own refusal
    from 0006's (``test_0006_downgrade_refuses_while_a_non_default_role_exists`` below)."""
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0005_persistence_erasure")
    engine = _engine(fresh_db)
    try:
        _seed_user(engine, erased=True)
        with pytest.raises(RuntimeError, match="refusing to downgrade 0005"):
            command.downgrade(cfg, "-1")
        assert _version(engine) == "0005_persistence_erasure"  # nothing was changed
        with engine.connect() as conn:
            assert conn.execute(text("SELECT count(*) FROM users")).scalar_one() == 1
    finally:
        engine.dispose()


# --- 0006 (T12.1.1) ----------------------------------------------------------------------


def test_0006_round_trip_on_an_empty_database(fresh_db: URL) -> None:
    """Targets 0006 directly (not "head", now 0007, T12.3.4): isolates 0006's own round
    trip from 0007's (see the 0007 tests below)."""
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0006_sessions_role")
    engine = _engine(fresh_db)
    try:
        assert _version(engine) == "0006_sessions_role"
        command.downgrade(cfg, "-1")
        assert _version(engine) == "0005_persistence_erasure"
        command.upgrade(cfg, "0006_sessions_role")
        assert _version(engine) == "0006_sessions_role"
    finally:
        engine.dispose()


def test_0006_downgrade_refuses_while_a_non_default_role_exists(fresh_db: URL) -> None:
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0006_sessions_role")
    engine = _engine(fresh_db)
    try:
        user_id = _seed_user(engine)
        with engine.begin() as conn:
            conn.execute(text("UPDATE users SET role = 'admin' WHERE id = :id"), {"id": user_id})
        with pytest.raises(RuntimeError, match="refusing to downgrade 0006"):
            command.downgrade(cfg, "-1")
        assert _version(engine) == "0006_sessions_role"  # nothing was changed
    finally:
        engine.dispose()


# --- 0007 (T12.3.4, "part 1": TOTP + recovery codes) --------------------------------------


def test_0007_round_trip_on_an_empty_database(fresh_db: URL) -> None:
    """Targets 0007 directly (not "head", now 0008, T13.1.6): isolates 0007's own round trip
    from 0008's (see the 0008 tests below)."""
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0007_mfa")
    engine = _engine(fresh_db)
    try:
        assert _version(engine) == "0007_mfa"
        command.downgrade(cfg, "-1")
        assert _version(engine) == "0006_sessions_role"
        command.upgrade(cfg, "0007_mfa")
        assert _version(engine) == "0007_mfa"
    finally:
        engine.dispose()


def test_0007_downgrade_refuses_while_mfa_data_exists(fresh_db: URL) -> None:
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0007_mfa")
    engine = _engine(fresh_db)
    try:
        user_id = _seed_user(engine)
        with engine.begin() as conn:
            conn.execute(
                text("INSERT INTO user_mfa (user_id, secret_encrypted) VALUES (:id, :s)"),
                {"id": user_id, "s": b"not-really-encrypted-in-this-test"},
            )
        with pytest.raises(RuntimeError, match="refusing to downgrade 0007"):
            command.downgrade(cfg, "-1")
        assert _version(engine) == "0007_mfa"  # nothing was changed
    finally:
        engine.dispose()


def test_0007_grants_follow_the_migration_map(db_engine: Engine) -> None:
    def can(role: str, table: str, privilege: str) -> bool:
        with db_engine.connect() as conn:
            return bool(
                conn.execute(
                    text("SELECT has_table_privilege(:r, :t, :p)"),
                    {"r": role, "t": f"public.{table}", "p": privilege},
                ).scalar_one()
            )

    p = "secrag_purger"
    # "part 1" (user_mfa, mfa_recovery_codes) + "part 3" (password_reset_tokens, T12.4.6) --
    # "part 2" (login_lockouts) is keyed differently (email_hmac, no user_id FK) and has no
    # grant test of its own yet (DA-12bB note), not this function's concern to add.
    for table in ("user_mfa", "mfa_recovery_codes", "password_reset_tokens"):
        assert can(p, table, "SELECT") and can(p, table, "DELETE"), table
        assert not can(p, table, "INSERT"), table
        assert can("secrag_backup", table, "SELECT"), table
        assert not can("secrag_backup", table, "UPDATE"), table


# --- 0008 (T13.1.6: admin_actions + defence_runs) -----------------------------------------


def test_0008_round_trip_on_an_empty_database(fresh_db: URL) -> None:
    """Targets 0008 directly (not "head", now 0009, T14.2.4): isolates 0008's own round
    trip from 0009's (see the 0009 tests below)."""
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0008_admin_dashboard")
    engine = _engine(fresh_db)
    try:
        assert _version(engine) == "0008_admin_dashboard"
        command.downgrade(cfg, "-1")
        assert _version(engine) == "0007_mfa"
        command.upgrade(cfg, "0008_admin_dashboard")
        assert _version(engine) == "0008_admin_dashboard"
    finally:
        engine.dispose()


def test_0008_downgrade_refuses_while_an_admin_action_exists(fresh_db: URL) -> None:
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0008_admin_dashboard")
    engine = _engine(fresh_db)
    try:
        with engine.begin() as conn:
            conn.execute(
                text("INSERT INTO admin_actions (action, result) VALUES ('erase_user', 'accepted')")
            )
        with pytest.raises(RuntimeError, match="refusing to downgrade 0008"):
            command.downgrade(cfg, "-1")
        assert _version(engine) == "0008_admin_dashboard"  # nothing was changed
    finally:
        engine.dispose()


def test_0008_downgrade_refuses_while_a_defence_run_exists(fresh_db: URL) -> None:
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0008_admin_dashboard")
    engine = _engine(fresh_db)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO defence_runs (probe_id, git_sha, expected_outcome,"
                    " observed_outcome, passed) VALUES ('X1', 'deadbeef', 'blocked',"
                    " 'blocked', true)"
                )
            )
        with pytest.raises(RuntimeError, match="refusing to downgrade 0008"):
            command.downgrade(cfg, "-1")
        assert _version(engine) == "0008_admin_dashboard"  # nothing was changed
    finally:
        engine.dispose()


def test_0008_grants_follow_the_migration_map(db_engine: Engine) -> None:
    def can(role: str, table: str, privilege: str) -> bool:
        with db_engine.connect() as conn:
            return bool(
                conn.execute(
                    text("SELECT has_table_privilege(:r, :t, :p)"),
                    {"r": role, "t": f"public.{table}", "p": privilege},
                ).scalar_one()
            )

    def can_column(role: str, table: str, column: str, privilege: str) -> bool:
        with db_engine.connect() as conn:
            return bool(
                conn.execute(
                    text("SELECT has_column_privilege(:r, :t, :c, :p)"),
                    {"r": role, "t": f"public.{table}", "c": column, "p": privilege},
                ).scalar_one()
            )

    p = "secrag_purger"
    # admin_actions: pseudonymisation is a COLUMN-scoped UPDATE (admin_user_id only, like
    # 0005's "id" column grants) -- never a table-level UPDATE, and never DELETE at all: the
    # audit row itself is always kept.
    assert can(p, "admin_actions", "SELECT")
    assert can_column(p, "admin_actions", "admin_user_id", "UPDATE")
    assert not can_column(p, "admin_actions", "action", "UPDATE")
    assert not can(p, "admin_actions", "DELETE")
    assert not can(p, "admin_actions", "INSERT")
    assert can("secrag_backup", "admin_actions", "SELECT")
    assert not can("secrag_backup", "admin_actions", "UPDATE")
    # defence_runs: no purge step at all (no personal data) -- purger has no grant on it.
    assert not can(p, "defence_runs", "SELECT")
    assert can("secrag_backup", "defence_runs", "SELECT")


# --- 0009 (T14.2.4: conversations.summary_encrypted, block 14-C1) -------------------------


def test_0009_round_trip_on_an_empty_database(fresh_db: URL) -> None:
    """Targets 0009 directly (not "head", now 0010, T15.2.1): isolates 0009's own round trip
    from 0010's (see the 0010 tests below)."""
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0009_conversation_summary")
    engine = _engine(fresh_db)
    try:
        assert _version(engine) == "0009_conversation_summary"
        command.downgrade(cfg, "-1")
        assert _version(engine) == "0008_admin_dashboard"
        command.upgrade(cfg, "0009_conversation_summary")
        assert _version(engine) == "0009_conversation_summary"
    finally:
        engine.dispose()


def test_0009_downgrade_refuses_while_a_conversation_holds_a_summary(fresh_db: URL) -> None:
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0009_conversation_summary")
    engine = _engine(fresh_db)
    try:
        user_id, conv_id = uuid.uuid4(), uuid.uuid4()
        with engine.begin() as conn:
            conn.execute(
                text("INSERT INTO users (id, email, password_hash) VALUES (:u, :e, 'x')"),
                {"u": user_id, "e": f"{user_id.hex}@example.test"},
            )
            conn.execute(
                text(
                    "INSERT INTO conversations (id, user_id, summary_encrypted)"
                    " VALUES (:c, :u, :s)"
                ),
                {"c": conv_id, "u": user_id, "s": b"ciphertext"},
            )
        with pytest.raises(RuntimeError, match="refusing to downgrade 0009"):
            command.downgrade(cfg, "-1")
        assert _version(engine) == "0009_conversation_summary"  # nothing was changed
    finally:
        engine.dispose()


def test_0009_downgrade_succeeds_when_no_summary_exists(fresh_db: URL) -> None:
    """Negative control: the SAME conversation with a NULL summary (the normal case for most
    conversations) does not block the downgrade — only a real, non-null summary does."""
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0009_conversation_summary")
    engine = _engine(fresh_db)
    try:
        user_id = uuid.uuid4()
        with engine.begin() as conn:
            conn.execute(
                text("INSERT INTO users (id, email, password_hash) VALUES (:u, :e, 'x')"),
                {"u": user_id, "e": f"{user_id.hex}@example.test"},
            )
            conn.execute(
                text("INSERT INTO conversations (id, user_id) VALUES (:c, :u)"),
                {"c": uuid.uuid4(), "u": user_id},
            )
        command.downgrade(cfg, "-1")
        assert _version(engine) == "0008_admin_dashboard"
    finally:
        engine.dispose()


def test_0009_summary_encrypted_follows_the_conversations_table_grants(
    db_engine: Engine,
) -> None:
    """No new grant statement (X4): the column rides on 0005's existing table-level grants
    (secrag_purger SELECT+DELETE, secrag_backup SELECT) -- confirmed at the COLUMN level
    too, not just inferred from the table-level test above."""

    def can_column(role: str, column: str, privilege: str) -> bool:
        with db_engine.connect() as conn:
            return bool(
                conn.execute(
                    text("SELECT has_column_privilege(:r, 'public.conversations', :c, :p)"),
                    {"r": role, "c": column, "p": privilege},
                ).scalar_one()
            )

    assert can_column("secrag_purger", "summary_encrypted", "SELECT")
    assert can_column("secrag_backup", "summary_encrypted", "SELECT")


# --- 0010 (T15.2.1: sessions.device_hint, block 15-B) ------------------------------------


def test_0010_round_trip_on_an_empty_database(fresh_db: URL) -> None:
    """Targets 0010 directly (not "head"): the next migration to land stacks on top of this
    one and gets its own test here, not a rewrite of this one (see the 0009 comment above for
    why "head" is never used in these per-migration round-trip tests)."""
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0010_session_device_hint")
    engine = _engine(fresh_db)
    try:
        assert _version(engine) == "0010_session_device_hint"
        command.downgrade(cfg, "-1")
        assert _version(engine) == "0009_conversation_summary"
        command.upgrade(cfg, "0010_session_device_hint")
        assert _version(engine) == "0010_session_device_hint"
    finally:
        engine.dispose()


def test_0010_downgrade_refuses_while_a_session_holds_a_device_hint(fresh_db: URL) -> None:
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0010_session_device_hint")
    engine = _engine(fresh_db)
    try:
        user_id = uuid.uuid4()
        with engine.begin() as conn:
            conn.execute(
                text("INSERT INTO users (id, email, password_hash) VALUES (:u, :e, 'x')"),
                {"u": user_id, "e": f"{user_id.hex}@example.test"},
            )
            conn.execute(
                text(
                    "INSERT INTO sessions (id, user_id, created_at, last_seen_at,"
                    " idle_expires_at, absolute_expires_at, device_hint)"
                    " VALUES (:s, :u, now(), now(), now(), now(), 'Chrome on Windows')"
                ),
                {"s": uuid.uuid4().hex, "u": user_id},
            )
        with pytest.raises(RuntimeError, match="refusing to downgrade 0010"):
            command.downgrade(cfg, "-1")
        assert _version(engine) == "0010_session_device_hint"  # nothing was changed
    finally:
        engine.dispose()


def test_0010_downgrade_succeeds_when_no_device_hint_exists(fresh_db: URL) -> None:
    """Negative control: the SAME session with a NULL device_hint (the normal case before
    this migration's own upgrade sets one) does not block the downgrade — only a real,
    non-null hint does."""
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0010_session_device_hint")
    engine = _engine(fresh_db)
    try:
        user_id = uuid.uuid4()
        with engine.begin() as conn:
            conn.execute(
                text("INSERT INTO users (id, email, password_hash) VALUES (:u, :e, 'x')"),
                {"u": user_id, "e": f"{user_id.hex}@example.test"},
            )
            conn.execute(
                text(
                    "INSERT INTO sessions (id, user_id, created_at, last_seen_at,"
                    " idle_expires_at, absolute_expires_at)"
                    " VALUES (:s, :u, now(), now(), now(), now())"
                ),
                {"s": uuid.uuid4().hex, "u": user_id},
            )
        command.downgrade(cfg, "-1")
        assert _version(engine) == "0009_conversation_summary"
    finally:
        engine.dispose()


# --- 0010, part 2 (T15.3.1: audit_events + daily_token_budget, block 15-C) ----------------


def test_0010_copies_admin_actions_into_audit_events(fresh_db: URL) -> None:
    """T15.3.1: an admin_actions row that exists BEFORE 0010 runs is copied into
    audit_events (writes switch from here on; admin_actions itself is kept)."""
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0009_conversation_summary")
    engine = _engine(fresh_db)
    try:
        # 0008 (admin_actions) is already on this DB -- insert one row before 0010 runs.
        admin_id = uuid.uuid4()
        with engine.begin() as conn:
            conn.execute(
                text("INSERT INTO users (id, email, password_hash) VALUES (:u, :e, 'x')"),
                {"u": admin_id, "e": f"{admin_id.hex}@example.test"},
            )
            conn.execute(
                text(
                    "INSERT INTO admin_actions (admin_user_id, action, target, result)"
                    " VALUES (:a, 'erase_user', 'req-1', 'accepted')"
                ),
                {"a": admin_id},
            )
        command.upgrade(cfg, "0010_session_device_hint")
        with engine.connect() as conn:
            row = conn.execute(
                text(
                    "SELECT event_type, user_id, target, result FROM audit_events"
                    " WHERE event_type = 'admin_action'"
                )
            ).one()
        assert row == ("admin_action", admin_id, "erase_user:req-1", "accepted")
        # admin_actions itself is KEPT (expand-only; a later contract release drops it).
        with engine.connect() as conn:
            assert conn.execute(text("SELECT count(*) FROM admin_actions")).scalar_one() == 1
    finally:
        engine.dispose()


def test_0010_downgrade_refuses_while_an_audit_event_has_a_user_id(fresh_db: URL) -> None:
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0010_session_device_hint")
    engine = _engine(fresh_db)
    try:
        user_id = uuid.uuid4()
        with engine.begin() as conn:
            conn.execute(
                text("INSERT INTO users (id, email, password_hash) VALUES (:u, :e, 'x')"),
                {"u": user_id, "e": f"{user_id.hex}@example.test"},
            )
            conn.execute(
                text(
                    "INSERT INTO audit_events (event_type, user_id, result)"
                    " VALUES ('login_success', :u, 'success')"
                ),
                {"u": user_id},
            )
        with pytest.raises(RuntimeError, match="refusing to downgrade 0010"):
            command.downgrade(cfg, "-1")
        assert _version(engine) == "0010_session_device_hint"  # nothing was changed
    finally:
        engine.dispose()


def test_0010_downgrade_succeeds_when_every_audit_event_user_id_is_null(fresh_db: URL) -> None:
    """Negative control: a pseudonymised (user_id NULL) audit row does not block the
    downgrade -- only a row still carrying a real user_id does."""
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0010_session_device_hint")
    engine = _engine(fresh_db)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO audit_events (event_type, user_id, result)"
                    " VALUES ('login_success', NULL, 'success')"
                )
            )
        command.downgrade(cfg, "-1")
        assert _version(engine) == "0009_conversation_summary"
    finally:
        engine.dispose()


def test_0010_grants_follow_the_migration_map(db_engine: Engine) -> None:
    def can(role: str, table: str, privilege: str) -> bool:
        with db_engine.connect() as conn:
            return bool(
                conn.execute(
                    text("SELECT has_table_privilege(:r, :t, :p)"),
                    {"r": role, "t": f"public.{table}", "p": privilege},
                ).scalar_one()
            )

    def can_column(role: str, table: str, column: str, privilege: str) -> bool:
        with db_engine.connect() as conn:
            return bool(
                conn.execute(
                    text("SELECT has_column_privilege(:r, :t, :c, :p)"),
                    {"r": role, "t": f"public.{table}", "c": column, "p": privilege},
                ).scalar_one()
            )

    # secrag_app (T15.3.3/T15.3.7): append-only on audit_events -- INSERT/SELECT, never
    # UPDATE/DELETE, EXCEPT the one column T15.3.7/15-C2 added (the erasure scrub's own
    # UPDATE (target) -- `has_table_privilege(..., 'UPDATE')` is true the moment ANY column
    # has it, so the table-level check below moved to `can_column` for the column that
    # actually matters: `target` is grantable, every other column (here: `result`) is not.
    assert can("secrag_app", "audit_events", "SELECT")
    assert can("secrag_app", "audit_events", "INSERT")
    assert not can("secrag_app", "audit_events", "DELETE")
    assert can_column("secrag_app", "audit_events", "target", "UPDATE")
    assert not can_column("secrag_app", "audit_events", "result", "UPDATE")
    # secrag_app: broad CRUD elsewhere (the blanket grant every other table gets).
    assert can("secrag_app", "conversations", "SELECT")
    assert can("secrag_app", "conversations", "INSERT")
    assert can("secrag_app", "conversations", "UPDATE")
    assert can("secrag_app", "conversations", "DELETE")
    assert can("secrag_app", "daily_token_budget", "INSERT")
    # secrag_app: write-once first-boot table -- never UPDATE/DELETE the fingerprint.
    assert can("secrag_app", "master_key_fingerprint", "SELECT")
    assert can("secrag_app", "master_key_fingerprint", "INSERT")
    assert not can("secrag_app", "master_key_fingerprint", "UPDATE")
    assert not can("secrag_app", "master_key_fingerprint", "DELETE")
    # secrag_app: purger/Job bookkeeping -- read-only (T15.3.7/15-C2: the admin dashboard's
    # own erasure panel reads the latest run through the API's own session).
    assert can("secrag_app", "purger_runs", "SELECT")
    assert not can("secrag_app", "purger_runs", "INSERT")
    assert not can("secrag_app", "purger_runs", "UPDATE")
    assert not can("secrag_app", "purger_runs", "DELETE")

    # secrag_purger (X4, T15.3.5): pseudonymise audit_events (column UPDATE only, never
    # DELETE -- the row is kept); delete daily_token_budget outright.
    assert can_column("secrag_purger", "audit_events", "user_id", "UPDATE")
    assert not can_column("secrag_purger", "audit_events", "event_type", "UPDATE")
    assert not can("secrag_purger", "audit_events", "DELETE")
    assert can("secrag_purger", "daily_token_budget", "DELETE")

    # secrag_retention (T15.3.4): DELETE on audit_events only, nothing else.
    assert can("secrag_retention", "audit_events", "SELECT")
    assert can("secrag_retention", "audit_events", "DELETE")
    assert not can("secrag_retention", "audit_events", "UPDATE")
    assert not can("secrag_retention", "sessions", "SELECT")


# --- 0011 (T15.2.12: user_mfa.last_totp_step, block 15-B2) --------------------------------


def test_0011_round_trip_on_an_empty_database(fresh_db: URL) -> None:
    """Targets 0011 directly (not "head"): the next migration to land stacks on top of this
    one and gets its own test here, not a rewrite of this one (see the 0009 comment above
    for why "head" is never used in these per-migration round-trip tests)."""
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0011_totp_replay")
    engine = _engine(fresh_db)
    try:
        assert _version(engine) == "0011_totp_replay"
        command.downgrade(cfg, "-1")
        assert _version(engine) == "0010_session_device_hint"
        command.upgrade(cfg, "0011_totp_replay")
        assert _version(engine) == "0011_totp_replay"
    finally:
        engine.dispose()


def test_0011_downgrade_refuses_while_a_user_has_an_accepted_totp_step(fresh_db: URL) -> None:
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0011_totp_replay")
    engine = _engine(fresh_db)
    try:
        user_id = uuid.uuid4()
        with engine.begin() as conn:
            conn.execute(
                text("INSERT INTO users (id, email, password_hash) VALUES (:u, :e, 'x')"),
                {"u": user_id, "e": f"{user_id.hex}@example.test"},
            )
            conn.execute(
                text(
                    "INSERT INTO user_mfa (user_id, secret_encrypted, enabled, last_totp_step)"
                    " VALUES (:u, :s, true, 123456789)"
                ),
                {"u": user_id, "s": b"not-really-encrypted-in-this-test"},
            )
        with pytest.raises(RuntimeError, match="refusing to downgrade 0011"):
            command.downgrade(cfg, "-1")
        assert _version(engine) == "0011_totp_replay"  # nothing was changed
    finally:
        engine.dispose()


def test_0011_downgrade_succeeds_when_no_totp_step_is_recorded(fresh_db: URL) -> None:
    """Negative control: the SAME account with a NULL last_totp_step (the normal case
    before any code is ever accepted) does not block the downgrade -- only a real,
    non-null step does."""
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0011_totp_replay")
    engine = _engine(fresh_db)
    try:
        user_id = uuid.uuid4()
        with engine.begin() as conn:
            conn.execute(
                text("INSERT INTO users (id, email, password_hash) VALUES (:u, :e, 'x')"),
                {"u": user_id, "e": f"{user_id.hex}@example.test"},
            )
            conn.execute(
                text(
                    "INSERT INTO user_mfa (user_id, secret_encrypted, enabled)"
                    " VALUES (:u, :s, false)"
                ),
                {"u": user_id, "s": b"not-really-encrypted-in-this-test"},
            )
        command.downgrade(cfg, "-1")
        assert _version(engine) == "0010_session_device_hint"
    finally:
        engine.dispose()


# --- 0012 (T15.9.1/T15.9.2: users.must_change_password + new_accounts_daily, block 15-G1) --


def test_0012_round_trip_on_an_empty_database(fresh_db: URL) -> None:
    """Targets 0012 directly (not "head"): the next migration to land stacks on top of this
    one and gets its own test here, not a rewrite of this one (see the 0009 comment above
    for why "head" is never used in these per-migration round-trip tests)."""
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0012_must_change_password")
    engine = _engine(fresh_db)
    try:
        assert _version(engine) == "0012_must_change_password"
        command.downgrade(cfg, "-1")
        assert _version(engine) == "0011_totp_replay"
        command.upgrade(cfg, "0012_must_change_password")
        assert _version(engine) == "0012_must_change_password"
    finally:
        engine.dispose()


def test_0012_downgrade_refuses_while_a_user_must_change_password(fresh_db: URL) -> None:
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0012_must_change_password")
    engine = _engine(fresh_db)
    try:
        user_id = uuid.uuid4()
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO users (id, email, password_hash, must_change_password)"
                    " VALUES (:u, :e, NULL, true)"
                ),
                {"u": user_id, "e": f"{user_id.hex}@example.test"},
            )
        with pytest.raises(RuntimeError, match="refusing to downgrade 0012"):
            command.downgrade(cfg, "-1")
        assert _version(engine) == "0012_must_change_password"  # nothing was changed
    finally:
        engine.dispose()


def test_0012_downgrade_succeeds_when_no_user_must_change_password(fresh_db: URL) -> None:
    """Negative control: the SAME account with the normal, default ``false`` value does not
    block the downgrade -- only a real ``true`` does."""
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0012_must_change_password")
    engine = _engine(fresh_db)
    try:
        user_id = uuid.uuid4()
        with engine.begin() as conn:
            conn.execute(
                text("INSERT INTO users (id, email, password_hash) VALUES (:u, :e, 'x')"),
                {"u": user_id, "e": f"{user_id.hex}@example.test"},
            )
        command.downgrade(cfg, "-1")
        assert _version(engine) == "0011_totp_replay"
    finally:
        engine.dispose()


# --- 0013 (T15.9.4: signup_invites, block 15-G2) -------------------------------------------


def test_0013_round_trip_on_an_empty_database(fresh_db: URL) -> None:
    """Always safe to drop (no "silently resurrects a security gap" risk, unlike 0012's
    ``must_change_password``) -- a plain round trip is the whole trio here."""
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, "0013_signup_invites")
    engine = _engine(fresh_db)
    try:
        assert _version(engine) == "0013_signup_invites"
        command.downgrade(cfg, "-1")
        assert _version(engine) == "0012_must_change_password"
        command.upgrade(cfg, "0013_signup_invites")
        assert _version(engine) == "0013_signup_invites"
    finally:
        engine.dispose()


def test_0013_grants_follow_the_migration_map(db_engine: Engine) -> None:
    def can(role: str, privilege: str) -> bool:
        with db_engine.connect() as conn:
            return bool(
                conn.execute(
                    text("SELECT has_table_privilege(:r, 'public.signup_invites', :p)"),
                    {"r": role, "p": privilege},
                ).scalar_one()
            )

    def can_column(role: str, column: str, privilege: str) -> bool:
        with db_engine.connect() as conn:
            return bool(
                conn.execute(
                    text("SELECT has_column_privilege(:r, 'public.signup_invites', :c, :p)"),
                    {"r": role, "c": column, "p": privilege},
                ).scalar_one()
            )

    # secrag_app: narrowed -- SELECT/INSERT/UPDATE but never DELETE (changes-since-plan
    # item (a): only the purger's retention sweep deletes a closed invite).
    assert can("secrag_app", "SELECT")
    assert can("secrag_app", "INSERT")
    assert can("secrag_app", "UPDATE")
    assert not can("secrag_app", "DELETE")
    # secrag_purger: both jobs it runs on this table -- the X3 created_by pseudonymisation
    # step and the age-based retention sweep (rag_app.invites.purge_expired_invites).
    assert can("secrag_purger", "SELECT")
    assert can("secrag_purger", "DELETE")
    assert can_column("secrag_purger", "created_by", "UPDATE")
    assert not can("secrag_purger", "INSERT")
    # secrag_backup: covered by its own ALTER DEFAULT PRIVILEGES (no explicit grant needed).
    assert can("secrag_backup", "SELECT")
    assert not can("secrag_backup", "UPDATE")


def test_0006_grants_follow_the_migration_map(db_engine: Engine) -> None:
    def can(role: str, privilege: str) -> bool:
        with db_engine.connect() as conn:
            return bool(
                conn.execute(
                    text("SELECT has_table_privilege(:r, 'public.sessions', :p)"),
                    {"r": role, "p": privilege},
                ).scalar_one()
            )

    p = "secrag_purger"
    assert can(p, "SELECT") and can(p, "DELETE")
    assert not can(p, "INSERT")
    assert can("secrag_backup", "SELECT") and not can("secrag_backup", "UPDATE")


def test_0005_grants_follow_the_migration_map(db_engine: Engine) -> None:
    def can(role: str, table: str, privilege: str) -> bool:
        with db_engine.connect() as conn:
            return bool(
                conn.execute(
                    text("SELECT has_table_privilege(:r, :t, :p)"),
                    {"r": role, "t": f"public.{table}", "p": privilege},
                ).scalar_one()
            )

    def can_column(role: str, table: str, column: str, privilege: str) -> bool:
        with db_engine.connect() as conn:
            return bool(
                conn.execute(
                    text("SELECT has_column_privilege(:r, :t, :c, :p)"),
                    {"r": role, "t": f"public.{table}", "c": column, "p": privilege},
                ).scalar_one()
            )

    p = "secrag_purger"
    for table in ("messages", "conversations", "email_verification_tokens"):
        assert can(p, table, "SELECT") and can(p, table, "DELETE"), table
        assert can_column(p, table, "id", "UPDATE"), table
        assert not can(p, table, "INSERT"), table
    assert not can_column(p, "messages", "content_encrypted", "UPDATE")
    assert all(can(p, "users", x) for x in ("SELECT", "UPDATE", "DELETE"))
    assert not can(p, "users", "INSERT")
    assert can(p, "deletion_requests", "UPDATE") and not can(p, "deletion_requests", "DELETE")
    assert can(p, "user_keys", "SELECT") and not can(p, "user_keys", "DELETE")
    assert can(p, "purger_runs", "INSERT") and can(p, "purger_runs", "UPDATE")
    for table in ("chunks", "documents", "master_key_fingerprint", "usage_daily"):
        assert not can(p, table, "SELECT"), table
    for table in ("master_key_fingerprint", "purger_runs", "usage_daily", "users"):
        assert can("secrag_backup", table, "SELECT"), table
        assert not can("secrag_backup", table, "UPDATE"), table


def _load_0005() -> ModuleType:
    spec = importlib.util.spec_from_file_location("m0005", MIGRATION_0005)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_0005_fails_clearly_when_a_role_is_missing(db_engine: Engine) -> None:
    module = _load_0005()
    module.REQUIRED_ROLES = ("secrag_purger", "secrag_role_that_does_not_exist")
    with db_engine.connect() as conn, Operations.context(MigrationContext.configure(conn)):
        with pytest.raises(RuntimeError, match="secrag_role_that_does_not_exist"):
            module._require_roles()


def test_a_broken_downgrade_fails_the_round_trip(fresh_db: URL, tmp_path: Path) -> None:
    """Row 27: `alembic downgrade -1` (what `migrations-roundtrip` runs) exits non-zero when a
    migration's downgrade is broken."""
    scripts = tmp_path / "migrations"
    shutil.copytree(
        BACKEND_DIR / "migrations", scripts, ignore=shutil.ignore_patterns("__pycache__")
    )
    (scripts / "versions" / "0099_broken_downgrade.py").write_text(
        '"""broken downgrade (test only)"""\n'
        "from alembic import op\n"
        'revision = "0099_broken_downgrade"\n'
        f'down_revision = "{_head_revision()}"\n'
        "branch_labels = None\n"
        "depends_on = None\n\n\n"
        "def upgrade():\n"
        '    op.execute("CREATE TABLE broken_probe (id int)")\n\n\n'
        "def downgrade():\n"
        '    op.execute("DROP TABLE table_that_does_not_exist")\n',
        encoding="utf-8",
    )
    ini = tmp_path / "alembic.ini"
    ini.write_text(
        (BACKEND_DIR / "alembic.ini")
        .read_text(encoding="utf-8")
        .replace("script_location = migrations", f"script_location = {scripts}"),
        encoding="utf-8",
    )
    env = dict(os.environ, DATABASE_URL=fresh_db.render_as_string(hide_password=False))

    def alembic(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "alembic", "-c", str(ini), *args],
            cwd=BACKEND_DIR,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )

    up = alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr
    down = alembic("downgrade", "-1")
    assert down.returncode != 0
    assert "table_that_does_not_exist" in down.stderr


# --- 0025 (fix round 2: sessions.prior_login_at backfill for pre-existing rows) -----------


def test_0025_backfills_prior_login_at_for_a_session_that_predates_this_migration(
    fresh_db: URL,
) -> None:
    """A session row inserted BEFORE 0025 runs (the column does not exist yet) must not be
    left NULL once it does -- the notice route (``rag_app.api.features.inactivity.
    account_inactivity_notice``) treats NULL as "first-ever session" and falls back to
    ``users.created_at``, which can trip the warn threshold immediately on an old account
    even though it has been logging in all along. On the OLD migration (a plain
    ``ADD COLUMN``, no backfill) this assertion fails (``prior_login_at`` stays ``NULL``)."""
    migrations_dir = BACKEND_DIR / "migrations"
    this_revision = _revision_by_slug(migrations_dir, "session_prior_login")
    cfg = _alembic(fresh_db)
    command.upgrade(cfg, this_revision.down_revision)
    engine = _engine(fresh_db)
    try:
        user_id = uuid.uuid4()
        last_login = dt.datetime(2020, 1, 1, tzinfo=dt.UTC)
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO users (id, email, password_hash, last_login_at)"
                    " VALUES (:u, :e, 'x', :t)"
                ),
                {"u": user_id, "e": f"{user_id.hex}@example.test", "t": last_login},
            )
            conn.execute(
                text(
                    "INSERT INTO sessions (id, user_id, created_at, last_seen_at,"
                    " idle_expires_at, absolute_expires_at)"
                    " VALUES (:s, :u, now(), now(), now(), now())"
                ),
                {"s": uuid.uuid4().hex, "u": user_id},
            )
        command.upgrade(cfg, this_revision.revision)
        with engine.connect() as conn:
            prior = conn.execute(
                text("SELECT prior_login_at FROM sessions WHERE user_id = :u"), {"u": user_id}
            ).scalar_one()
        assert prior == last_login
    finally:
        engine.dispose()


# --- fingerprint --------------------------------------------------------------------------


@pytest.fixture()
def migrated(fresh_db: URL) -> Iterator[Engine]:
    command.upgrade(_alembic(fresh_db), "head")
    engine = _engine(fresh_db)
    try:
        yield engine
    finally:
        engine.dispose()


def _stored(engine: Engine) -> list[str]:
    with engine.connect() as conn:
        return [
            str(r[0]) for r in conn.execute(text("SELECT fingerprint FROM master_key_fingerprint"))
        ]


def test_first_start_stores_the_fingerprint_and_the_same_key_starts(migrated: Engine) -> None:
    key = Fernet.generate_key().decode()
    _seed_user(migrated, master=key)
    assert check_master_key_fingerprint(migrated, key) == "stored"
    assert _stored(migrated) == [fingerprint(key)]
    assert check_master_key_fingerprint(migrated, key) == "match"
    assert _stored(migrated) == [fingerprint(key)]


def test_a_different_key_aborts(migrated: Engine) -> None:
    key, other = Fernet.generate_key().decode(), Fernet.generate_key().decode()
    check_master_key_fingerprint(migrated, key)
    with pytest.raises(MasterKeyMismatchError) as info:
        check_master_key_fingerprint(migrated, other)
    assert key not in str(info.value) and other not in str(info.value)
    assert fingerprint(key) not in str(info.value)
    assert _stored(migrated) == [fingerprint(key)]  # never overwritten


def test_unreadable_keys_block_the_first_fingerprint_write(migrated: Engine) -> None:
    """R5-5: with no fingerprint yet, a key that cannot unwrap every stored user key refuses
    to start and stores nothing."""
    key = Fernet.generate_key().decode()
    _seed_user(migrated, master=key)
    _seed_user(migrated, master=Fernet.generate_key().decode())  # wrapped by an old key
    with pytest.raises(UnreadableKeysError, match="1 of 2 stored user keys"):
        check_master_key_fingerprint(migrated, key)
    assert _stored(migrated) == []


def test_api_lifespan_end_to_end(migrated: Engine, monkeypatch: pytest.MonkeyPatch) -> None:
    """`with TestClient(app)`: first start stores, same key restarts, another key aborts."""
    url = migrated.url.render_as_string(hide_password=False)
    key, other = Fernet.generate_key().decode(), Fernet.generate_key().decode()

    def settings(master: str) -> Settings:
        return Settings(
            _env_file=None,
            database_url=url,
            jwt_secret="j" * 40,
            csrf_secret="c" * 40,
            lockout_hmac_secret="l" * 40,
            client_ip_hmac_keys="k" * 32,
            data_master_key=master,
            auth_mode="enterprise",  # T15.9.1: no default with ENV=prod
        )

    # T11.4.1: the lifespan now also warms up the real (heavy, downloaded) cross-encoder —
    # this DB test is about the master-key fingerprint, not the reranker, so stub it.
    class _NoWarmupReranker:
        def warm_up(self) -> None:
            return None

    monkeypatch.setattr(
        "rag_app.api.app.reranking.get_shared_reranker", lambda: _NoWarmupReranker()
    )
    monkeypatch.setattr("rag_app.api.app.get_settings", lambda: settings(key))
    with TestClient(create_app()) as client:
        assert client.get("/health").status_code == 200
    assert _stored(migrated) == [fingerprint(key)]
    with TestClient(create_app()) as client:
        assert client.get("/health").status_code == 200
    monkeypatch.setattr("rag_app.api.app.get_settings", lambda: settings(other))
    with pytest.raises(MasterKeyMismatchError), TestClient(create_app()):
        pass
