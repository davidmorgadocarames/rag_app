"""This block's own ``invite_department`` migration and its own backfill: every
pre-existing ``signup_invites`` row -- open or closed -- gets the placeholder (``is_demo``)
department, never a revoke and never a guess derived from the creating admin's own
membership.

Seeds rows directly against the schema as it stood right before this migration (migrated
only to ``0024_departments``, unaffected by this migration's own renumbering onto whatever
`next`'s actual head is at merge time) on a throwaway database this file creates and drops
itself -- never the session-scoped ``db_url`` harness database (``conftest.py``), which is
already migrated past this one by the time any test body runs, so it could never show the
backfill actually happening."""

from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import URL

from db_harness import apply_roles, assert_harness_database, create_database, drop_database

BACKEND_DIR = Path(__file__).resolve().parents[1]

pytestmark = pytest.mark.db


def _migrate_to(url: URL, revision: str) -> None:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    rendered = url.render_as_string(hide_password=False).replace("%", "%%")
    cfg.set_main_option("sqlalchemy.url", rendered)
    cfg.attributes["configure_logger"] = False
    command.upgrade(cfg, revision)


@pytest.fixture()
def pre_0025_db(admin_url: URL) -> Iterator[tuple[URL, Engine]]:
    """A throwaway database migrated only up to ``0024_departments`` -- the schema right
    before this block's own ``invite_department`` migration."""
    url = create_database(admin_url)
    engine = create_engine(url, future=True)
    try:
        assert_harness_database(engine)
        apply_roles(engine)
        _migrate_to(url, "0024_departments")
        yield url, engine
    finally:
        engine.dispose()
        drop_database(admin_url, url)


def test_backfill_gives_every_pre_existing_row_the_placeholder_never_a_revoke(
    pre_0025_db: tuple[URL, Engine],
) -> None:
    url, engine = pre_0025_db
    admin_id = uuid.uuid4()
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO users (id, email, password_hash, role, created_at)"
                " VALUES (:id, :email, 'x', 'admin', now())"
            ),
            {"id": admin_id, "email": "admin-backfill-test@example.test"},
        )

    open_id = uuid.uuid4()
    closed_redeemed_id = uuid.uuid4()
    closed_revoked_id = uuid.uuid4()
    closed_expired_id = uuid.uuid4()
    now = dt.datetime.now(dt.UTC)
    # (invite id, expires_at, redeemed_at, revoked_at) -- one of each close-state a
    # pre-existing row could be in, plus the still-open one the superseded (derive-or-
    # revoke) design would have treated differently.
    rows = [
        (open_id, now + dt.timedelta(days=1), None, None),
        (closed_redeemed_id, now + dt.timedelta(days=1), now, None),
        (closed_revoked_id, now + dt.timedelta(days=1), None, now),
        (closed_expired_id, now - dt.timedelta(days=1), None, None),
    ]
    with engine.begin() as conn:
        for invite_id, expires_at, redeemed_at, revoked_at in rows:
            conn.execute(
                text(
                    "INSERT INTO signup_invites (id, token_hash, created_by, expires_at,"
                    " redeemed_at, revoked_at, created_at)"
                    " VALUES (:id, :hash, :admin, :expires_at, :redeemed_at, :revoked_at,"
                    " now())"
                ),
                {
                    "id": invite_id,
                    "hash": f"hash-{invite_id.hex}",
                    "admin": admin_id,
                    "expires_at": expires_at,
                    "redeemed_at": redeemed_at,
                    "revoked_at": revoked_at,
                },
            )

    _migrate_to(url, "head")  # runs 0025, including its backfill, on these exact rows

    with engine.connect() as conn:
        placeholder_id = conn.execute(text("SELECT id FROM departments WHERE is_demo")).scalar_one()
        result = conn.execute(
            text(
                "SELECT id, department_id, redeemed_at, revoked_at FROM signup_invites"
                " WHERE id = ANY(:ids)"
            ),
            {"ids": [open_id, closed_redeemed_id, closed_revoked_id, closed_expired_id]},
        ).all()

    by_id = {row.id: row for row in result}
    for invite_id, _expires_at, redeemed_at, revoked_at in rows:
        row = by_id[invite_id]
        assert row.department_id == placeholder_id, f"{invite_id} did not get the placeholder"
        # Non-destructive: the backfill never SETS revoked_at/redeemed_at itself -- each row
        # keeps exactly the close-state it already had before the migration ran.
        assert (row.revoked_at is not None) == (revoked_at is not None)
        assert (row.redeemed_at is not None) == (redeemed_at is not None)
    # The one behaviour the superseded (derive-or-revoke) design would have broken: a
    # still-open, non-expired invite stays open (and therefore redeemable) after the
    # migration, even though its admin's own department could not be "safely derived" under
    # that design (this admin has none at all here).
    assert by_id[open_id].revoked_at is None
    assert by_id[open_id].redeemed_at is None
