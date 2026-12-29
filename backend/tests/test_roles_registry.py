"""The `role_heartbeats` table (0028, T16.8.1a, block 16b-roles-be): upsert + staleness
filtering against a real Postgres database."""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from rag_app.roles import registry

pytestmark = pytest.mark.db


@pytest.fixture(autouse=True)
def _empty_role_heartbeats_table(db_engine: Engine) -> None:
    """Same "clear the shared table before each test" precedent as
    `test_jobs_queue.py`'s own `_empty_jobs_table` -- `db_url` is session-scoped."""
    with db_engine.begin() as conn:
        conn.execute(text("DELETE FROM role_heartbeats"))


def test_first_heartbeat_inserts_a_row(db_engine: Engine) -> None:
    instance_id = uuid.uuid4()
    with Session(db_engine) as session:
        registry.record_heartbeat(
            session, instance_id, "worker", "v1.2.3", ["qwen2.5:7b"], {"gpu": "none"}
        )
        [row] = registry.active_roles(session, dt.timedelta(minutes=5))
        assert row.instance_id == instance_id
        assert row.role == "worker"
        assert row.version == "v1.2.3"
        assert row.models == ["qwen2.5:7b"]
        assert row.hardware == {"gpu": "none"}


def test_a_later_heartbeat_from_the_same_instance_updates_in_place_not_a_second_row(
    db_engine: Engine,
) -> None:
    instance_id = uuid.uuid4()
    with Session(db_engine) as session:
        registry.record_heartbeat(session, instance_id, "all", "v1", ["a"], {})
        registry.record_heartbeat(session, instance_id, "all", "v2", ["a", "b"], {"ram_gb": 16})
        rows = registry.active_roles(session, dt.timedelta(minutes=5))
        assert len(rows) == 1
        assert rows[0].version == "v2"
        assert rows[0].models == ["a", "b"]
        assert rows[0].hardware == {"ram_gb": 16}


def test_two_different_instances_produce_two_rows(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        registry.record_heartbeat(session, uuid.uuid4(), "api", "v1", [], {})
        registry.record_heartbeat(session, uuid.uuid4(), "worker", "v1", [], {})
        rows = registry.active_roles(session, dt.timedelta(minutes=5))
        assert {r.role for r in rows} == {"api", "worker"}


def test_a_stale_heartbeat_is_excluded_by_the_cutoff(db_engine: Engine) -> None:
    instance_id = uuid.uuid4()
    with Session(db_engine) as session:
        registry.record_heartbeat(session, instance_id, "worker", "v1", [], {})
        session.execute(
            text(
                "UPDATE role_heartbeats SET last_seen_at = now() - interval '1 hour'"
                " WHERE instance_id = :id"
            ),
            {"id": instance_id},
        )
        session.commit()
        assert registry.active_roles(session, dt.timedelta(minutes=5)) == []
        # a wider cutoff still sees it
        assert len(registry.active_roles(session, dt.timedelta(hours=2))) == 1


def test_role_check_constraint_rejects_an_invalid_role(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        with pytest.raises(Exception):  # noqa: B017, PT011 - a real CHECK-constraint error
            session.execute(
                text(
                    "INSERT INTO role_heartbeats (instance_id, role, version)"
                    " VALUES (:id, 'bogus', 'v1')"
                ),
                {"id": uuid.uuid4()},
            )
            session.commit()
