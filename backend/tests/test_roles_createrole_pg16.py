"""PG16 role-admin-option boundary (DEBT-078, T16.7.12).

Empirical proof, against the same PG16 image every target uses (``pgvector/pgvector:pg16``,
``compose.gate.yml``/``docker-compose.yml``), that a non-superuser ``CREATEROLE`` holder cannot
repair a role it did not itself create -- even with ``CREATEROLE``, even by explicitly trying
``GRANT ... WITH ADMIN OPTION``. This is why the only correct fix for CNPG's roles Job
(``scripts/k8s/deploy-local.sh``) is closing the ordering race between the Cluster's `Ready`
condition and CNPG's own `managed.roles` reconciliation of `rag` -- see
``test_k8s_deploy_order.py::test_cnpg_roles_are_checked_reconciled_before_roles_job_is_applied`` --
never a `db/roles.sql`/`scripts/db/apply_roles.sh` change (those stay IDENTICAL on every target,
X12): a self-repair statement in that shared file would raise ``insufficient_privilege`` on k3d
every single time it ran against a role it did not create, which is strictly worse than today.

This test fails (``AssertionError``/no exception raised) if PostgreSQL's behaviour here were
ever to change (e.g. a future ``createrole_self_grant``-style relaxation) -- a deliberate
regression guard for the assumption the k3d fix depends on, not just documentation.
"""

from __future__ import annotations

import secrets

import pytest
from sqlalchemy import Engine, text

pytestmark = pytest.mark.db


def test_createrole_holder_cannot_repair_a_role_created_by_someone_else(
    db_engine: Engine,
) -> None:
    owner = f"t_owner_{secrets.token_hex(6)}"
    target = f"t_target_{secrets.token_hex(6)}"
    with db_engine.connect() as conn:
        # `owner` is a non-superuser CREATEROLE holder -- the same attributes CNPG's
        # declarative `managed.roles` grants `rag` (deploy/k8s/base/cnpg/cluster.yaml).
        conn.execute(text(f'CREATE ROLE "{owner}" NOLOGIN NOSUPERUSER CREATEROLE'))
        # `target` is created by THIS (superuser/owner) connection, never by `owner` --
        # simulating DEBT-078's "created by another role" scenario.
        conn.execute(text(f'CREATE ROLE "{target}" NOLOGIN'))
        conn.commit()
    try:
        with db_engine.connect() as conn:
            conn.execute(text(f'SET ROLE "{owner}"'))
            with pytest.raises(Exception, match="insufficient_privilege|permission denied"):
                conn.execute(text(f"ALTER ROLE \"{target}\" PASSWORD 'x'"))
            conn.rollback()
            conn.execute(text(f'SET ROLE "{owner}"'))
            with pytest.raises(Exception, match="permission denied"):
                conn.execute(text(f'GRANT "{target}" TO "{owner}" WITH ADMIN OPTION'))
            conn.rollback()
    finally:
        with db_engine.connect() as conn:
            conn.execute(text(f'DROP ROLE IF EXISTS "{target}"'))
            conn.execute(text(f'DROP ROLE IF EXISTS "{owner}"'))
            conn.commit()


def test_createrole_holder_does_get_admin_option_on_a_role_it_creates_itself(
    db_engine: Engine,
) -> None:
    """The contrast case: when `owner` itself runs `CREATE ROLE`, PG16 DOES auto-grant it
    ADMIN OPTION -- confirmed live against a fresh k3d cluster (today's run: `rag` created
    secrag_purger/secrag_backup/secrag_app/secrag_retention and could immediately log-in-grant
    all four). This is why closing the ordering race (not a SQL self-grant) is sufficient."""
    owner = f"t_owner2_{secrets.token_hex(6)}"
    target = f"t_target2_{secrets.token_hex(6)}"
    with db_engine.connect() as conn:
        conn.execute(text(f'CREATE ROLE "{owner}" NOLOGIN NOSUPERUSER CREATEROLE'))
        conn.commit()
    try:
        with db_engine.connect() as conn:
            conn.execute(text(f'SET ROLE "{owner}"'))
            conn.execute(text(f'CREATE ROLE "{target}" NOLOGIN'))
            # no exception: owner created it, so owner already has ADMIN OPTION on it.
            conn.execute(text(f"ALTER ROLE \"{target}\" PASSWORD 'x'"))
            conn.commit()
            admin_option = conn.execute(
                text(
                    "SELECT am.admin_option FROM pg_auth_members am"
                    " JOIN pg_roles r ON r.oid = am.roleid"
                    " JOIN pg_roles m ON m.oid = am.member"
                    " WHERE r.rolname = :target AND m.rolname = :owner"
                ),
                {"target": target, "owner": owner},
            ).scalar_one()
            assert admin_option is True
            # The previous `commit()` made the `SET ROLE` stick (unlike test 1 above, where
            # every `SET ROLE` sits inside a transaction that gets rolled back -- PG treats a
            # plain `SET ROLE` as transactional, undone by ROLLBACK, but NOT by COMMIT): revert
            # explicitly before this connection goes back to the pool, or the pooled connection
            # keeps running as `owner` and the cleanup below fails with "current user cannot be
            # dropped" (caught by this test itself the first time it ran).
            conn.execute(text("RESET ROLE"))
            conn.commit()
    finally:
        with db_engine.connect() as conn:
            conn.execute(text(f'DROP ROLE IF EXISTS "{target}"'))
            conn.execute(text(f'DROP ROLE IF EXISTS "{owner}"'))
            conn.commit()
