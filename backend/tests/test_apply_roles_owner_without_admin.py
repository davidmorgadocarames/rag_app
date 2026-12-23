"""apply_roles.sh against a non-superuser CNPG-style owner that lacks ADMIN on an already
-existing ``secrag_purger``.

Reproduces a real incident: the k8s ``roles`` Job connected as the CNPG cluster
owner (``cluster.yaml``'s ``spec.managed.roles`` grants it ``CREATEROLE``, never superuser),
and ``secrag_purger`` already existed on the cluster without that owner's ADMIN OPTION on it
-- PG16 only self-grants ADMIN to the role that itself runs ``CREATE ROLE`` (see
``test_roles_createrole_pg16.py``), so an owner that finds the role already there (created by
someone else -- here, by the cluster's real superuser) can never repair it, no matter how it
got into that state. ``db/roles.sql``/``scripts/db/apply_roles.sh`` are unchanged (X12: one
script, every target); the fix is which credential the k8s ``roles`` Job connects with --
the CNPG superuser (``secrag-pg-superuser``, ``cluster.yaml``'s ``enableSuperuserAccess:
true``), which -- like every OTHER target's already-superuser owner -- never needs ADMIN to
ALTER a role it did not create.

Runs the real, unmodified script against a throwaway database + throwaway owner role (never
the shared harness's own ``secrag_purger`` password, never any real k3d/compose/Azure
credential).
"""

from __future__ import annotations

import os
import secrets
import shutil
import subprocess
from pathlib import Path

import pytest
from sqlalchemy import URL, create_engine, text

from db_harness import apply_roles as harness_apply_roles

pytestmark = pytest.mark.db

APPLY_ROLES = Path(__file__).resolve().parents[2] / "scripts" / "db" / "apply_roles.sh"


def _run_apply_roles(url: URL, purger_password: str) -> subprocess.CompletedProcess[str]:
    assert shutil.which("psql"), "psql is required for this test (CI and the gate have it)"
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in {"PGPASSWORD", "SECRAG_PURGER_PASSWORD", "SECRAG_BACKUP_PASSWORD"}
    }
    env["SECRAG_PURGER_PASSWORD"] = purger_password
    return subprocess.run(
        ["bash", str(APPLY_ROLES), url.render_as_string(hide_password=False)],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_owner_without_admin_fails_but_the_real_superuser_repairs_it(admin_url: URL) -> None:
    # secrets.token_hex only ever produces [0-9a-f] -- safe to interpolate directly into SQL
    # (never attacker-controlled), same precedent as conftest.py's own _app_login_sql.
    owner = f"t_cnpgowner_{secrets.token_hex(6)}"
    owner_password = secrets.token_hex(16)
    dbname = f"secrag_test_roleadmin_{secrets.token_hex(6)}"

    admin_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT", future=True)
    try:
        # Ensure secrag_purger (and friends) already exist, created by the REAL superuser --
        # never by the throwaway owner below -- exactly the "created by someone else"
        # starting condition. Idempotent: a no-op if an earlier test already applied it.
        harness_apply_roles(admin_engine)
        with admin_engine.connect() as conn:
            conn.execute(
                text(
                    f"CREATE ROLE \"{owner}\" LOGIN PASSWORD '{owner_password}'"
                    " NOSUPERUSER CREATEROLE"
                )
            )
            conn.execute(text(f'CREATE DATABASE "{dbname}" OWNER "{owner}"'))
        try:
            owner_url = admin_url.set(username=owner, password=owner_password, database=dbname)
            su_url = admin_url.set(database=dbname)
            purger_password = secrets.token_hex(16)

            before = _run_apply_roles(owner_url, purger_password)
            before_out = before.stdout + before.stderr
            assert before.returncode != 0, before_out
            assert "roles.sql applied" in before_out, before_out
            assert "permission denied" in before_out, before_out

            after = _run_apply_roles(su_url, purger_password)
            after_out = after.stdout + after.stderr
            assert after.returncode == 0, after_out
            assert "secrag_purger can log in" in after_out, after_out

            check_url = su_url.set(username="secrag_purger", password=purger_password)
            check_engine = create_engine(check_url, future=True)
            try:
                with check_engine.connect() as conn:
                    who = conn.execute(text("SELECT current_user")).scalar_one()
                    assert who == "secrag_purger"
            finally:
                check_engine.dispose()
        finally:
            with admin_engine.connect() as conn:
                conn.execute(text(f'DROP DATABASE IF EXISTS "{dbname}" WITH (FORCE)'))
                conn.execute(text(f'DROP ROLE IF EXISTS "{owner}"'))
    finally:
        admin_engine.dispose()
