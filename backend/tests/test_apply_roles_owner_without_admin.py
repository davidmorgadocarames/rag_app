"""apply_roles.sh against a non-superuser CNPG-style owner that lacks ADMIN on an already
-existing ``secrag_purger``, and the repair that fixes it without a network superuser.

Reproduces a real incident: the k8s ``roles`` Job connects as the CNPG cluster owner
(``cluster.yaml``'s ``spec.managed.roles`` grants it ``CREATEROLE``, never superuser), and
``secrag_purger`` already existed on the cluster without that owner's ADMIN OPTION on it --
PG16 only self-grants ADMIN to the role that itself runs ``CREATE ROLE`` (see
``test_roles_createrole_pg16.py``), so an owner that finds the role already there (created by
someone/something else) can never repair it itself, no matter how it got into that state.
``db/roles.sql``/``scripts/db/apply_roles.sh`` stay unchanged (X12: one script, every target).

The fix (no network superuser) is ``scripts/k8s/roles-admin-repair.sh``: it connects as the
cluster's superuser via a local-socket ``kubectl exec`` into the primary pod -- never over the
network -- and runs exactly ``GRANT <role> TO <owner> WITH ADMIN TRUE, INHERIT FALSE, SET
FALSE`` for every secrag_* role that already exists. This test cannot exec into a pod, so it
runs that exact statement directly against the throwaway database (standing in for the
local-socket superuser connection) and then proves the SAME non-superuser owner can now
complete ``apply_roles.sh`` that previously failed.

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


_ROLE_PASSWORD_ENV_VARS = (
    "SECRAG_PURGER_PASSWORD",
    "SECRAG_BACKUP_PASSWORD",
    "SECRAG_APP_PASSWORD",
    "SECRAG_RETENTION_PASSWORD",
)


def _run_apply_roles(url: URL, purger_password: str) -> subprocess.CompletedProcess[str]:
    assert shutil.which("psql"), "psql is required for this test (CI and the gate have it)"
    # This test only grants the throwaway owner ADMIN on secrag_purger (see the repair GRANT
    # below), so apply_roles.sh must only attempt that one role's ALTER. gate.sh's own stack_up
    # exports SECRAG_APP_PASSWORD into its process environment for other tests (conftest.py's
    # db_url fixture) -- every one of the four role-password vars has to be stripped from the
    # ambient environment, not just purger/backup, or an inherited SECRAG_APP_PASSWORD/
    # SECRAG_RETENTION_PASSWORD makes this subprocess try to ALTER a role it has no ADMIN on.
    env = {k: v for k, v in os.environ.items() if k not in {"PGPASSWORD", *_ROLE_PASSWORD_ENV_VARS}}
    env["SECRAG_PURGER_PASSWORD"] = purger_password
    return subprocess.run(
        ["bash", str(APPLY_ROLES), url.render_as_string(hide_password=False)],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_owner_without_admin_fails_then_the_local_socket_repair_grant_fixes_it(
    admin_url: URL,
) -> None:
    # secrets.token_hex only ever produces [0-9a-f] -- safe to interpolate directly into SQL
    # (never attacker-controlled), same precedent as conftest.py's own _app_login_sql.
    owner = f"t_cnpgowner_{secrets.token_hex(6)}"
    owner_password = secrets.token_hex(16)
    dbname = f"secrag_test_roleadmin_{secrets.token_hex(6)}"

    admin_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT", future=True)
    try:
        # Ensure secrag_purger (and friends) already exist, created by the admin connection --
        # never by the throwaway owner below -- exactly the "created by someone else" starting
        # condition. Idempotent: a no-op if an earlier test already applied it.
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
            db_admin_url = admin_url.set(database=dbname)
            purger_password = secrets.token_hex(16)

            before = _run_apply_roles(owner_url, purger_password)
            before_out = before.stdout + before.stderr
            assert before.returncode != 0, before_out
            assert "roles.sql applied" in before_out, before_out
            assert "permission denied" in before_out, before_out

            # The repair: the exact statement scripts/k8s/roles-admin-repair.sh runs, over a
            # local-socket superuser connection (simulated here by db_admin_url) -- never a
            # network superuser.
            db_admin_engine = create_engine(db_admin_url, isolation_level="AUTOCOMMIT", future=True)
            try:
                with db_admin_engine.connect() as conn:
                    conn.execute(
                        text(
                            f'GRANT "secrag_purger" TO "{owner}"'
                            " WITH ADMIN TRUE, INHERIT FALSE, SET FALSE"
                        )
                    )
            finally:
                db_admin_engine.dispose()

            # Same non-superuser owner, same connection identity as before -- now it succeeds.
            after = _run_apply_roles(owner_url, purger_password)
            after_out = after.stdout + after.stderr
            assert after.returncode == 0, after_out
            assert "secrag_purger can log in" in after_out, after_out

            check_url = owner_url.set(username="secrag_purger", password=purger_password)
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
