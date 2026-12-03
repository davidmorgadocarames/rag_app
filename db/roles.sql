-- SecRAG database roles (T11.0.13). Plain SQL, idempotent: running it twice changes nothing.
--
-- Run it as the database OWNER (the role that runs Alembic) BEFORE every migrate: compose
-- (db-roles service), CI, the gate project, the test DB harness and, later, k3d and the
-- Azure pre-merge. `ALTER DEFAULT PRIVILEGES` applies to objects the executing role creates
-- later, so it must be the same role that runs the migrations (W16: every future table
-- stays dumpable by secrag_backup without a new grant).
--
-- Roles are created NOLOGIN and without a password. LOGIN + password are set OUTSIDE Alembic
-- and outside this file (scripts/db/apply_roles.sh reads them from the environment: the gate's
-- git-ignored .gate/roles.env locally, generated secrets on Azure). This file never touches an
-- existing role's attributes, so re-running it never undoes a password or a LOGIN.
--
-- Table-level grants per role live in the migrations that create the tables (X4 migration
-- map; e.g. 0005 grants the purger its DELETE/UPDATE rights). Roles added in later phases
-- (worker, analyst_ro, …) are appended here, NOLOGIN.
--
-- secrag_app / secrag_retention (T15.3.1/T15.3.7, migration 0010): secrag_app is the
-- restricted role the application itself is MEANT to run as instead of the DB owner.
-- secrag_retention is DELETE-only, for the daily audit-retention Job (T15.3.4). The default
-- privileges below cover every table a LATER migration creates on a FRESH database; an
-- in-place upgrade of an already-migrated database additionally needs 0010's own explicit
-- "GRANT ... ON ALL TABLES" for tables that already existed -- **deliberately NOT repeated
-- here** (unlike secrag_backup's blanket grant below): `ALTER DEFAULT PRIVILEGES` only ever
-- governs objects created AFTER it runs, so it is naturally idempotent, but a blanket
-- `GRANT ... ON ALL TABLES` run EVERY TIME this file is applied (compose, CI, the gate, every
-- `docker compose up`) would silently RE-WIDEN any table a later migration has deliberately
-- narrowed (0010's own REVOKE on `audit_events`/`master_key_fingerprint` for secrag_app) --
-- caught by `test_db_roles.py::test_running_roles_sql_twice_changes_nothing` and the gate's
-- own `migrations-roundtrip` step the first time this was tried. A future append-only-shaped
-- table must narrow secrag_app's default grant back down with its own REVOKE, in ITS OWN
-- migration, same as 0010 does -- these defaults hand it broad CRUD by default, same as
-- every other table.

DO $roles$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['secrag_purger', 'secrag_backup', 'secrag_app', 'secrag_retention']
    LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = r) THEN
            EXECUTE format('CREATE ROLE %I NOLOGIN', r);
        END IF;
    END LOOP;
    EXECUTE format(
        'GRANT CONNECT ON DATABASE %I TO secrag_purger, secrag_backup, secrag_app,'
        ' secrag_retention',
        current_database()
    );
END
$roles$;

GRANT USAGE ON SCHEMA public TO secrag_purger, secrag_backup, secrag_app, secrag_retention;

-- secrag_backup: read-only, everything pg_dump needs — existing objects now, future objects
-- created by this (owner) role through default privileges.
GRANT SELECT ON ALL TABLES IN SCHEMA public TO secrag_backup;
GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO secrag_backup;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO secrag_backup;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON SEQUENCES TO secrag_backup;

-- secrag_app: broad CRUD by default (see the T15.3.1/T15.3.7 note above) — FUTURE objects
-- only (default privileges); existing objects are 0010's own, one-time job, never repeated
-- here. secrag_retention gets nothing here (T15.3.4's migration 0010 grants it DELETE on
-- audit_events only — narrow by construction, no schema-wide default).
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO secrag_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO secrag_app;
