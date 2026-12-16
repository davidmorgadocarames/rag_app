"""``DATA_MASTER_KEY`` rotation: re-wrap every ``user_keys.wrapped_key`` and
``user_mfa.secret_encrypted`` row from the OLD master key to the NEW one, and update
``master_key_fingerprint`` to match (T15.2.11, DEBT-041).

Run as (operator CLI, like ``rag_app.admin`` -- never an HTTP route; rotation is a rare,
deliberate maintenance action run with a human at the keyboard, never a request a browser
could ever trigger)::

    KEY_REWRAP_DATABASE_URL=<owner connection string> \\
    OLD_DATA_MASTER_KEY=<the key the database is wrapped under today> \\
    NEW_DATA_MASTER_KEY=<the key to rotate to> \\
    python -m rag_app.keyrewrap rewrap [--dry-run]

Role (Changes-since-plan note, 15-B2): this tool ``UPDATE``s ``master_key_fingerprint``,
which ``secrag_app`` (the restricted role the API itself runs as since T15.3.7/15-C2) can
only ``SELECT``/``INSERT``, never ``UPDATE`` -- on purpose, so the fingerprint check
``rag_app.keycheck`` relies on at every API start-up cannot itself be defeated by the app's
own, narrower credential. ``KEY_REWRAP_DATABASE_URL`` is a SEPARATE, explicit connection
string the operator sets to the database OWNER (same precedent as
``scripts/db/restore.sh``'s own ``RESTORE_DATABASE_URL`` -- never falls back to
``DATABASE_URL``/the app's own settings): never widen ``secrag_app``'s grants just to make
this tool work under the app's normal connection instead. The tool prints which role it
connected as, and refuses outright if that role is ``secrag_app`` (belt and braces: a
misconfigured operator run is caught here, not as a confusing permission error three
statements in).

Safety (Changes-since-plan note, 15-B2):

- Never prints key material, nor the fingerprint itself (same discipline as
  ``rag_app.keycheck``'s own error messages -- counts, roles and the rule only, never a key,
  a fingerprint or an account).
- Refuses unless the OLD key's fingerprint matches the one already stored in
  ``master_key_fingerprint`` -- never rewraps under an unexpected key.
- All-or-nothing: every unwrap/wrap/update runs inside ONE database transaction; a crash or
  Ctrl-C before ``COMMIT`` leaves the database untouched (Postgres rolls the whole
  transaction back), so re-running after an interruption simply redoes the same, still-valid
  rotation -- there is no partial state to reconcile by hand.
- Idempotent: if ``master_key_fingerprint`` ALREADY matches the NEW key (e.g. a previous run
  committed but the operator's own connection dropped before they saw the confirmation), the
  tool reports success without touching anything else -- a safe re-run, not a refusal.
- The row lock (``SELECT ... FOR UPDATE`` on ``master_key_fingerprint``) serialises two
  concurrent rewrap attempts against EACH OTHER. **gaps-sec fix (2026-12-15), closed for
  real in DA-gaps-sec-2 (2026-12-16):** this tool also takes a Postgres advisory lock
  (``rag_app.keyrewrap_guard.acquire_rotation_lock``, EXCLUSIVE) for the WHOLE of its own
  transaction. Every write path that can insert a new ``user_keys``/``user_mfa`` row
  (``POST /auth/register``, the admin-created-account and MFA-enroll routes, and the
  operator CLI ``rag_app.admin``) probes that same lock first (``rag_app.keyrewrap_guard.
  rotation_in_progress``) for a fast, friendly ``503`` in the common case, and additionally
  takes a SHARED advisory lock on the same key (``rag_app.keyrewrap_guard.
  acquire_writer_lock``) for the WHOLE of its own write transaction. Postgres's lock manager
  genuinely serialises the two lock modes (an EXCLUSIVE request can only be granted once
  every currently-held SHARED lock's transaction ends, and queues ahead of any LATER SHARED
  request) -- this is no longer a narrowed, "belt-and-braces" window, it is closed: no write
  can land between a rotation's lock acquisition and its own snapshot read. No longer only a
  runbook step ("scale the backend to zero first") either, though scaling to zero for a real
  rotation remains a reasonable extra precaution, not a requirement.
"""

from __future__ import annotations

import argparse
import os
import sys

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import Connection

from rag_app.keycheck import FINGERPRINT_ALGORITHM, fingerprint
from rag_app.keyrewrap_guard import acquire_rotation_lock

DATABASE_URL_ENV = "KEY_REWRAP_DATABASE_URL"
OLD_KEY_ENV = "OLD_DATA_MASTER_KEY"
NEW_KEY_ENV = "NEW_DATA_MASTER_KEY"

# The API's own restricted role (T15.3.7/15-C2) -- this tool must never run as it (see the
# module docstring's "Role" note).
FORBIDDEN_ROLE = "secrag_app"


class RewrapRefusal(RuntimeError):
    """A safety rule refused the run. The message never contains key material or a
    fingerprint -- counts, roles and the rule only (same discipline as
    ``rag_app.keycheck``)."""


def out(line: str) -> None:
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def _require_env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise RewrapRefusal(f"{name} is not set")
    return value


def _fernet_from_env(name: str) -> Fernet:
    raw = _require_env(name)
    try:
        return Fernet(raw.encode())
    except Exception as exc:  # noqa: BLE001 - never echo the malformed value
        raise RewrapRefusal(f"{name} is not a valid Fernet key") from exc


def _connected_role(engine: Engine) -> str:
    with engine.connect() as conn:
        return str(conn.execute(text("SELECT current_user")).scalar_one())


def _rewrap_table(
    conn: Connection, *, table: str, key_column: str, old: Fernet, new: Fernet
) -> int:
    """Unwraps every row's ``key_column`` with ``old`` and re-wraps it with ``new``, in
    place, one ``UPDATE`` per row (named loop body, shared by both tables this tool
    touches). Raises ``RewrapRefusal`` -- no key material, only the row count so far -- the
    moment any row fails to unwrap; the caller's transaction then rolls back everything
    (all-or-nothing, see the module docstring)."""
    rows = conn.execute(text(f"SELECT user_id, {key_column} FROM {table}")).all()  # noqa: S608
    count = 0
    for user_id, wrapped in rows:
        if wrapped is None:
            continue
        try:
            plaintext = old.decrypt(bytes(wrapped))
        except InvalidToken as exc:
            raise RewrapRefusal(
                f"{table}: a row failed to unwrap with {OLD_KEY_ENV} after {count} of "
                f"{len(rows)} rows succeeded -- aborting, nothing committed"
            ) from exc
        conn.execute(
            text(f"UPDATE {table} SET {key_column} = :w WHERE user_id = :u"),  # noqa: S608
            {"w": new.encrypt(plaintext), "u": user_id},
        )
        count += 1
    return count


def rewrap(*, dry_run: bool) -> int:
    database_url = _require_env(DATABASE_URL_ENV)
    old_fernet = _fernet_from_env(OLD_KEY_ENV)
    new_fernet = _fernet_from_env(NEW_KEY_ENV)
    old_key = os.environ[OLD_KEY_ENV]
    new_key = os.environ[NEW_KEY_ENV]

    engine = create_engine(database_url, future=True, hide_parameters=True)
    try:
        role = _connected_role(engine)
        out(f"connected as role: {role}")
        if role == FORBIDDEN_ROLE:
            raise RewrapRefusal(
                f"{DATABASE_URL_ENV} connects as {FORBIDDEN_ROLE} -- this tool must run as "
                "the database OWNER (an explicit operator connection), never as the app's "
                "own restricted role; never widen its grants to work around this"
            )

        conn = engine.connect()
        trans = conn.begin()
        try:
            # gaps-sec fix (2026-12-15, docs/adr/adr_phase15_security_advanced.md ~865-870):
            # blocks until free, then held for the rest of THIS transaction (auto-released at
            # commit/rollback below) -- every write path's own `rotation_in_progress` probe
            # now sees a real rotation as "in progress" for its whole run, not just the
            # row-lock window the FOR UPDATE select below already covers.
            acquire_rotation_lock(conn)
            stored = conn.execute(
                text(
                    "SELECT fingerprint, algorithm FROM master_key_fingerprint WHERE id = 1"
                    " FOR UPDATE"
                )
            ).one_or_none()
            if stored is None:
                raise RewrapRefusal(
                    "no master-key fingerprint is stored yet -- there is nothing to rotate "
                    "from (the API must start at least once under the OLD key first)"
                )
            stored_fp, stored_alg = stored
            fp_old = fingerprint(old_key)
            fp_new = fingerprint(new_key)

            if stored_alg == FINGERPRINT_ALGORITHM and stored_fp == fp_new:
                out("already rewrapped to the new key -- nothing to do (idempotent re-run)")
                trans.rollback()
                return 0
            if stored_alg != FINGERPRINT_ALGORITHM or stored_fp != fp_old:
                raise RewrapRefusal(
                    f"{OLD_KEY_ENV}'s fingerprint does not match the fingerprint stored in "
                    "master_key_fingerprint -- refusing to rewrap under an unexpected key"
                )

            keys_count = _rewrap_table(
                conn,
                table="user_keys",
                key_column="wrapped_key",
                old=old_fernet,
                new=new_fernet,
            )
            mfa_count = _rewrap_table(
                conn,
                table="user_mfa",
                key_column="secret_encrypted",
                old=old_fernet,
                new=new_fernet,
            )
            conn.execute(
                text(
                    "UPDATE master_key_fingerprint SET fingerprint = :fp, algorithm = :alg"
                    " WHERE id = 1"
                ),
                {"fp": fp_new, "alg": FINGERPRINT_ALGORITHM},
            )

            if dry_run:
                out(
                    f"dry run: would rewrap {keys_count} user_keys row(s) and {mfa_count} "
                    "user_mfa row(s), and update the master-key fingerprint"
                )
                trans.rollback()
                return 0

            trans.commit()
            out(
                f"rewrapped {keys_count} user_keys row(s) and {mfa_count} user_mfa row(s); "
                "master-key fingerprint updated"
            )
            return 0
        except Exception:
            trans.rollback()
            raise
        finally:
            conn.close()
    finally:
        engine.dispose()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m rag_app.keyrewrap")
    sub = parser.add_subparsers(dest="cmd", required=True)
    rewrap_cmd = sub.add_parser(
        "rewrap",
        help=(
            f"re-wrap every user_keys/user_mfa row from {OLD_KEY_ENV} to {NEW_KEY_ENV} "
            f"(both read from the environment) via {DATABASE_URL_ENV} (owner connection)"
        ),
    )
    rewrap_cmd.add_argument(
        "--dry-run", action="store_true", help="report what would change, commit nothing"
    )
    args = parser.parse_args(argv)
    if args.cmd == "rewrap":
        try:
            return rewrap(dry_run=args.dry_run)
        except RewrapRefusal as exc:
            print(f"keyrewrap: FAIL — {exc}", file=sys.stderr)
            return 1
    return 1  # pragma: no cover - argparse's own `required=True` already rejects anything else


if __name__ == "__main__":
    raise SystemExit(main())
