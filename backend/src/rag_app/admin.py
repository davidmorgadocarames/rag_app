"""Admin bootstrap CLI (T12.3.3): the ONLY code path in the whole application that ever
writes ``role = 'admin'``. No API route can change ``role`` (grep-checked by
``test_authz.py``/``test_client_tampering.py``) -- the permission map
(``rag_app.authz``) only ever READS it.

    python -m rag_app.admin create [--email EMAIL]
    python -m rag_app.admin demo-account [--email EMAIL]
    python -m rag_app.admin mfa-reset [--email EMAIL]

The admin password is always read from an interactive prompt (``getpass``, twice, never
echoed) -- never a command-line argument (would land in shell history and the process
list) and never logged. The email may be passed with ``--email`` (not a secret) or typed
when prompted.

``demo-account`` (T12.4.11, DEC-007) is a thin extension of the same bootstrap for the
demo friction problem (12b requires a verified email + idles out after 30 min):
ONE already-verified ``role='user'`` account, password a strong random value GENERATED
here (never prompted, never an argument, never logged) and printed to stdout exactly once
for the operator to copy -- erase it afterwards through the normal `DELETE /account` path
(or the admin CLI has no special-case deletion of its own). Full demo-account tooling
(self-service, multiple accounts, reset-on-demand) stays in 18.1.2; this is only the
"create one before a demo" step the 12b runbook procedure drives.

``mfa-reset`` (ASVS V6.4.4, DEC-092 C5, block asvs-auth-recovery) is the break-glass path
for the ONE case the normal admin-assisted reset (``POST /admin/users/{id}/mfa-reset/
request``) refuses outright: the target is the only remaining admin account, so there is no
second admin left to approve anything. Local, offline, direct-database-access only --
``rag_app.mfa_reset.break_glass_reset`` still revokes every session, writes an audit row and
sends the account its notice e-mail (the "local CLI, never over HTTP" property is about the
TRANSPORT, never an exemption from that contract); idempotent against being run twice."""

from __future__ import annotations

import argparse
import getpass
import secrets
import sys

from sqlalchemy import select
from sqlalchemy.orm import Session

from rag_app import audit
from rag_app.crypto import generate_user_key, wrap_key
from rag_app.db.models import User, UserKey
from rag_app.keyrewrap_guard import acquire_writer_lock, rotation_in_progress
from rag_app.mfa_reset import break_glass_reset
from rag_app.password_policy import validate_password
from rag_app.security import hash_password

ADMIN_ROLE = "admin"
USER_ROLE = "user"
# A demo account's password is generated, not chosen -- long enough that the NCSC-denylist/
# email-substring checks in validate_password are nothing more than a formality (it is drawn
# fresh from `secrets`, never derived from the email), but still run so this path can never
# silently create an account that would fail the SAME policy a real register call enforces.
DEMO_PASSWORD_BYTES = 18


class AdminCreateError(RuntimeError):
    """A problem creating the admin/demo account. The message never carries the password."""


class RotationInProgressError(AdminCreateError):
    """DA-gaps-sec-3: raised instead of writing a `UserKey` row while a `rag_app.keyrewrap`
    rotation currently holds the maintenance advisory lock -- the exact write shape
    `api/auth.py::register` / `api/admin.py::admin_create_user` already guard (DA-gaps-sec-2:
    `rag_app.keyrewrap_guard`). This CLI is a second, independent writer of that same row
    shape (operator-run `admin create` / `demo-account`), unguarded before this fix -- nothing
    stopped an operator running it for an unrelated reason while someone else runs a
    rotation."""


def create_verified_user(session: Session, email: str, password: str, *, role: str) -> User:
    """Create a new, already-verified account with ``role`` (so it can log in immediately
    without an e-mail round trip). Raises ``AdminCreateError`` if ``email`` is already
    registered, or ``RotationInProgressError`` (a subclass) while a key rotation holds the
    maintenance lock. Caller commits (this function commits internally, matching
    ``register``'s own transaction boundary).

    DA-gaps-sec-2/3 (2026-12-16): the probe is the fast path only; the real `UserKey` write
    below additionally takes `keyrewrap_guard.acquire_writer_lock` (SHARED) in the SAME
    transaction as this function's own `session.commit()` -- what actually closes the race,
    same reasoning as the HTTP routes (see `keyrewrap_guard`'s module docstring)."""
    if rotation_in_progress(session):
        raise RotationInProgressError(
            "maintenance: key rotation in progress -- retry after it finishes"
        )
    existing = session.scalar(select(User).where(User.email == email))
    if existing is not None:
        raise AdminCreateError("a user with that email already exists")
    acquire_writer_lock(session)
    user = User(
        email=email,
        password_hash=hash_password(password),
        email_verified=True,
        role=role,
    )
    session.add(user)
    session.flush()
    session.add(UserKey(user_id=user.id, wrapped_key=wrap_key(generate_user_key())))
    if role == ADMIN_ROLE:
        # T15.3.2 ("role change"): the admin bootstrap CLI is the ONLY code path that ever
        # writes role='admin' (see the module docstring) -- this is that event. Not fired for
        # a plain role='user' demo account.
        audit.record_event(session, audit.EVENT_ROLE_CHANGE, user_id=user.id, result="admin")
    session.commit()
    return user


def create_admin(session: Session, email: str, password: str) -> User:
    """``role='admin'`` (T12.3.3): thin alias of ``create_verified_user``."""
    return create_verified_user(session, email, password, role=ADMIN_ROLE)


def _prompt_password(email: str) -> str:
    """T12.4.3: the SAME password policy as a normal registration (``rag_app.password_policy``,
    checked against the email already entered) -- an admin account is never exempt."""
    while True:
        password = getpass.getpass("Password: ")
        problems = validate_password(password, email)
        if problems:
            for problem in problems:
                print(problem, file=sys.stderr)
            continue
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("passwords do not match, try again", file=sys.stderr)
            continue
        return password


def _generate_demo_password(email: str) -> str:
    """T12.4.11: drawn fresh from ``secrets`` (never derived from ``email``, never a command
    -line argument, never logged) -- validated against the SAME policy a real register call
    enforces (T12.4.3), regenerated in the astronomically unlikely case a random draw
    collides with the NCSC denylist or the account's own email local part."""
    while True:
        password = secrets.token_urlsafe(DEMO_PASSWORD_BYTES)
        if not validate_password(password, email):
            return password


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m rag_app.admin")
    sub = parser.add_subparsers(dest="cmd", required=True)
    create = sub.add_parser("create", help="create a new admin account (interactive password)")
    create.add_argument("--email", help="omit to be prompted")
    demo = sub.add_parser(
        "demo-account",
        help="create one verified demo account (role=user, random password shown once; "
        "DEC-007/T12.4.11)",
    )
    demo.add_argument("--email", help="omit to be prompted")
    mfa_reset = sub.add_parser(
        "mfa-reset",
        help="break-glass MFA reset for the last remaining admin (local only, DEC-092 C5)",
    )
    mfa_reset.add_argument("--email", help="omit to be prompted")
    args = parser.parse_args(argv)

    from rag_app.db.session import make_engine

    if args.cmd == "create":
        email = args.email or input("Email: ").strip()
        password = _prompt_password(email)
        engine = make_engine()
        try:
            with Session(engine) as session:
                try:
                    user = create_admin(session, email, password)
                except AdminCreateError as exc:
                    print(f"admin create: FAIL — {exc}", file=sys.stderr)
                    return 1
                user_id = user.id  # read while still attached, before the session closes
        finally:
            engine.dispose()
        print(f"admin created: {user_id}")  # id only -- never the email (PII) on stdout
        return 0

    if args.cmd == "demo-account":
        email = args.email or input("Email: ").strip()
        password = _generate_demo_password(email)
        engine = make_engine()
        try:
            with Session(engine) as session:
                try:
                    user = create_verified_user(session, email, password, role=USER_ROLE)
                except AdminCreateError as exc:
                    print(f"demo-account: FAIL — {exc}", file=sys.stderr)
                    return 1
                user_id = user.id
        finally:
            engine.dispose()
        print(f"demo account created: {user_id}")  # id only -- never the email (PII)
        print(f"password (shown once, never logged -- copy it now): {password}")
        return 0

    if args.cmd == "mfa-reset":
        email = args.email or input("Email: ").strip()
        engine = make_engine()
        try:
            with Session(engine) as session:
                target = session.scalar(
                    select(User).where(User.email == email, User.deleted_at.is_(None))
                )
                if target is None:
                    print("mfa-reset: FAIL — no such account", file=sys.stderr)
                    return 1
                cleared = break_glass_reset(session, target=target)
        finally:
            engine.dispose()
        if cleared:
            print("mfa-reset: MFA cleared, every session revoked, account notified")
        else:
            print("mfa-reset: this account had no enabled MFA to clear (no-op)")
        return 0

    return 1  # pragma: no cover - argparse already rejects anything else


if __name__ == "__main__":
    sys.exit(main())
