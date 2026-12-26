"""``e2e`` gate step helper (T13.2.10): seeds one known account directly in the e2e
backend's own database, through the SAME ``rag_app.admin.create_verified_user``/
``create_admin`` the real admin bootstrap CLI uses -- never a backend route (``role`` is
never writable through any route, T12.3.3; and seeding the admin's erasure TARGET this way
too keeps it out of the signup-risk velocity counter, DA-13-C-1 -- see below). The
Playwright admin spec then enrols/confirms/steps-up the admin's MFA for real through the
UI, exactly like a real admin would, computing a valid TOTP code with ``e2e/totp.ts`` from
the real provisioning secret the backend returns.

    DATABASE_URL=... E2E_ADMIN_PASSWORD=... python -m rag_app.devtools.e2e_seed_admin \\
        --email e2e-admin@example.test --role admin

The password is read from ``E2E_ADMIN_PASSWORD`` (never an argument -- would land in the
process list/shell history) -- the SAME throwaway-secret pattern ``scripts/gate.sh``'s
``ensure_e2e_env`` already uses for ``E2E_JWT_SECRET``/``E2E_MASTER_KEY``/etc.: generated
once per gate run into a git-ignored, 0600 env file, scoped to this one e2e stack, never a
real credential, shared by both the admin and the plain-user target seeded with it.
Idempotent across repeated local runs against the SAME (not yet recreated) gate database:
an email collision from an earlier run is treated as "already seeded", not a failure
(``ensure_e2e_env`` reuses the same password across runs too, so the existing row still
matches).

**DA-13-C-1 (why a plain user is seeded here too, not registered through the UI):** the
admin-dashboard erase-account spec needs an existing ordinary account to erase. Registering
one through the real `/auth/register` form, like every other e2e spec's throwaway users,
adds ONE MORE signup to `rag_app.risk.SignupTracker`'s one-hour, per-IP sliding window
(`>= 5` recent signups scores `is_high_risk` -- found for real running this: 5 pre-existing
registrations across auth/admin/mfa.spec.ts already left no headroom, and a 6th tripped the
block, non-deterministically depending on worker scheduling). Seeding directly here -- the
same mechanism the admin account itself already uses -- tests the ERASE action, not
registration, and spends none of that budget.

**``--with-mfa`` (T15.24.1 fix round 1, ASVS V6.3.3, DEC-156 Q1):** ``login()`` now forces
EVERY account through an MFA step before a session is usable at all -- a seeded account a
spec only ever logs into BARE (no enrolment/step-up through the UI) would otherwise never
get past that gate, with no human there to click through the forced-enrolment screen. Opt
in per account (default: off, unchanged pre-block behaviour) so accounts whose own spec
enrols MFA for real through the UI (DEBT-051/DEC-041's precedent) are left genuinely
unenrolled -- a pre-seeded record would make that "Start enrolment" flow unreachable
instead (an ALREADY-enabled record shows the re-enrol/step-up UI). The secret itself comes
from ``E2E_ADMIN_TOTP_SECRET`` (required when the flag is given) -- ONE value, shared by
every ``--with-mfa`` account in a gate run (``scripts/gate.sh``'s own ``E2E_TOTP_SECRET``,
``pyotp.random_base32()``, regenerated fresh whenever its git-ignored env file is missing):
never a hand-typed literal, never valid against any real account, scoped to one throwaway
e2e database that is itself recreated every gate run.

Exit code: 0 on success (seeded or already present), 1 if ``E2E_ADMIN_PASSWORD`` is unset,
or (with ``--with-mfa``) if ``E2E_ADMIN_TOTP_SECRET`` is unset.
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import sys
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from rag_app.admin import ADMIN_ROLE, USER_ROLE, AdminCreateError, create_verified_user
from rag_app.crypto import wrap_key
from rag_app.db.models import User, UserMfa
from rag_app.db.session import make_engine


def _ensure_mfa(session: Session, user_id: uuid.UUID, secret: str) -> None:
    """Idempotent: (re)points this user's ``UserMfa`` row at ``secret`` (wrapped under the
    CURRENT ``DATA_MASTER_KEY`` every time -- a prior run's wrap could predate a rotated
    key) and makes sure it is enabled/confirmed. Never touches recovery codes (nothing here
    needs them)."""
    record = session.get(UserMfa, user_id)
    if record is None:
        session.add(
            UserMfa(
                user_id=user_id,
                secret_encrypted=wrap_key(secret.encode()),
                enabled=True,
                confirmed_at=dt.datetime.now(dt.UTC),
            )
        )
    else:
        record.secret_encrypted = wrap_key(secret.encode())
        record.enabled = True
        record.confirmed_at = record.confirmed_at or dt.datetime.now(dt.UTC)
    session.commit()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m rag_app.devtools.e2e_seed_admin")
    parser.add_argument("--email", required=True)
    parser.add_argument("--role", choices=(ADMIN_ROLE, USER_ROLE), default=ADMIN_ROLE)
    parser.add_argument(
        "--with-mfa",
        action="store_true",
        help="also seed an enabled UserMfa row from E2E_ADMIN_TOTP_SECRET (T15.24.1 fix round 1)",
    )
    args = parser.parse_args(argv)

    password = os.environ.get("E2E_ADMIN_PASSWORD")
    if not password:
        print("e2e_seed_admin: FAIL -- E2E_ADMIN_PASSWORD not set", file=sys.stderr)
        return 1
    totp_secret = None
    if args.with_mfa:
        totp_secret = os.environ.get("E2E_ADMIN_TOTP_SECRET")
        if not totp_secret:
            print(
                "e2e_seed_admin: FAIL -- E2E_ADMIN_TOTP_SECRET not set (--with-mfa)",
                file=sys.stderr,
            )
            return 1

    engine = make_engine()
    try:
        with Session(engine) as session:
            try:
                user = create_verified_user(session, args.email, password, role=args.role)
                user_id = user.id
                print(f"e2e_seed_admin: seeded {args.role} {user_id}")  # id only, never the email
            except AdminCreateError:
                existing = session.scalar(select(User).where(User.email == args.email))
                assert existing is not None  # AdminCreateError only fires when the row exists
                user_id = existing.id
                print("e2e_seed_admin: account already exists, reusing it")
            if totp_secret is not None:
                _ensure_mfa(session, user_id, totp_secret)
    finally:
        engine.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(main())
