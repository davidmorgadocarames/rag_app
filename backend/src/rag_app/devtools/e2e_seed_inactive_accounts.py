"""``e2e`` gate step helper (T15.19.2 fix round 1, DA finding 1's e2e smoke spec): seeds two
throwaway accounts directly in the e2e backend's own database -- one backdated past
``INACTIVE_USER_WARN_DAYS`` (shows up as "Warned"), one backdated past
``INACTIVE_USER_DEACTIVATE_DAYS`` AND suspended via the real
``accounts:suspend_user:<id>`` switch (shows up as "Deactivated") -- so
``inactive-accounts.spec.ts`` has real rows to assert against without waiting days for the
real hourly purger cycle to run. Same "seed directly, never a route" rationale as
``e2e_seed_admin.py`` (``last_login_at`` is never writable through any route either).

    DATABASE_URL=... E2E_ADMIN_PASSWORD=... python -m rag_app.devtools.e2e_seed_inactive_accounts \\
        --warn-email e2e-inactive-warn@example.test \\
        --deactivated-email e2e-inactive-deactivated@example.test

Idempotent across repeated local runs against the SAME (not yet recreated) gate database: an
email collision from an earlier run reuses the existing row (looked up by email) rather than
failing -- but the backdated ``last_login_at``/suspend switch are always re-applied so a
re-run against an existing row still leaves it in the expected state.

Exit code: 0 on success, 1 if ``E2E_ADMIN_PASSWORD`` is unset.
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import sys

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from rag_app.accounts.inactivity import DEACTIVATION_KIND_INACTIVITY
from rag_app.admin import USER_ROLE, AdminCreateError, create_verified_user
from rag_app.config import get_settings
from rag_app.db.models import User
from rag_app.db.session import make_engine
from rag_app.switches.store import (
    AUTO_DEACTIVATED_REASON_PREFIX,
    accounts_suspend_user_id,
    set_switch,
)


def _ensure_user(session: Session, email: str, password: str) -> User:
    try:
        return create_verified_user(session, email, password, role=USER_ROLE)
    except AdminCreateError:
        existing = session.scalar(select(User).where(User.email == email))
        assert existing is not None  # AdminCreateError only fires when the row already exists
        return existing


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m rag_app.devtools.e2e_seed_inactive_accounts")
    parser.add_argument("--warn-email", required=True)
    parser.add_argument("--deactivated-email", required=True)
    args = parser.parse_args(argv)

    password = os.environ.get("E2E_ADMIN_PASSWORD")
    if not password:
        print("e2e_seed_inactive_accounts: FAIL -- E2E_ADMIN_PASSWORD not set", file=sys.stderr)
        return 1

    settings = get_settings()
    now = dt.datetime.now(dt.UTC)
    warn_at = now - dt.timedelta(days=settings.inactive_user_warn_days + 5)
    deactivated_at = now - dt.timedelta(days=settings.inactive_user_deactivate_days + 5)

    engine = make_engine()
    try:
        with Session(engine) as session:
            warn_user = _ensure_user(session, args.warn_email, password)
            deactivated_user = _ensure_user(session, args.deactivated_email, password)
            session.commit()

            session.execute(
                text("UPDATE users SET last_login_at = :ts WHERE id = :uid"),
                {"ts": warn_at, "uid": warn_user.id},
            )
            session.execute(
                text("UPDATE users SET last_login_at = :ts WHERE id = :uid"),
                {"ts": deactivated_at, "uid": deactivated_user.id},
            )
            # `deactivation_kind="inactivity"` is the exact shape `is_inactivity_suspension`
            # requires to tell this apart from a human incident suspension (see
            # accounts/inactivity.py, reason-spoof fix) -- the reason text/admin_user_id
            # alone no longer matter to that check, but are still written in the same shape
            # the real cycle uses so this row looks exactly like a real one to a human
            # reading the switches list too.
            set_switch(
                session,
                switch_id=accounts_suspend_user_id(deactivated_user.id),
                category="accounts",
                mode="on",
                admin_user_id=None,
                reason=f"{AUTO_DEACTIVATED_REASON_PREFIX} e2e seed fixture",
                deactivation_kind=DEACTIVATION_KIND_INACTIVITY,
            )
            session.commit()
        print("e2e_seed_inactive_accounts: seeded warned + deactivated accounts")
    finally:
        engine.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(main())
