"""Mid-rotation write guard (gaps-sec fix, 2026-12-15;
``docs/adr/adr_phase15_security_advanced.md`` ~865-870's "Self-reported boundary").

``rag_app.keyrewrap``'s own row lock (``SELECT ... FOR UPDATE`` on
``master_key_fingerprint``) only serialises two concurrent rotation attempts against EACH
OTHER -- it previously took no lock against the live API inserting a NEW
``user_keys``/``user_mfa`` row mid-rotation (a row written under the OLD key, after
``keyrewrap`` already decided which rows to re-wrap, would be silently missed and stay
wrapped under the OLD key once the fingerprint flips to the NEW one). Only a RUNBOOK step
("scale the backend to zero first") mitigated this; this module makes it a real, enforced
guard instead, so a write that slips through mid-rotation fails closed (503) rather than
silently escaping the rotation.

**Why a Postgres advisory lock, not a settings flag/DB row.** A flag needs a matching
"clear it" step an operator could forget (especially after a crash); an advisory lock dies
with the session/transaction that held it, so there is nothing to leave stuck on. Two
different, deliberately ASYMMETRIC operations over the SAME fixed lock id:

- :func:`acquire_rotation_lock` -- ``keyrewrap.rewrap`` calls this ONCE, right after opening
  its own transaction (before the ``FOR UPDATE`` row lock): ``pg_advisory_xact_lock``
  BLOCKS until free, then is held for the rest of that transaction, released automatically
  at COMMIT or ROLLBACK (never a separate unlock call -- nothing to forget). This is the
  ONLY function that ever actually takes the lock.
- :func:`rotation_in_progress` -- every write path (``api.auth.register``, ``api.admin``'s
  admin-created-account and MFA-enroll routes) calls this right before
  ``session.add(UserKey(...))``/``session.add(UserMfa(...))``. **Fix (same day): this is now
  a read-only probe of ``pg_locks`` -- it never tries to acquire the lock itself.** An
  earlier version used ``pg_try_advisory_lock``/``pg_advisory_unlock`` as a "try then
  release" probe; that is a REAL mutual-exclusion attempt on the SAME key, so two unrelated,
  perfectly legitimate callers (e.g. two concurrent `/auth/register` requests) probing at the
  same instant made exactly one of them see "rotation in progress" even though neither one
  was `keyrewrap` -- confirmed by e2e flakiness (concurrent Playwright workers hitting
  register/admin-create/MFA-enrol) in this block's own `--full` run. Reading ``pg_locks``
  (whether someone ELSE holds the lock) can never collide with another caller doing the same
  read, so legitimate concurrent callers never see each other at all -- only a REAL
  `keyrewrap` run, which holds the lock for its whole transaction, is ever visible.
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.engine import Connection
from sqlalchemy.orm import Session

# Arbitrary, fixed application-defined advisory lock id -- never reused for anything else.
# Spells "KEYR" read as a big-endian uint32 (0x4B455952), chosen only to be self-explanatory
# in a `pg_locks` dump, not for any cryptographic property. Deliberately < 2**31 (fits in a
# signed int4) -- Postgres splits a bigint advisory-lock key into two int4 halves internally
# (`pg_locks.classid` = high 32 bits, `objid` = low 32 bits); keeping the key within 32 bits
# means `classid` is always exactly 0, which :func:`rotation_in_progress` relies on.
MAINTENANCE_LOCK_KEY = 0x4B455952
assert 0 <= MAINTENANCE_LOCK_KEY < 2**31, "must fit in classid=0 for the pg_locks probe"


def acquire_rotation_lock(conn: Connection) -> None:
    """Blocks until ``MAINTENANCE_LOCK_KEY`` is free, then holds it for the rest of
    ``conn``'s CURRENT transaction -- released automatically at COMMIT or ROLLBACK. Call
    once, right after beginning the rotation's own transaction. The ONLY function in this
    module that actually takes the lock."""
    conn.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": MAINTENANCE_LOCK_KEY})


def rotation_in_progress(session: Session) -> bool:
    """True iff a rotation currently holds :data:`MAINTENANCE_LOCK_KEY` (``keyrewrap`` is
    running right now). A read-only probe of ``pg_locks`` -- never an attempt to acquire the
    lock itself, so it can never collide with another ordinary caller running the SAME probe
    (see the module docstring's fix note). ``objsubid = 1`` is what Postgres uses for the
    single-bigint-argument advisory lock functions (``pg_advisory_xact_lock(bigint)`` /
    ``pg_advisory_lock(bigint)``), distinguishing them from the two-int32-argument form."""
    held = session.execute(
        text(
            "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory'"
            " AND classid = 0 AND objid = :k AND objsubid = 1 AND granted)"
        ),
        {"k": MAINTENANCE_LOCK_KEY},
    ).scalar_one()
    return bool(held)
