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
different access patterns, both over the SAME fixed lock id:

- :func:`acquire_rotation_lock` -- ``keyrewrap.rewrap`` calls this ONCE, right after opening
  its own transaction (before the ``FOR UPDATE`` row lock): ``pg_advisory_xact_lock``
  BLOCKS until free, then is held for the rest of that transaction, released automatically
  at COMMIT or ROLLBACK (never a separate unlock call -- nothing to forget).
- :func:`rotation_in_progress` -- every write path (``api.auth.register``,
  ``api.admin``'s admin-created-account and MFA-enroll routes) calls this right before
  ``session.add(UserKey(...))``/``session.add(UserMfa(...))``. Deliberately NOT a second
  ``pg_try_advisory_xact_lock`` on the SAME key: that would also exclusively lock out every
  OTHER concurrent write-path caller for the rest of ITS OWN transaction too (advisory locks
  are mutually exclusive regardless of who is asking), turning a mid-rotation guard into an
  accidental global registration mutex. Instead this uses the SESSION-scoped
  ``pg_try_advisory_lock``/``pg_advisory_unlock`` pair, held only for the few microseconds
  between the two statements (no work happens in between) -- two callers that are NOT
  ``keyrewrap`` essentially never observe each other's momentary hold, while ``keyrewrap``'s
  xact lock (held for its WHOLE run, not microseconds) is reliably seen as "in progress" by
  any probe during that window.
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.engine import Connection
from sqlalchemy.orm import Session

# Arbitrary, fixed application-defined advisory lock id -- never reused for anything else.
# Spells "KEYR" read as a big-endian uint32 (0x4B455952), chosen only to be self-explanatory
# in a `pg_locks` dump, not for any cryptographic property.
MAINTENANCE_LOCK_KEY = 0x4B455952


def acquire_rotation_lock(conn: Connection) -> None:
    """Blocks until ``MAINTENANCE_LOCK_KEY`` is free, then holds it for the rest of
    ``conn``'s CURRENT transaction -- released automatically at COMMIT or ROLLBACK. Call
    once, right after beginning the rotation's own transaction."""
    conn.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": MAINTENANCE_LOCK_KEY})


def rotation_in_progress(session: Session) -> bool:
    """True iff a rotation currently holds :data:`MAINTENANCE_LOCK_KEY` (``keyrewrap`` is
    running right now). A non-blocking probe: tries to take the SAME lock itself
    (``pg_try_advisory_lock``) and releases it again immediately (``pg_advisory_unlock``) if
    that succeeds -- held only for the probe itself, never across the caller's own
    insert/commit, so it never serialises ordinary callers against each other (see the
    module docstring)."""
    acquired = bool(
        session.execute(
            text("SELECT pg_try_advisory_lock(:k)"), {"k": MAINTENANCE_LOCK_KEY}
        ).scalar_one()
    )
    if not acquired:
        return True
    session.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": MAINTENANCE_LOCK_KEY})
    return False
