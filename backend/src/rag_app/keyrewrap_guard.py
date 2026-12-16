"""Mid-rotation write guard (gaps-sec fix, 2026-12-15, closed for real in the gaps-sec fix
round, 2026-12-16; ``docs/adr/adr_phase15_security_advanced.md`` ~865-870).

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
with the session/transaction that held it, so there is nothing to leave stuck on. Three
functions over the SAME fixed lock id, two different lock MODES:

- :func:`acquire_rotation_lock` -- ``keyrewrap.rewrap`` calls this ONCE, right after opening
  its own transaction (before the ``FOR UPDATE`` row lock): ``pg_advisory_xact_lock``
  (EXCLUSIVE) BLOCKS until free, then is held for the rest of that transaction, released
  automatically at COMMIT or ROLLBACK (never a separate unlock call -- nothing to forget).
- :func:`rotation_in_progress` -- a cheap, READ-ONLY probe of ``pg_locks`` (never an attempt
  to acquire the lock itself, so it can never collide with another ordinary caller running
  the SAME probe -- see its own docstring for the bug this fixed). Every write path calls
  this FIRST, purely for a fast, friendly 503 in the overwhelmingly common case (no rotation
  running) instead of silently blocking -- it is NOT what closes the race on its own; see
  :func:`acquire_writer_lock` below for that.
- :func:`acquire_writer_lock` (**gaps-sec fix round 1, DA-gaps-sec-2**) -- every write path
  calls this right before its own ``UserKey``/``UserMfa`` write, in the SAME transaction it
  goes on to commit: ``pg_advisory_xact_lock_shared`` (SHARED). Unlimited concurrent writers
  can hold the SHARED lock at once (negligible contention -- the common case is uncontended),
  but Postgres's lock manager queues a *pending* EXCLUSIVE request (rotation) ahead of any
  *later* SHARED request (FIFO conflict queueing) and never grants the EXCLUSIVE lock until
  every CURRENTLY-held SHARED lock's transaction commits or rolls back. This is what actually
  closes the probe-then-insert TOCTOU window the ADR previously described as only narrowed,
  not closed (`rotation_in_progress` says "no rotation running", then a rotation starts and
  takes the lock, THEN the writer inserts and commits under the OLD key): with
  :func:`acquire_writer_lock` in the same transaction as the insert, that writer's insert
  cannot land between the rotation's lock acquisition and its own snapshot read -- it either
  acquires the SHARED lock (and commits, visible to the next rotation) strictly BEFORE the
  rotation's EXCLUSIVE request is queued, or it BLOCKS until that rotation's transaction ends,
  then runs against whichever key is current at that point. Either way, no write is ever
  invisible to a rotation that holds (or is about to hold) the lock.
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
    ``pg_advisory_lock(bigint)``), distinguishing them from the two-int32-argument form.

    **``mode = 'ExclusiveLock'`` (DA-gaps-sec-r1-1 fix, 2026-12-16).** An unfiltered
    ``granted`` check matches ANY granted lock on this key, including the SHARED
    ``pg_advisory_xact_lock_shared`` lock ordinary writers now hold via
    :func:`acquire_writer_lock` for the whole of their own transaction (gaps-sec fix round
    1). Without this filter, two ordinary concurrent writers with NO rotation running at all
    would make a third caller's probe wrongly report ``True`` -- the same class of false
    positive the 2026-12-15 fix already closed once for the probe-vs-probe case, reintroduced
    here because the probe itself did not distinguish SHARED from EXCLUSIVE holders.
    ``acquire_rotation_lock`` is the only caller that ever takes the EXCLUSIVE mode on this
    key, so filtering to it keeps the probe true to its name: "a rotation", not "any
    writer"."""
    held = session.execute(
        text(
            "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory'"
            " AND classid = 0 AND objid = :k AND objsubid = 1 AND granted"
            " AND mode = 'ExclusiveLock')"
        ),
        {"k": MAINTENANCE_LOCK_KEY},
    ).scalar_one()
    return bool(held)


def acquire_writer_lock(session: Session) -> None:
    """DA-gaps-sec-2 fix: call this right before the write it protects
    (``session.add(UserKey(...))`` / ``session.add(UserMfa(...))``), in the SAME transaction
    that goes on to commit it -- never earlier in a request that might commit an unrelated,
    EARLIER transaction first (e.g. a daily-cap reservation), which would release this lock
    long before the actual write. ``pg_advisory_xact_lock_shared`` normally returns
    immediately (uncontended); it BLOCKS only while a rotation
    (:func:`acquire_rotation_lock`) currently holds, or is already queued for, the EXCLUSIVE
    lock on the same key -- see the module docstring for why this is what actually closes the
    race :func:`rotation_in_progress` alone only narrows."""
    session.execute(text("SELECT pg_advisory_xact_lock_shared(:k)"), {"k": MAINTENANCE_LOCK_KEY})
