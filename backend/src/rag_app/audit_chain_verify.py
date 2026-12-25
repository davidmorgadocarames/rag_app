"""Offline, read-only verifier for the ``audit_events`` tamper-evidence hash chain.

Its own short-lived DB session -- never touches the request hot path, same convention as
``rag_app.audit``'s own CLI. Walks the chain by following the ``prev_hash``/``hash`` links
``rag_app.audit.record_event`` writes (never by ``created_at``/``id`` order -- see that
module's docstring for why) and reports the first broken link, if any; also checks, for
every row with a non-NULL ``user_id``, that it still matches the row's own ``user_id_hmac``
(``rag_app.audit.user_id_matches_check`` -- catches a row reassigned to a different user).

(The plan originally named this file under a top-level ``tools/`` tree; this repo has no
such tree -- every other one-off operational script lives under ``rag_app`` as a
``python -m`` entry point, e.g. ``rag_app.audit``/``rag_app.admin``/``rag_app.keyrewrap``,
so this follows the same convention.)

    python -m rag_app.audit_chain_verify

Exit code: 0 (chain verified clean, or no hash-protected rows exist yet), 1 (a break was
found -- printed to stdout with the first offending row's id/event type/timestamp).

**Known limitation**, same as the module docstring this verifier complements: this can only
ever report tampering that leaves an internal inconsistency behind. Deleting the newest
row(s) outright (nothing downstream points at them) is not detectable from the data alone --
closing that specific gap needs an independent, periodically-refreshed record of the current
tip hash kept somewhere this verifier's own database credentials cannot reach (e.g. exported
alongside a backup); out of scope here, left for a dedicated follow-up. A direct-DB attacker
NULLING a row's ``user_id`` (rather than reassigning it) is also not detectable here -- it is
indistinguishable from a legitimate erasure, see ``rag_app.audit.user_id_matches_check``.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from rag_app.audit import CHAIN_GENESIS_PREV_HASH, chain_hash, user_id_matches_check
from rag_app.config import get_settings

_FETCH_SQL = """
    SELECT id, event_type, result, ip_hmac, prev_hash, hash, created_at, target, user_id,
           user_id_hmac
      FROM audit_events
     WHERE hash IS NOT NULL
"""


@dataclass(frozen=True)
class _Row:
    id: Any
    event_type: str
    result: str | None
    ip_hmac: str | None
    prev_hash: str
    hash: str
    created_at: Any
    target: str | None
    user_id: uuid.UUID | None
    user_id_hmac: str | None


def verify_chain(session: Session, secret: str) -> tuple[bool, str]:
    """Returns ``(ok, message)``. Never raises on a broken chain -- a break is a normal,
    expected report, not a programming error."""
    rows = [_Row(*row) for row in session.execute(text(_FETCH_SQL)).all()]
    if not rows:
        return True, "chain verified clean: no hash-protected rows exist yet"

    by_hash = {row.hash: row for row in rows}
    if len(by_hash) != len(rows):
        return False, "chain broken: two rows share the same stored hash"

    children_by_prev: dict[str, list[_Row]] = {}
    for row in rows:
        children_by_prev.setdefault(row.prev_hash, []).append(row)
    for kids in children_by_prev.values():
        if len(kids) > 1:
            ids = ", ".join(str(k.id) for k in kids)
            return False, (
                f"chain broken: more than one row claims the same previous hash ({ids})"
                " -- a row was likely deleted and replaced, or two writers raced"
            )

    # A "root": a row whose claimed previous hash is not any surviving row's own hash --
    # either the genuine genesis row, or the oldest row remaining after retention pruned
    # everything before it (both legitimate, see the module docstring). More than one root
    # means the chain is split into disconnected fragments -- a row was deleted out of the
    # middle, bypassing the app entirely.
    roots = [row for row in rows if row.prev_hash not in by_hash]
    if len(roots) > 1:
        ids = ", ".join(str(r.id) for r in roots)
        return False, f"chain broken: {len(roots)} disconnected starting points ({ids})"
    root = roots[0]

    order = [root]
    current = root
    while current.hash in children_by_prev:
        (nxt,) = children_by_prev[current.hash]
        order.append(nxt)
        current = nxt
    if len(order) != len(rows):
        return False, (
            f"chain broken: {len(rows) - len(order)} row(s) not reachable from the chain"
            " start -- likely a disconnected fragment"
        )

    for row in order:
        expected = chain_hash(
            secret,
            row.prev_hash,
            row.event_type,
            row.result,
            row.ip_hmac,
            row.target,
            row.user_id_hmac,
        )
        if expected != row.hash:
            return False, (
                f"chain broken at row {row.id} ({row.event_type}, {row.created_at}):"
                " stored hash does not match a recomputation of its own fields"
            )
        if not user_id_matches_check(secret, row.user_id, row.user_id_hmac):
            return False, (
                f"chain broken at row {row.id} ({row.event_type}, {row.created_at}):"
                " user_id does not match its recorded check (reassigned to a different user?)"
            )

    if root.prev_hash == CHAIN_GENESIS_PREV_HASH:
        start_note = "the genesis row (full protected history verified)"
    else:
        start_note = (
            "the oldest remaining protected row (earlier rows may have been pruned by"
            " retention or predate this migration -- not independently verifiable)"
        )
    return True, f"chain verified clean, {len(order)} row(s), starting from {start_note}"


def main(argv: list[str] | None = None) -> int:
    import argparse

    from rag_app.db.session import make_engine

    parser = argparse.ArgumentParser(prog="python -m rag_app.audit_chain_verify")
    parser.parse_args(argv)

    engine = make_engine()
    try:
        secret = get_settings().lockout_hmac_secret
        with Session(engine) as session:
            ok, message = verify_chain(session, secret)
    finally:
        engine.dispose()
    print(message)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
