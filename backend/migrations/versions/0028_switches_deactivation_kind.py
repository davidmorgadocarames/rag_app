"""switches.deactivation_kind

Revision ID: 0028_switches_deactivation_kind
Revises: 0027_audit_event_dedup
Create Date: 2026-12-24

Written against `next`'s head at the time this migration was authored
(0025_conversation_model); the merge script renumbers this onto `next`'s ACTUAL head at
merge time if another change has landed a migration there first -- never renumbered by hand.
Renumbered 0026 -> 0028 and rechained onto `0027_audit_event_dedup` (update merge): `next`
had landed two more migrations at the 0026/0027 slots this file had already claimed in the
meantime, so this file now follows the real head instead, again to keep a single chain.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): one brand-new, nullable column.

**Why this column exists.** `rag_app.accounts.inactivity.is_inactivity_suspension` used to
tell an automatic inactivity deactivation apart from a human incident suspension by parsing
`switches.reason` (looking for the `auto-deactivated:` prefix) together with
`admin_user_id IS NULL`. Both halves of that check were attacker-reachable: a human admin
could simply type the same prefix into a manual reason, and `rag_app.erasure` nulls
`admin_user_id` on ANY switch whose acting admin is later erased (the FK's own `ON DELETE
SET NULL`) -- so a human incident suspension could end up looking exactly like a system one
after erasure, regardless of wording. `deactivation_kind` replaces the text-parsing half of
that check with a dedicated, non-text marker: it is set ONLY by `rag_app.accounts.
inactivity`'s own cycle (no HTTP request body exposes it), so it stays unset for every
human-originated switch no matter what `reason` says or what happens to `admin_user_id`
afterwards.

**Backfill rule for existing rows (documented, not guessed).** At migration time this
column cannot be set by asking "was this written by the job" directly -- there is nothing
in the old schema that records that with certainty. The best available signal is the
EXACT shape the pre-fix classifier already trusted: a live `accounts:suspend_user:%` switch
with `admin_user_id IS NULL` AND `reason` starting with `auto-deactivated:`. Backfilling
`deactivation_kind = 'inactivity'` for exactly that set changes nothing about which rows
read as an inactivity suspension immediately after this migration runs (same classification
the application already made) -- it only moves the AUTHORITY for every row written AFTER
this migration from parsed text to this column, closing the spoof window going forward.
A pre-existing row that happens to match this shape only because of deliberate admin
mimicry plus a later erasure (the residual boundary `rag_app.accounts.inactivity`'s own
docstring already flagged before this block) keeps reading as `"inactivity"` here, exactly
as it did before this migration -- this migration does not re-open or worsen that one,
already-accepted historical case; it only stops ANY NEW row from being created that way.

Downgrade: safe (unconditional `DROP COLUMN`) -- `deactivation_kind` is a derived
convenience, not the row's only record of its own history (`reason`/`admin_user_id` are
unaffected and remain the fallback a downgraded build would need to re-derive it, with the
exact same residual boundary as before this migration).
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0028_switches_deactivation_kind"
down_revision: str | None = "0027_audit_event_dedup"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_BACKFILL_SQL = """
    UPDATE switches
       SET deactivation_kind = 'inactivity'
     WHERE switch_id LIKE 'accounts:suspend_user:%'
       AND admin_user_id IS NULL
       AND reason LIKE 'auto-deactivated:%'
"""


def upgrade() -> None:
    op.execute("ALTER TABLE switches ADD COLUMN deactivation_kind text")
    op.execute(_BACKFILL_SQL)


def downgrade() -> None:
    op.execute("ALTER TABLE switches DROP COLUMN IF EXISTS deactivation_kind")
