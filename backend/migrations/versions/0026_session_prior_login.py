"""sessions.prior_login_at -- fixes the inactivity notice never showing on login.

Revision ID: 0026_session_prior_login
Revises: 0025_conversation_model
Create Date: 2026-12-22

Written against `next`'s head at the time this work started (0024_departments); after an
update-merge brought in `next`'s own newer head (0025_conversation_model) this file was
renumbered onto it by hand, ahead of the final train merge, so the branch's own pre-push
gate (single-head check) stays green -- the final train merge may still renumber again if
another branch lands a migration first.

**The bug this column fixes.** `rag_app.sessions.create_session` stamps `users.last_login_at`
with "now" as part of the SAME login that creates this very session row (see that
function's own comment) -- a notice endpoint reading that column directly after login
(`GET /account/inactivity-notice`, `rag_app.api.features.inactivity.
account_inactivity_notice`) therefore always sees 0 days of inactivity, so the "notice on
next login" the product promises (`docs/adr/adr_phase15_inactive_accounts.md`) never shows.

**The fix: capture the PREVIOUS value before overwriting it, on the session itself.** A
single, nullable `timestamptz` column on `sessions`: `create_session` reads the account's
`last_login_at` BEFORE updating it and copies that old value here, once, at session
creation -- never updated again afterwards. `NULL` means "this is the account's first-ever
session" (never logged in before), the same "no prior value" case `rag_app.accounts.
inactivity` already falls back to `users.created_at` for. No new PII: this is the exact
same timestamp `users.last_login_at` already carries, merely copied onto the session row
that is itself already removed (cascade) the moment the session or the account is gone.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): a plain, nullable column add on
an existing table -- the previous image keeps reading/writing `sessions` exactly as before
(it never reads or sets this column).

No grant statement needed (X4 migration map): `sessions` already has its full table-level
grants (0006's initial schema) -- a new COLUMN on an already-granted table needs nothing new,
same precedent as 0022's `users.last_login_at`.

Purge (X3): no new `PURGE_STEPS` entry -- this column lives on the `sessions` row itself,
removed with it (either the session's own idle/absolute expiry cleanup, a logout, or the
owning account's erasure cascading the FK) exactly like every other `sessions` column.

Downgrade: always safe (unconditional `DROP COLUMN`) -- `prior_login_at` is a pure,
re-derivable-from-nothing timestamp scoped to one session's own lifetime, not a security
record like `mfa_verified_at`; no refusal guard needed.

**Backfill (fix round 2).** A plain `ADD COLUMN` alone leaves every session row that already
existed at deploy time with `prior_login_at` NULL. The notice route (`rag_app.api.features.
inactivity.account_inactivity_notice`) treats NULL as "this account's first-ever session"
and falls back to `users.created_at` -- for an old account that can be long enough ago to
trip the warn threshold immediately, a FALSE inactivity notice on a session that was never
actually idle. Backfilled below from `users.last_login_at`, the only value still on hand:
for the account's most-recently-created existing session this is exactly the value that
session's own login already stamped, so the backfilled reference point sits at (or after)
that session's own creation -- it can only under-report inactivity, never produce a false
notice. Any OLDER existing session of the same account inherits that same safe
(too-recent, never too-old) value. Still expand-only: an `UPDATE` on the new column only,
no destructive SQL, nothing removed.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0026_session_prior_login"
down_revision: str | None = "0025_conversation_model"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TABLE sessions ADD COLUMN prior_login_at timestamptz")
    op.execute(
        "UPDATE sessions SET prior_login_at = users.last_login_at"
        " FROM users"
        " WHERE sessions.user_id = users.id AND sessions.prior_login_at IS NULL"
    )


def downgrade() -> None:
    op.execute("ALTER TABLE sessions DROP COLUMN IF EXISTS prior_login_at")
