# ADR phase 15 — Dormant-code completion (block 15-dormant, X13, DEC-076)

- **Status:** Done for T15.10.6 — two-shape walkers/probes/e2e, security-controls-never-
  dormant proof, per-feature security sign-off vs. code hash, `launch_target` + the gate's
  exceeded-target warning, authenticated `/me/features` + frontend UI gating, the admin
  panel's "Dormant" state, the `rollout` validation boundary (launched ids only), and
  `gate.sh --final`. The mechanism CORE (`stage`, per-feature registration points, the
  `dummy-feature` fixture) was built in `15-modular` (T15.10.1), a hard dependency of this
  block.
- **Branch:** `blk/15-dormant` (worktree-policy-v2, from `next`).
- **Related:** `docs/DORMANT_FEATURES.md` (the convention this mechanism implements, kept up
  to date with what is actually built — read that page first);
  `docs/adr/adr_phase15_answer_cache.md` (the one real dormant feature exercised against
  this block's own mechanism); DEC-076 (the project's decision log); DA-15-modular-3 (the
  two-shape walker requirement this block closes).

## Context

`next` is the one integration branch every phase merges into (DEC-074) — a block's code
ships as soon as it is reviewed, not when its own phase promotes. `15-modular` built the
mechanism CORE that lets an unfinished feature exist on `next` safely (`stage` gates whether
a router/lifespan task/job step is even mounted). What it deliberately left for this block:
proving that core holds under the SAME security scrutiny as a finished feature (the walkers,
previewed), the governance layer around actually launching something (sign-off, slip
warnings), the user-facing transparency surface (`/me/features`), the operator-facing one
(the admin panel), and the final promotion gate.

## Decision

**Two-shape walkers run against `create_app(preview_all=True)` too, as NEW, self-contained
test functions (`backend/tests/test_dormant_two_shape_walkers.py`)** — not by editing
`test_route_walker.py`/`test_ownership_route_walker.py`/`test_client_tampering.py`
themselves. Those three files were outside this block's `touches` and are hot files other
blocks may be editing concurrently (DEC-074/075's parallel-worktree model); duplicating the
~20-30 lines of walker logic against the preview-all shape keeps this block's diff isolated
from theirs while still closing DA-15-modular-3's real gap (a dormant feature's own route,
once previewed, was never actually run through the auth/permission/rate-limit/ownership
checks). A regression in either shape's walker logic is still caught by its own, more
complete file — this file's only job is proving the PREVIEW-ALL shape is not a blind spot.

**Security sign-off is a plain dict + a code hash, not a database row or a signature
scheme** (`rag_app.security_signoff`). `SIGNOFFS: dict[feature_id, sha256_hex]` is edited
only by the orchestrator, as a reviewed commit (today a PROCESS rule; `15-OSS-gh`'s
CODEOWNERS is the follow-up that makes it enforceable in GitHub itself).
`feature_code_hash(entry)` hashes the source of `entry.modules` — a sign-off goes stale
automatically the moment the underlying code changes, without anyone remembering to
invalidate it by hand. Every entry already `stage == "launched"` before this block is
grandfathered (same pattern as `_DOD_GRANDFATHERED_IDS`, DEC-039) — retroactively signing
off 36 historical features would prove nothing; the check only bites a FUTURE
dormant-to-launched transition.

**`check_signoffs` is wired into the gate step itself, not just a library function
(DA-15-dormant-1 fix).** `scripts/gate/dormant_check.sh`'s own python heredoc now delegates
entirely to `rag_app.security_signoff.dormant_gate_report(mode)`, which calls
`check_signoffs(REGISTRY)` alongside the pre-existing overdue-warning/dormant-count checks;
a non-empty result FAILS the step in EVERY mode (`--warn` included, not only `--final`) —
this protects a security control, so it cannot wait for the pre-promotion gate. Before this
fix (initial 15-dormant commit `6db63c8`), `check_signoffs` was exercised only by its own
unit test against synthetic fixture entries and never invoked from any production/gate
path — see "Self-reported boundaries" below for the disclosure of that original gap.

**`launch_target` is a string naming a promotion id from a small, hand-maintained
`PROMOTION_ORDER` tuple** (`rag_app.features`), not a date or a derived value — there is no
reliable, generic way to tell "has 15-P actually shipped" from inside this module without an
Azure/git call it deliberately never makes. `CURRENT_PROMOTION` is bumped one line forward
by the orchestrator at each real promotion; `overdue_dormant_features` is a WARNING only
(`scripts/gate/dormant_check.sh --warn`, the default on every `--fast`/`--full`/`--only`
run) — a feature slipping past its own declared target is worth flagging early, never a
promotion blocker on its own (only `--final`'s separate "zero dormant features" rule is).

**`rollout` gets a validation boundary only, not a table** (`rag_app.rollout`). The
persistent store, the admin-panel UI and the per-user percentage/group evaluation are
`15-switches-be`'s own work (a SOFT dependency, not done this phase; the project's own
execution plan notes that rollout rows live in the switches table). Building a second,
throwaway table here
would duplicate that block's schema and risk two drifting definitions of the same concept.
What this block builds is the one function every future caller — today's in-memory
placeholder store, later `15-switches-be`'s real write path — must go through regardless of
storage: `validate_rollout_target` refuses any write for an id that is not currently
`stage == "launched"`, by construction.

**`/me/features` is mounted directly in `create_app()`, not auto-discovered under
`rag_app.api.features`** (`backend/src/rag_app/api/me_features.py` lives directly under
`api/`, one import + one `register_router(..., security_control=True)` line in `app.py`).
This endpoint IS the dormant-code mechanism's own introspection surface — it must always
exist, on every shape, regardless of any feature's own stage, the same "always mounted"
treatment the five pre-existing core routers (auth, conversations, csp-report, wake, admin)
already get. `security_control=True` documents that intent in code, not just in a comment.

**The admin panel's "Dormant" status is checked FIRST in `featureStatus()`**
(`frontend/lib/adminTriage.ts`), before any probe-based reading — a dormant feature's probe
(if it even has one) naturally reports "down" or has nothing real to answer, and that is
EXPECTED, never a failure. No mockup exists for this badge: it reuses the "Off here" tone's
exact Tailwind classes and WCAG-proven palette entry (`frontend/lib/adminColours.ts`) —
only the label text differs ("Dormant" vs. "Off here") — rather than inventing a new colour
the approved mockup never specified.

**`gate.sh --final` is a new, separate top-level mode, not a flag on `--full`**
(`scripts/gate/dormant_check.sh --final`, a new fast `dormant` step). It reuses `--full`'s
own step set but never publishes `secrag/gate-full` (`gate_publish.sh` only publishes for
`mode == full`) — this is deliberately a PRE-PROMOTION check (the zero-dormant-features gate
before Phase 22's freeze), not a replacement for the regular `--full` CI gate.

## Self-reported boundaries (not hidden)

- **(found and fixed in the 15-dormant-fix block, DA-15-dormant-1):** the original
  `6db63c8` commit built `check_signoffs` as a correct, tested library function but never
  called it from `scripts/gate/dormant_check.sh` or any other automated path — a launched
  feature could in principle ship with a missing/stale sign-off and nothing in
  `--fast`/`--full`/`--final` would have caught it (zero LIVE risk at the time, since
  `SIGNOFFS` was empty and every `stage == "launched"` entry was grandfathered either way,
  but exactly the enforcement T15.10.6/DEC-076 point 5 asked for). Fixed by
  `dormant_gate_report` above; `test_dormant_gate_report_fails_warn_mode_on_a_launched_entry_with_no_signoff`
  / `..._on_a_stale_signoff` prove the fix, `test_dormant_gate_report_passes_today_s_real_grandfathered_registry`
  proves today's registry still passes.
- `feature_code_hash` falls back to a stable identity string (id/name/phase) for a
  route-only feature with no `modules` declared — a code change to such a feature does not
  invalidate its sign-off automatically today. Giving every route-backed feature a `modules`
  entry (or hashing its router's own module) is a reasonable follow-up, not built here.
- `isFeatureVisible` (`frontend/lib/features.ts`) reports `"percentage"`/`"groups"` rollout
  as visible — the PER-USER evaluation of those two modes is `15-switches-be`'s own
  server-side answer; this boundary is UI-only convenience, never the actual per-user gate.
- `PROMOTION_ORDER`/`CURRENT_PROMOTION` are hand-maintained constants the orchestrator bumps
  manually — a promotion that forgets to bump `CURRENT_PROMOTION` leaves every
  `overdue_dormant_features` warning silently stale (never wrong in the OTHER direction: an
  unknown id is always treated as "not exceeded", see `is_launch_target_exceeded`'s own
  fail-safe design) until the next bump catches up.
- The two-shape walker file (`test_dormant_two_shape_walkers.py`) duplicates, rather than
  imports, the real walkers' core logic — a deliberate choice (see "Decision" above) that
  trades a small amount of duplication for isolation from concurrently-edited hot files; a
  future refactor extracting the shared logic into production code (so both the real
  walkers and this file call the same function) is a reasonable follow-up.
