# Dormant-code convention (X13, DEC-076)

This is the **convention only** — what "dormant" means, and the rules every block that
ships an unfinished feature must follow from now on. The enforcement mechanism (per-feature
registration points, the `stage`-driven mounting, the two-shape walkers/probes/e2e, the
sign-off check) is built in `15-modular` / `15-dormant`; until then this page is the
reference a block's own ADR section links back to.

## Why

Since `next` is the single integration branch for every phase (DEC-074), a block's code
merges into `next` as soon as it is reviewed — it does not wait for its own phase to
promote. An unfinished feature therefore has to exist on `next`, and eventually in a
promoted image, in a way that is safe before it is finished.

## The rule

A feature in development ships **dormant**:

- **Dormant means "does not exist" at runtime**, not "exists but disabled". Its routes,
  background tasks and scheduled jobs are **not mounted** — a request to one of its routes
  gets a plain 404, nothing runs on its schedule. This is a zero-attack-surface guarantee
  for unfinished code, not a feature flag that merely hides a UI element while the backend
  stays reachable.
- **Three layers, never confused:**
  1. **`stage` in code** (`dormant` / `launched` / `retired`) — changed only by a reviewed
     commit, and the same on every deployment target (Azure, Docker, Kubernetes). This is
     what actually mounts or does not mount the feature.
  2. **`rollout` from the admin panel** (off / a percentage / specific groups / everyone) —
     **only for a feature whose `stage` is already `launched`**. This is how a launched
     feature is turned up gradually, or an emergency "off" is flipped, without a new
     deployment. It can never turn on a feature that is still `dormant` or a dev-only one.
  3. **The deployment target's own capability** — e.g. a feature that needs Kubernetes has
     nothing to mount on the Docker single-server target regardless of `stage`/`rollout`.
- **Security controls are never dormant and never switches.** Authentication, authorisation,
  CSRF, rate limiting, audit logging and the rest of the security baseline are always live,
  on every target, regardless of what feature work is in progress elsewhere.
- **Every dormant feature declares its `launch_target`** — the promotion that is expected to
  launch it. The gate warns (does not fail) when that promotion is reached and the feature
  is still dormant, so nobody discovers the slip only in production.
- **No public feature list.** Whatever surface reports feature state (e.g. a future
  `/me/features`) is authenticated — a dormant feature's existence is never visible to an
  anonymous caller.
- **Two test shapes.** Once the mechanism exists, route walkers, security probes and e2e
  suites run against the app mounted two ways: **prod-shape** (dormant features truly
  absent) and **preview-all** (every feature mounted, for review). A block that changes an
  existing route's shape (not just adds a new dormant one) documents which shape(s) it
  affects.
- **Migrations of dormant features are still expand-only** and land with the rest of the
  phase's migration chain — a dormant feature's tables can exist before its routes do; they
  are just as inert as the routes.
- **The ADR rule applies here too** (`block-close` skill): a block that ships a feature
  dormant documents that fact — and any known rough edge of shipping it dormant — in its own
  ADR section, not only in its internal progress notes.

## What this page is not (yet)

This page does not define *how* `stage` is read, where the registry lives, or how the admin
panel renders "dormant" vs "down" — that is `15-modular`'s per-feature registration points
and `15-dormant`'s full two-shape testing, sign-off and `rollout` machinery. Until those
land, a block that would otherwise ship something half-finished either finishes it, or
defers it with a `DEBT-`/`DEC-` row rather than inventing its own one-off dormancy scheme.

## Mechanism core, built in `15-modular` (T15.10.1)

`stage` (`rag_app.stage.Stage`: `"dormant" | "launched" | "retired"`) is read by:

- **Backend routers + lifespan tasks** — `rag_app.api.registry.register_router`/
  `register_lifespan_task`, filtered by `mounted_routers`/`active_lifespan_tasks`
  (`is_mounted`, `preview_all=`). `rag_app.api.app.create_app()` discovers every module
  under `rag_app.api.features` (new file = new feature, no edit to `app.py`) and mounts
  them accordingly; `security_control=True` bypasses `stage` entirely.
- **Backend job steps** — a SEPARATE registry, `rag_app.purger.register_job_step`/
  `active_job_steps`/`run_feature_job_steps`, discovered from `rag_app.job_features` (kept
  apart from `rag_app.api.features` because the Jobs image has no FastAPI).
- **The feature registry** — `rag_app.features.FeatureEntry.stage` (default `"launched"`,
  so every pre-existing entry is unaffected) + `rag_app.features.is_live(entry, preview_all=)`.
- **Frontend** — `frontend/lib/stage.ts` (the same `Stage`/`isMounted` as the backend);
  `frontend/lib/bffRoutesFeatures.ts` holds per-feature BFF-route fragments filtered the
  same way; `AdminDashboard.tsx`'s `SECTION_DEFS` carries a `stage` per entry, filtered into
  the nav. **Self-reported boundary:** the frontend has no filesystem-based auto-discovery
  equivalent to the backend's `pkgutil` scan (no extra build tooling was added for it in
  this block) — a new BFF-route fragment is one new array literal in
  `bffRoutesFeatures.ts`, and a new admin section is still one new `SECTION_DEFS` entry +
  one new render line in `AdminDashboard.tsx` (not a new file alone). A manifest-generation
  step closing that gap is a reasonable follow-up, not built here.
- A permanent `dummy-feature` fixture (`rag_app.api.features.dummy_feature` +
  `rag_app.job_features.dummy_feature` + their BFF/admin-section counterparts), `stage:
  "dormant"` forever, is the living proof `backend/tests/test_registry_dummy_feature.py`
  exercises — adding it needed no edit to any pre-existing file.

## Built in `15-dormant` (T15.10.6)

- **Two-shape walkers** (`backend/tests/test_dormant_two_shape_walkers.py`): the route
  walker, the ownership walker and the tamper matrix's own "no unauthenticated 200" floor
  all re-run against `create_app(preview_all=True)`, not only the prod shape (DA-15-modular-3).
- **Security-controls-never-dormant** (`backend/tests/test_dormant_security_controls.py`):
  proven directly against `security_control=True` on all three registries (router, lifespan
  task, job step), for every stage including a mistaken `dormant`/`retired`.
- **Per-feature security sign-off** (`backend/src/rag_app/security_signoff.py`): a
  `feature_id -> code hash` dict the orchestrator alone edits (a reviewed commit; CODEOWNERS
  enforcement is 15-OSS-gh's own follow-up), checked against the feature's own current code
  so a sign-off goes stale automatically the moment the code changes. **Enforced by the gate
  itself, not just a library function** (`dormant_gate_report`, called from
  `scripts/gate/dormant_check.sh`): a launched, non-grandfathered entry with a
  missing/stale sign-off fails the `dormant` step in every mode, `--warn` included (fixed in
  `15-dormant-fix`, DA-15-dormant-1 — see that ADR section's "Self-reported boundaries" for
  the original gap).
- **`launch_target` + the gate's exceeded-target warning**
  (`rag_app.features.PROMOTION_ORDER`/`overdue_dormant_features`,
  `scripts/gate/dormant_check.sh`): `rag-answer-cache` declares `launch_target="16b-P"`
  (DA-cache-A-3; moved from `15-P` once the Valkey/concurrency hardening it needs was
  scheduled for 16b instead).
- **Authenticated `/me/features`** (`backend/src/rag_app/api/me_features.py`,
  `frontend/lib/features.ts`): lists only `stage == "launched"` features, 401 with no
  session, never a dormant/retired id even to a logged-in caller.
- **Admin panel "Dormant" state** (`frontend/lib/adminTriage.ts`): checked BEFORE any
  probe-based reading, so a dormant feature's naturally-absent/`down` probe is never
  mistaken for a real failure. No mockup exists for this badge -- it reuses the "Off here"
  tone's classes/colours verbatim (`frontend/lib/adminColours.ts`), only the label differs.
- **`rollout` validation boundary** (`backend/src/rag_app/rollout.py`):
  `validate_rollout_target` refuses a write for any id that is not currently `stage ==
  "launched"` -- see "Follow-up for 15-switches-be" below for what is NOT built here.
- **`gate.sh --final`**: the promotion gate -- fails while any `REGISTRY` entry is
  `stage == "dormant"` (`scripts/gate/dormant_check.sh --final`).
- **e2e** (`frontend/e2e/dormant.spec.ts`): `/me/features` (plain user, no session) +
  the admin Triage panel's "Dormant" badge/filter for `rag-answer-cache`, through its own
  seeded `E2E_DORMANT_ADMIN_EMAIL` account.

## Follow-up for `15-switches-be` (soft dependency, not done in this block)

`rag_app.rollout` only builds the VALIDATION boundary ("launched ids only") -- the
PERSISTENT store, the admin-panel UI and the audit log entry for every rollout change are
a separate, later table (the project's own execution plan notes that rollout rows
live in the switches table). That later write path must call
`validate_rollout_target` before every insert/update rather than re-deriving the rule.

**Closed (2026-12-24):** the per-user percentage/group evaluation promised above is now
built -- `rag_app.rollout.is_enabled_for` resolves `"percentage"`/`"groups"` server-side,
per caller; `GET /me/features`'s new `enabled_for_me` field carries that answer to the
frontend. The validation boundary itself also gained a `switchable` opt-in
(`FeatureEntry.switchable`, default `False`): a rollout write/read now only ever applies to
a feature that has explicitly opted in -- every security/privacy/stack/admin control never
does, by construction, closing a gap a follow-up review found (rollout was writable for ANY
launched id, including `identity-mfa`/`privacy-asynchronous-erasure`/`admin-api`, with
nothing in the request path actually reading it). See `docs/adr/adr_phase15_switches.md`'s
"Rollout enforcement" section for the full design.

## Self-reported boundaries (not hidden)

- **Fixed.** `security_signoff._GRANDFATHERED_IDS` used to be COMPUTED from `REGISTRY` at
  import time (every id already `stage == "launched"`) rather than a frozen literal --
  flipping any dormant entry's own `stage` to `"launched"` in source swept it into the
  grandfather set automatically on the next process start, so the real sign-off check never
  fired for a genuine launch. Now a literal, pinned by an exact-size test the same way
  `_DOD_GRANDFATHERED_IDS` already is -- only a reviewed edit can ever change it, and it may
  only shrink. Alongside this, every `register_router` id that ships real product code now
  has a matching `REGISTRY` entry too, closing a second, related gap: a feature with NO
  `REGISTRY` entry at all was structurally invisible to `check_signoffs`, whatever its own
  `stage`. `NOT_IN_REGISTRY` is the explicit allow-list for the ids that genuinely stay off
  (the permanent `dummy-feature` fixture, and the handful of "core" routers registered
  directly in `create_app()` before this convention existed, already covered by the older
  `router_tags` tag-claim check instead).
- **Fixed (gaps-sec, 2026-12-15 -- was a self-reported boundary).**
  `rag_app.security_signoff.feature_code_hash` used to fall back to a stable identity string
  for a route-only feature (no `modules` listed), so a change to its actual route handler
  code never invalidated its sign-off automatically. Every REGISTRY entry that declares
  `router_tags` now ALSO declares `modules` naming the real file(s) that define its routes
  (e.g. `identity-registration-verification` -> `rag_app.api.auth`, `admin-api` ->
  `rag_app.api.admin`) -- the fallback string is now only ever used for entries with
  NEITHER `router_tags` nor `modules` (a handful of narrative/documentation-only entries
  that have no single backing module to hash at all, e.g. `rag-rerank`). The fallback
  itself is unchanged for that narrower, genuinely-code-free case.
  `backend/tests/test_dormant_security_signoff.py` proves a route-only entry's hash now
  changes when its module's source changes.
- **Fixed (2026-12-24 -- was a self-reported boundary).**
  `isFeatureVisible` (`frontend/lib/features.ts`) used to treat `"percentage"`/`"groups"`
  rollout as unconditionally visible, with no per-user evaluation at all. It now reads the
  backend's own server-computed `enabled_for_me` field directly (`rag_app.rollout.
  is_enabled_for`) -- the per-user answer this note used to say was not built is.
- "Only the orchestrator may edit `rag_app.security_signoff.SIGNOFFS`" is a PROCESS rule
  today (reviewed commit), not yet CODEOWNERS-enforced -- `15-OSS-gh` (T15.12.1) is where
  that enforcement lands.
