# Dormant-code convention

This is the **convention** — what "dormant" means, and the rules a change that ships an
unfinished feature must follow — plus the mechanism that enforces it and the list of what is
currently dormant. Since every change merges into the shared integration branch as soon as
it is reviewed, it does not wait for its own feature to be finished; an unfinished feature
therefore has to exist in that shared branch, and eventually in a promoted image, in a way
that is safe before it is finished.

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
- **Every dormant feature can declare a target promotion** — when it is expected to launch.
  The gate warns (does not fail) when that promotion is reached and the feature is still
  dormant, so nobody discovers the slip only in production.
- **No public feature list.** The authenticated `/me/features` endpoint (below) is the only
  surface that reports feature state, and it is authenticated — a dormant feature's existence
  is never visible to an anonymous caller.
- **Two test shapes.** Route walkers, security probes and e2e suites run against the app
  mounted two ways: **prod-shape** (dormant features truly absent) and **preview-all** (every
  feature mounted, for review). A change that alters an existing route's shape (not just adds
  a new dormant one) documents which shape(s) it affects.
- **Migrations of dormant features are still expand-only** and land with the rest of the
  normal migration chain — a dormant feature's tables can exist before its routes do; they
  are just as inert as the routes.
- A change that ships a feature dormant documents that fact — and any known rough edge of
  shipping it dormant — in its own design notes, not only internally.

## Mechanism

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
  equivalent to the backend's `pkgutil` scan — a new BFF-route fragment is one new array
  literal in `bffRoutesFeatures.ts`, and a new admin section is still one new `SECTION_DEFS`
  entry + one new render line in `AdminDashboard.tsx` (not a new file alone). A
  manifest-generation step closing that gap is a reasonable follow-up, not built yet.
- A permanent `dummy-feature` fixture (`rag_app.api.features.dummy_feature` +
  `rag_app.job_features.dummy_feature` + their BFF/admin-section counterparts) — not a real
  product feature, `stage: "dormant"` forever — is the living proof
  `backend/tests/test_registry_dummy_feature.py` exercises: a dormant feature can be added by
  creating new files only, with no edit to any pre-existing file.
- **Two-shape walkers** (`backend/tests/test_dormant_two_shape_walkers.py`): the route
  walker, the ownership walker and the tamper matrix's own "no unauthenticated 200" floor
  all re-run against `create_app(preview_all=True)`, not only the prod shape.
- **Security-controls-never-dormant** (`backend/tests/test_dormant_security_controls.py`):
  proven directly against `security_control=True` on all three registries (router, lifespan
  task, job step), for every stage including a mistaken `dormant`/`retired`.
- **Per-feature security sign-off** (`backend/src/rag_app/security_signoff.py`): a
  `feature_id -> code hash` dict, checked against the feature's own current code so a
  sign-off goes stale automatically the moment the code changes. **Enforced by the gate
  itself, not just a library function** (`dormant_gate_report`, called from
  `scripts/gate/dormant_check.sh`): a launched, non-grandfathered entry with a missing/stale
  sign-off fails the `dormant` step in every mode, `--warn` included.
- **A target promotion + the gate's exceeded-target warning**
  (`rag_app.features.PROMOTION_ORDER`/`overdue_dormant_features`,
  `scripts/gate/dormant_check.sh`): `rag-answer-cache` declares a target promotion, moved
  out from an earlier one once the concurrency/caching hardening it needs was rescheduled
  later instead.
- **Authenticated `/me/features`** (`backend/src/rag_app/api/me_features.py`,
  `frontend/lib/features.ts`): lists only `stage == "launched"` features, 401 with no
  session, never a dormant/retired id even to a logged-in caller.
- **Admin panel "Dormant" state** (`frontend/lib/adminTriage.ts`): checked BEFORE any
  probe-based reading, so a dormant feature's naturally-absent/`down` probe is never
  mistaken for a real failure. It reuses the "Off here" tone's classes/colours verbatim
  (`frontend/lib/adminColours.ts`), only the label differs.
- **`rollout` validation boundary** (`backend/src/rag_app/rollout.py`):
  `validate_rollout_target` refuses a write for any id that is not currently
  `stage == "launched"`.
- **`gate.sh --final`**: the promotion gate — fails while any `REGISTRY` entry is
  `stage == "dormant"` (`scripts/gate/dormant_check.sh --final`).
- **e2e** (`frontend/e2e/dormant.spec.ts`): `/me/features` (plain user, no session) +
  the admin Triage panel's "Dormant" badge/filter for `rag-answer-cache`, through its own
  seeded test account.

## Rollout persistence (built)

The `switches` table (one row per emergency switch or per-feature rollout setting) and the
admin panel's own Switches section are built: an admin can set a launched feature's rollout
to off/percentage/groups/everyone, and every change is audited. The per-user evaluation of
the `percentage`/`groups` modes (deciding whether THIS specific signed-in user falls inside
the rolled-out percentage) is built too — `rag_app.rollout.is_enabled_for` resolves it
server-side, per caller, and `GET /me/features`'s `enabled_for_me` field carries that answer
to the frontend; `isFeatureVisible` (`frontend/lib/features.ts`) reads it directly. The
validation boundary also gained a `switchable` opt-in (`FeatureEntry.switchable`, default
`False`): a rollout write/read now only ever applies to a feature that has explicitly opted
in — every security/privacy/stack/admin control never does, by construction, closing a gap
a follow-up review found (rollout used to be writable for any launched id, including
`identity-mfa`/`privacy-asynchronous-erasure`/`admin-api`, with nothing in the request path
actually reading it). See `docs/adr/adr_phase15_switches.md`'s "Rollout enforcement" section
for the full design.

## Currently dormant

| Feature | What it is | Why it is dormant |
|---|---|---|
| `rag-answer-cache` | Exact-match, permission-safe answer cache (keyed after retrieval) | Wired into `generation.answer_question`/`answer_question_stream`, but inert — never looks up, never stores — until its `stage` is flipped to `launched` |
| `streaming-v2` | A second, durable streaming surface for one chat turn (start/poll/stop), additive to the existing `/chat/stream` | Its three routes do not exist in the normal (prod) shape; only mounted with `preview_all=True` |
| `models-catalog` | Model catalogue + per-conversation model choice (`GET /models`, `GET`/`PATCH /conversations/{id}/model`) | Its routes exist in the registry but are not mounted outside `preview_all` — the chat composer's `ModelPicker` and the admin "Models" panel treat the resulting 404s as "nothing to show yet", never an error |
| `data-export` | A data-export feature surface | None of its routes exist in the normal (prod) shape |
| `docgen-bucket` | A per-document token-bucket feature surface | Neither of its routes exists in the normal (prod) shape |

A dormant feature's own module docstring (e.g. `rag_app/api/features/stream_v2.py`) is
the authoritative source for what it does; this table is a pointer, not a duplicate spec.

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
- **Fixed (2026-12-15 -- was a self-reported boundary).**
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
- "Only a reviewed commit may edit `rag_app.security_signoff.SIGNOFFS`" is a process rule
  today, not yet enforced by a CODEOWNERS/repository-ownership setting.
