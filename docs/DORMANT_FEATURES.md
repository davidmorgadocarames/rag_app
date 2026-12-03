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
