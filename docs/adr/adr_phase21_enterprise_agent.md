# ADR phase 21 — Enterprise agent (department roles, document ACL, mock HR/Jira/Slack MCP)

One shared file for the whole phase; each block appends its own `## <block> (<date>) —
<title>` section below, never edits another block's section.

## 21-B (2026-12-21) — Department roles + role administration (T21.1.1-T21.1.4)

**Branch:** `blk/21-B` (from `next` @ `2e99beb`).

### Decision — departments are data, not a third `role` value (DEC-154)

Accepted by the project owner as **DEC-154** (2026-12-21): the many-to-many departments
design below replaces the planned "extend the `role` CHECK", and the `tool:*` permission
names are deferred to the blocks that build those tools (21-D).

The task text that planned this block imagined a department as one more literal value of
`users.role` (`rag_app.authz`'s own module docstring, written in 12b, said as much). That
wording is superseded by two requirements settled afterwards: a user may belong to MORE
than one department at once (e.g. leadership + engineering), which a single-value column
cannot express; and department names/config must stay data-driven and domain-agnostic
(user instruction, 2026-12-21 — "the product may serve other kinds of information"), which
a fixed CHECK-constrained enum is the opposite of.

Migration `0024_departments` therefore adds `departments` (no CHECK on `code` — an admin
adding a new department is one row, never a schema change) and `user_departments`
(many-to-many). `users.role` is left untouched (still `user`/`admin`). The concrete seed
rows for this demo — `hr`, `engineering`, `software`, `leadership`, plus the placeholder
`demo` (`is_demo`) — are ordinary data, inserted once by the migration, never a hard-coded
enum anywhere in the code that reads them (`rag_app.db.models.Department`'s own docstring
has the full reasoning).

### Decision — four-eyes as a separate pending-request table

`department_grants_pending` (not nullable columns on `user_departments`) holds an open
request to grant a `requires_approval` department (`hr` in this demo, for its
salary/PII-sensitive documents). A row is consumed — turned into a real
`user_departments` membership — by a SECOND, different admin (`POST
/admin/users/{id}/departments/{dept}/approve`); the requesting admin cannot approve their
own request, and an admin can never assign/approve/remove their own department (403 on
self-targeting in all three mutating routes, so the target of a request can never approve
it either). Every change that grants or removes access revokes the target's sessions
(T15.2) and every change, including the department set at account creation, is audited
(T15.3) through the existing `record_admin_action` + `audit.EVENT_ROLE_CHANGE` (no new
event type added — the same semantic, a department is the Phase 21 analogue of a role for
access purposes). Both rows name the department: `admin_actions.target` is
`<user id>:<department code>`, `audit_events.target` is the department code only (the user
stays in `audit_events.user_id`, which erasure nulls — putting the id in `target` would
undo that).

Removing an account's **last** membership is refused (409, fail closed — T21.1.4 "no
account without a department"); the user's membership rows are locked so two concurrent
removals cannot together empty the set. Concurrent identical grants/requests lose on the
table's own unique key and get a 409; a second concurrent approval waits on the pending
row's lock and then gets 409 ("already approved"), never a 500.

`GET /admin/departments` (`admin:read`) and `GET /admin/users` (`admin:users`, it lists
every account's email) require the MFA step-up like every other `/admin/*` route; a unit
walker asserts no `/admin/*` route is declared without it. `GET /admin/users` is
paginated (`limit` ≤ 200, default 100, `offset`, newest first, with `total`) and loads a
page in a constant number of queries (count, users joined to their departments, pending
grants for that page).

### Decision — permission scaffolding for 21-C/21-D

`rag_app.authz.department_permission(code)` / `effective_permissions(role, departments)`
build a `docs:<code>` permission per department membership, generically (works for any
future department code, never a hard-coded list). The `is_demo` placeholder grants
nothing — no `docs:demo` — decided by the row's flag, not its code, so 21-C's ACL filter can
never match a document against the placeholder. Nothing in this block's own routes consumes it
yet — it exists so 21-C's SQL ACL filter and 21-D's tool allow-list have one place to read
a user's full permission set from, rather than each re-deriving `ROLE_PERMISSIONS ∪
departments` inline.

### Self-reported boundaries (written at design time, this block)

- **T21.1.4 is only enforced on the admin-created account path.** `POST /admin/users` now
  requires `department_id` and backfills every pre-existing account into the `demo`
  placeholder (migration data step). The invite-redemption path
  (`rag_app.invites`/`rag_app.api.auth`) and the future SSO path (block `21-sso`,
  T21.8.3) are **not yet wired** to assign a department — both are outside this block's
  touches (`backend/src/rag_app/api/auth.py`, `backend/src/rag_app/invites.py`). Until a
  follow-up block closes this, an invite-redeemed account is created with NO department
  row at all, which the rest of the code must treat the same as "demo" (no company
  documents, no enterprise tools) — this has not been verified end-to-end for that path.
- **`tool:hr:read` / `tool:jira:read\|write` / `tool:slack:read`** (named in the original
  task text for the permission map) were deliberately NOT added as literal permission
  strings here: no MCP tool or route exists yet to check them (blocks 21-D1/D2/D3), and a
  speculative name now risks disagreeing with whatever those blocks actually define. Only
  the generic `docs:<code>` template exists so far.
- **The offline `create_admin` CLI and the dev-only open signup** also create accounts
  with no department yet; they are owned by the follow-up block together with the invite
  path. Until then the last-department rule only protects accounts that have one.
- **The role × route matrix** automatically covers this block's two new GET
  routes (`/admin/departments`, `/admin/users`, both `matrix=True`, no path params) with
  no new test code, per its existing design — but does NOT grow by a
  literal new ROLE (there is none): department-gated behaviour will be proven by 21-C's
  own retrieval-leak suite instead, once it exists.

## Optional single sign-on (2026-12-23)

### Decision — off by default, dormant until a reviewed promotion launches it

The generic OIDC login described in `docs/SSO.md` ships with its routes unmounted on every
target: an unconfigured, or not-yet-launched, deployment is identical to one that never
heard of the feature. Turning it on is a two-step, independently reviewed change — flipping
its registration from dormant to launched, and an operator actually filling in an identity
provider's details — never a single flag an attacker (or a mistake) could flip alone.

### Decision — a link table, not a new column on the account table

A new sign-on-created account is matched back to the same local account on later logins by
a stable `(issuer, subject)` pair, kept in its own small table rather than as a new column
on the main account table. The account table is one of the most frequently touched tables
in this schema; keeping this feature's storage entirely additive to it, with its own table
instead, avoids adding contention to something nearly every other change already has to
reason about. The same table doubles as the guard against an email collision silently
taking over an existing local-password account: a login for an email that already has an
account, but no matching link row, is refused rather than adopted.

### Decision — no role ever comes from the identity provider

No code in this feature reads a role- or admin-shaped claim from an identity provider, at
any point. A brand-new account created through this path is always left at the database's
own default, ordinary access level; the only way an account ever becomes an administrator
remains the pre-existing offline bootstrap command, untouched by this work. At least one
such local administrator account, independent of any identity provider, is the documented
emergency access path once this feature is turned on — not a new mechanism, the existing
one, simply never to be left absent.

### Self-reported boundaries (written at design time, this block)

- **No explicit, defence-in-depth purge step yet for the identity-provider link table.**
  The department-membership tables in this phase each got both a cascading foreign key AND
  a separate, explicit purge-step entry as a second belt; this feature's link table only has
  the cascading key so far. The cascade alone already makes a stray row impossible — the gap
  is the extra belt, not correctness — and adding the explicit step was deliberately left
  for a follow-up to avoid colliding with other work landing in the account-erasure code at
  the same time.
- **The reverse-proxy layer needed one small, genuinely new fix.** Every other route in this
  application answers directly with a JSON body; this is the first one that answers with a
  redirect instead, and the proxy's own HTTP client was silently following that redirect
  itself (default behaviour of the library it uses) rather than handing it back to the
  browser. Fixed by telling it not to; verified against a throwaway local HTTP server before
  relying on it here, since nothing in this application had ever exercised that code path
  before.
- **No Kubernetes profile yet for the local test identity provider.** It ships as an
  on-demand, Docker-only compose service for now; a matching Kubernetes test profile is a
  reasonable, scoped follow-up, not a gap in the feature itself (the test provider is
  tooling, never a deployed target).
- **The claim-to-department admin screen has no dedicated page of its own yet** — it is
  reachable only through its own three admin endpoints, with no corresponding admin-panel UI
  built in this pass; an operator configures it directly against the API until a follow-up
  adds the screen.

### Review fix round (2026-12-23)

~~No explicit, defence-in-depth purge step yet for the identity-provider link table~~
**Fixed:** the link table now has its own explicit, leaf-first erasure step, same shape as
the department-membership tables' own.

~~No Kubernetes profile yet for the local test identity provider~~ **Still true, narrowed:**
an automated check now runs the full login flow against a real, disposable instance of the
test identity provider over the network (discovery, the code exchange and the token
signature, nothing mocked) through the Docker-only compose profile; the Kubernetes profile
itself remains a scoped follow-up, not a parity gap in the feature (see
`docs/DEPLOYMENT_TARGETS.md`'s own exception entry for this).

Also fixed in this review round, each with its own test: the state cookie set on login had
a path the browser's actual entry point could never satisfy, so every real callback would
have 400'd; an unverified email claimed by the identity provider was being trusted and
stored outright, and an account created this way could be taken over through the ordinary
forgotten-password flow (both now refused); the claim-to-department mapping was resolved
only once, at account creation, so a group removed at the identity provider never removed
the department again (now re-resolved on every login); the three claim-to-department admin
endpoints were reachable on the backend even before the feature is reviewed and turned on
(moved onto the feature's own not-yet-mounted router); the default local stack failed to
render at all without a value for the test identity provider's one throwaway setting (now
defaulted, since that setting only ever matters once the test provider is deliberately
started); and the allowed multi-factor claim values were widened to admit single-factor
signals that do not actually establish a second factor (narrowed back).

**Outstanding, by design:** with the "require identity-provider MFA" setting left off and
no multi-factor claim present, a session is issued relying on this application's own
authenticator-app step-up for anything that needs it — exactly the same reliance an
ordinary local login already has today (neither path enforces a one-time code at the login
step itself yet). A later piece of work that adds that enforcement everywhere needs to
cover this login path too, not just the local one — and **this feature stays dormant until
it does**: see "Decision — off by default, dormant until a reviewed promotion launches it"
above, the same mechanism that enforces it. The promotion review is where a reviewer checks
this dependency is satisfied before the routes are ever mounted on a real deployment; there
is no configuration path that mounts them without that review.

### Review fix round 2 (2026-12-23)

~~Outstanding, by design: … noted here as an explicit dependency~~ **Made explicit, not
just noted:** both `docs/SSO.md` and this ADR now state plainly that the feature stays
dormant until login-time multi-factor enforcement covers this login path, and name the
promotion-review mechanism that is the only way to turn it on as what checks it (see
above).

Also fixed in this round, each with its own test: the identity-provider's `email_verified`
claim was cast with a plain `bool(...)`, so a string value of `"false"` (some providers send
it as a string, not JSON `true`/`false`) was treated as verified — now only the literal
boolean `True` counts; a forgotten-password request for a single-sign-on-only account had no
test proving it is refused (the guard itself already existed) — added, alongside a local
account control that still gets its reset token; the new gate step tearing down its own
throwaway Dex container used a function-level `trap … RETURN`, the one shape this gate's own
convention forbids (shell-wide, would fire again on a later, unrelated function's return,
and never fires at all on the step's own timeout `SIGTERM`) — moved into a subshell with
`trap … EXIT`/`trap … TERM`, and its discovery check now asks Compose for the real published
port instead of assuming the default; a stray private cross-reference id was dropped from
`docs/BACKEND_SCHEMA.md`.

**Lows fixed:** a compose comment overstated what happens with the test identity provider's
throwaway secret left unset (it starts, with that literal placeholder value, not a loud
failure); the migration's own docstring still said the link table is only ever inserted into
(it is now also updated, to track department re-resolution); the department row this
feature re-resolves on every login could, if an admin had separately granted the exact same
department first, be adopted as the one row this feature itself owns and later removed by a
group change at the identity provider — the account-creation and re-resolution paths now
only ever adopt/touch a department row this feature itself first granted, never one that
predates its own link, with a test for the admin-granted-first case.

## 2026-12-24 — Hidden-text detector, document half

### Decision — document-level flag, not per-span

The detector scans a whole document (its raw Markdown/HTML, and its raw PDF before layout
information is discarded) and, on any hit, flags EVERY chunk of that document with the same
set of reason codes. Correlating one specific finding (a single PDF span, a single HTML tag)
to the specific downstream chunk it ends up in was deliberately not attempted: it would need
threading byte offsets through the Markdown converter and the chunker, for a benefit (a more
precise flag) that does not change what the control actually does — a flagged chunk is still
only ever treated as untrusted, exactly like any other chunk, with or without the flag. This
keeps the module self-contained and the ingestion change to one pass per document.

### Decision — a soft signal, visibility only

A hit never refuses ingestion, never deletes or rewrites the suspect content, and never
changes what the retrieval/generation pipeline does with a chunk's text (it was already
wrapped as untrusted data before this detector existed). The flag only adds visibility: one
additive line inside the model's own context block, a mark on the citation shown to the
user, and an audit-log entry recorded once a flagged citation is actually shown to someone —
not at ingestion time, so the admin's "incidents" view is a short, user-impact-scoped list
rather than every historical detector hit.

### Decision — PDF contrast as one unified check

"White text on a white page" and "text coloured to match a filled rectangle drawn behind it"
collapse into a single contrast check against the span's EFFECTIVE background (the topmost
filled rectangle overlapping its bounding box, or white when none exists), rather than two
separate rules — simpler, and it generalises to any solid-colour background, not just white.

### Self-reported boundaries (written at design time, this block)

- **No per-span location in the persisted flag.** As above: a chunk is flagged wholesale,
  never with a pointer to which exact span triggered it. An admin reviewing the incidents
  log sees the document and the reason code(s), never a page/line number.
- **Text/HTML and PDF traps only — no image/QR detection.** The planned image-attachment
  half of this detector (OCR-region contrast, QR decode) is out of this block's scope; it
  extends the same module, not a second one, once its own dependency (an OCR path for image
  attachments) is ready.
- **Deterministic code only, by design.** No vision model, no page-render comparison — a
  layout that LOOKS suspicious to a human eye but produces no detectable contrast/size/
  CropBox/OCG signature in the underlying PDF structure is not caught. This is a documented
  trade-off, not an oversight: a model-based check was explicitly ruled out for this
  control.
- **The report-only pass over the active corpus could not be run with real data in this
  worktree** — the corpus manifest and raw sources are fetched separately and were not
  present. The function and its CLI entry point are implemented and unit-tested against a
  synthetic manifest; running it for real numbers, and deciding whether the active corpus
  needs a full re-ingest, is left to whoever next has the corpus fetched locally.
- **The citation mark's exact visual match against the approved mockup has not been
  screenshot-verified end-to-end in this block** (no tool to open the mockup artifact was
  available in this session; the same content was found already committed as static HTML
  elsewhere in the repo and used as the reference instead). The behaviour/content matches
  that reference exactly; a visual comparison against a rendered screenshot is still
  outstanding.
