# SecRAG — Field-level access rules

> ASVS 5.0 V8.1.2 ("authorization documentation defines rules for field-level access
> restrictions, both read and write, based on consumer permissions"). Block
> `asvs-data-docs` (DEC-156, phase 15, T15.24.10). Closes `docs/security/
> ASVS_L2_MATRIX.md` row V8.1.2 (previously `not met`): mass-assignment defence already
> existed (`StrictModel`, `extra="forbid"`, T15.1.3) and a single spot-check already
> covered `role` (`backend/tests/security/test_admin_cli.py::test_no_api_route_ever_sets_
> role`, scoped to `rag_app.api.schemas` only); this document is the field-level policy
> that check implemented but never wrote down, generalised to every request-schema module
> and every protected field named below.
>
> **Generated check:** `backend/tests/security/test_field_access.py` finds every class
> definition in `backend/src/rag_app/**/*.py` whose bases include `StrictModel` (an AST
> scan, not a hand-maintained module list — new request-schema modules are picked up
> automatically) and asserts none of them declares a field from §1's protected list. A
> self-test (`test_the_protected_field_check_has_teeth`) proves the check actually fails
> on a planted offending field before trusting it to pass on the real schemas.

## 1. Protected fields: never client-writable

These fields exist in the schema (see `docs/security/DATA_CLASSIFICATION.md` §2 for their
table/column and protection level) but **no request body anywhere in the API may declare
them** — a client can never set, or attempt to set, any of these through any route, no
matter which endpoint. The server is the only writer.

| Field | Column(s) | Who writes it today | Why it must never be client-writable |
|---|---|---|---|
| `role` | `users.role` | The offline admin-bootstrap CLI only (`rag_app.admin`, `backend/src/rag_app/db/models.py:84-87`). | Privilege escalation: a self-granted `admin` role bypasses every other authorization control in the app (V8.6). |
| `department`, `department_id` | *(planned, block `21-B`/`21-B-invite-dept`, not yet merged)* | Will be admin-only, same reasoning as `role`. | Authorization scoping by department must be exactly as server-controlled as `role` — a client that could pick its own department could read/act on another department's data. Listed here now so the drift test already protects the column the day it lands (soft dependency on `21-B`, `PARALLEL_PLAN.md`). |
| `deleted_at` | `users.deleted_at` | The GDPR erasure request path only (`rag_app.erasure`). | Setting this is "delete my account" with none of the erasure workflow's auditing/confirmation; clearing it ("undelete") would resurrect an account the owner asked to be forgotten. |
| `mfa_verified_at` | `sessions.mfa_verified_at` | The MFA step-up verification route only (`rag_app.mfa`). | This is literally "I have passed my second factor" — a client-writable copy of this field defeats MFA entirely (the exact field `test_ownership_mass_assignment.py`'s mass-assignment suite already probes for on every schema, T15.1.3). |
| `enabled` (on `user_mfa`) | `user_mfa.enabled` | `POST /account/mfa/confirm` only, after a real TOTP code is verified (`backend/src/rag_app/api/admin.py:1485-1560` enrol/confirm/re-enrol flow). | A client-writable `enabled` flips MFA on/off (or silently reports it on) without ever proving possession of the factor. |

Read access to these fields is likewise restricted: `role` is never returned by any
response model (`UserOut` in `backend/src/rag_app/api/schemas.py:116-126` deliberately
omits it — see that class's own comment); `deleted_at`/`mfa_verified_at`/`enabled` are
internal state the API surfaces only through a derived boolean where relevant
(`UserOut.mfa_enabled`), never the raw column.

## 2. How the rule is enforced

1. **Mass assignment (existing, T15.1.3).** Every request body extends `StrictModel`
   (`backend/src/rag_app/api/schemas.py:12-19`), which sets `extra="forbid"` — an
   **unexpected** field of any name is rejected with 422 regardless of this document.
   `backend/tests/security/test_ownership_mass_assignment.py` generates one test per
   `StrictModel` subclass in `rag_app.api.schemas` for a representative set of dangerous
   extra fields.
2. **Field-level policy (this document + V8.1.2's new check).** Mass assignment alone does
   not prove a field is *never legitimately declared* by some OTHER request model the
   mass-assignment suite does not walk (it is scoped to one module, per its own
   docstring). `backend/tests/security/test_field_access.py` closes that gap across
   **every** module in `backend/src/rag_app` that defines a `StrictModel` subclass today
   (`rag_app.api.schemas`, `rag_app.api.admin_requests`, `rag_app.api.admin_switches`,
   `rag_app.api.features.doc_bucket` — found by the AST scan, not hand-listed) by
   asserting none of §1's protected names is a **declared** field (`model.model_fields`)
   of any of them.
3. **Response models never echo these fields raw** (manual review, §1's "read access"
   paragraph) — not generated-test-enforced in this block; tracked as a documented
   boundary, not a gap this block's `gate: fast` scope fixes (would need a response-model
   sweep with its own false-positive risk, e.g. `AuditEvent.actor_role` legitimately
   surfaces a role for the admin audit panel — a different consumer/permission context
   than "can a client set this").

## 3. Scope boundary

This policy covers **request bodies** (what a client can set). It does not cover query
parameters or path parameters — SecRAG has none that name a privileged attribute (checked:
no route takes `role`, `department`, `enabled`, `deleted_at` or `mfa_verified_at` as a
query/path param; `backend/tests/security/test_route_walker.py` already walks every route's
parameter list for the unrelated BOLA/ownership concern and would need a companion probe if
that ever changed — out of this block's scope).

## 4. Cross-references

- `docs/security/DATA_CLASSIFICATION.md` — protection level of every column named above.
- `docs/security/ASVS_L2_MATRIX.md` row V8.6 — the existing, broader "role is never
  client-settable" control this document documents at field level.
- `backend/tests/security/test_admin_cli.py::test_no_api_route_ever_sets_role` — the
  single-field, single-module check this document's generated test generalises.
