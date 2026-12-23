# ADR — Azure frozen, local-only from here on (DEC-091)

- **Status:** Accepted (2026-12-09)
- **Context:** Phase 15, block `AZ-freeze`. 112 blocks (≈ 324 h) remained in the plan at the
  time of this decision; only 12 of them (≈ 36 h) actually needed a live Azure subscription.
  Azure's fixed cost runs whether or not anyone uses the app (`secrag-ollama`/`secrag-backend`/
  `secrag-frontend` scale to zero, but the managed Postgres Flexible Server does not — roughly
  14.5 $/month plus disk) against an 86 $ budget. Keeping three fully-parity targets
  (Azure Container Apps, Docker, Kubernetes) alive and tested for the rest of the project taxes
  nearly every later block with an Azure-specific sub-task it will mostly never be demoed with.
  Full analysis in the Azure-freeze cascade review (option
  P1, amended by the user's A1 on 2026-12-05 16:55).

## Decision

- **Azure is frozen, not decommissioned.** The exact code and infrastructure that ran on Azure
  through phase 14 (`main`@`7f43460`) is preserved at the immutable tag `azure-final` and a
  read-only branch `azure`, both created from that commit. Nothing on Azure is deleted by this
  block; **credentials are not revoked** — a later block (`AZ-cycle`) adds the teardown/
  recreate scripts, so the demo can be brought back on demand without starting from scratch.
- **CD no longer runs automatically.** `.github/workflows/cd.yml`'s `plan` job (every other job
  needs it, directly or through `needs.plan.outputs.*`) now requires the repository variable
  `AZURE_CD_ENABLED == 'true'`. The variable is **absent by default**, so a push to `main` (or
  a manual `workflow_dispatch`) triggers no Azure job at all — CI never needed Azure secrets to
  begin with, so this closes the one remaining automatic path to a live deploy without touching
  CI. The scripts the workflow calls (`scripts/cd/**`) are left in place on `next`/`main`
  (no `next`-side removal) rather than being moved wholesale to the `azure` branch: `AZ-cycle`
  (the very next block, which `depends_on: ["AZ-freeze"]`) still needs `scripts/azure/**`
  (`demo-mode.sh`, `db-tunnel.sh`, `key_recovery.*`) to build the teardown/recreate drill, and
  removing a working, tested CD pipeline from version control is a strictly harder-to-reverse
  change than gating it off — **least-destructive reading** of "the Azure deploy
  scripts/workflow live only on the `azure` branch": the *tag*/*branch* already preserve the
  full, working copy of everything (workflow + scripts) as of the freeze; `next` keeps the same
  files, now dormant by default. **Superseded by DEC-098 — see the addendum below: most of
  this code was removed from `next` in a follow-up block (`AZ-freeze-fix`, 2026-12-10) after
  all, once the "AZ-cycle needs it on next" reason above turned out to be wrong.**
- **X12 amended.** `docs/DEPLOYMENT_TARGETS.md`'s "Deployment targets" rule (DEC-073) is amended:
  Azure Container Apps stops being one of the actively maintained/parity-tested targets going
  forward. **Docker single server** and **Kubernetes (local only)** are the two targets kept
  genuinely maintained from this block on; Azure is kept as a frozen, re-creatable example
  (the parity *infrastructure* — the registry's `azure_only` flags, the settings matrix, the
  adapter-contract pattern — is left in place, since ripping it out would be a separate,
  larger, non-reversible change with no safety benefit; it simply stops being exercised live).
  This absorbs block `END-keyless` (dropped, DEC-091): there is no further need for a
  stranger-with-their-own-subscription keyless path once Azure itself is frozen rather than
  kept as a running example.
- **Honesty (R4 of the cascade):** the README no longer claims the current code is "live on
  Azure" — it names the exact commit/phase that was live, the freeze date, and the tag/branch
  where that state is preserved.

## What this block does NOT do

- Does not revoke any Azure credential (OIDC federated credential, the `secrag-smtp` Entra
  app secret, repository secrets) — A1 (user, 2026-12-05 16:55) chose "keep everything needed
  to redeploy on demand" over "delete and revoke". `AZ-cycle`/`AZ-delete` (separate, later
  blocks) handle the actual cost-cutting teardown, with their own `azw.sh` dry-run-first writes
  and per-write user OK.
- Does not touch any live Azure resource. The tag, the read-only branch and the repo variable
  are pure GitHub-side changes, performed by the orchestrator via `tools/ops/azw.sh` (never by
  this block directly — see its report's "GitHub writes for the orchestrator").
- Does not remove `scripts/cd/**`, `deploy/azure/jobs/*.yaml` or the Azure-specific rows of
  `docs/DEPLOYMENT_TARGETS.md`'s settings matrix — see "Decision" above for why. **Superseded
  by DEC-098 below (block `AZ-freeze-fix`, 2026-12-10): most of this code IS removed from
  `next` after all.**

## Self-reported boundary

**The freeze is enforced only by CI's own trigger, not by anything that stops a human running
`az` by hand or dispatching the workflow with a hand-crafted token that bypasses GitHub's own
`vars` resolution.** `AZURE_CD_ENABLED` absent makes the *automatic* and the *ordinary manual*
path (`workflow_dispatch` from the GitHub UI/CLI) both no-ops, which is the realistic threat
this ADR is about (an old, unmaintained pipeline silently deploying stale code to a frozen
target) — it is not a hard security boundary against someone with repository-admin rights and
direct `az` CLI access, who could always act on the subscription directly regardless of what
this repository's CI does. That boundary already existed before this block (Azure credentials
were never scoped any tighter) and is unchanged by it.

## Consequences

- Estimated saving: ≈ 40–55 h of the remaining plan (≈ 12–17 %), after subtracting the new
  blocks this decision itself adds (`AZ-freeze`, `AZ-cycle`, `AZ-video`) — see the cascade
  proposal's §4 "Complete packages" table for the full breakdown.
- No live demo until `AZ-cycle` + `AZ-video` recreate one on request; a recorded video (`AZ-
  video`) replaces a live walkthrough until then.
- `docs/DEFINITION_OF_DONE.md`'s `gate --final` (zero dormant features, DEC-076) is unaffected:
  the CD gate itself is not a `FeatureEntry` and was never subject to that check; it is ordinary
  CI/CD configuration, dormant by a repo variable the same way other infra toggles already are.
- **(DEC-098 addendum)** `scripts/cd/gate_status.sh`'s/`gate_publish.sh`'s role in
  `docs/DEFINITION_OF_DONE.md` ("Promotion evidence", "Gate status enforced by CD") changes in
  substance, not just location: with `cd.yml` gone, nothing automatically *refuses* a deploy
  without a `secrag/gate-full` status any more (there is no deploy pipeline left on `next`/
  `main` to do the refusing) — publishing/verifying the status is still done the same way, but
  it is now a convention the orchestrator checks by hand, not a CD-enforced gate, until a future
  Azure reactivation (`AZ-cycle`) restores an equivalent check.
- **(DEC-098 addendum)** the hourly `demo-guard.yml` cost safety net is gone, not merely frozen
  (see DA-AZ-freeze-1 above) — flagged under "Needs the user's decision".

## Addendum (DEC-098, block `AZ-freeze-fix`, 2026-12-10): literal removal

The DA review of `AZ-freeze` (DA-AZ-freeze-2) noted that the "gated, not removed" reading above
leaned on an inaccurate reason ("`AZ-cycle` needs `scripts/azure/**` on `next`") — `AZ-cycle`'s
own plan title puts its work **on the `azure` branch itself**, not on a `next`-based worktree,
so nothing on `next` ever needed these files for that reason. The user decided **B** (DEC-098,
2026-12-10 00:14): remove the Azure-only deploy code from `next` so a debugging/fix block on
`next` never carries it forward; `AZ-cycle` works from branch `azure`.

**Removed from `next`** (exist only on the frozen tag `azure-final` / branch `azure` now):
`.github/workflows/cd.yml` (every job serves the Azure Container Apps deploy only — confirmed
no local/Kubernetes target ever pulls the GHCR images it builds); `.github/workflows/
demo-guard.yml` (DA-AZ-freeze-1 resolved below); `scripts/cd/{plan,azure_jobs,resolve_image,
health_check,ci_status}.sh` (called only from `cd.yml`/`demo-mode.sh`, both gone);
`deploy/azure/jobs/*.yaml` (Azure Container Apps Job definitions, applied by hand per the
runbook, never executed by any local/CI process); `scripts/azure/{demo-mode,demo-guard}.sh`
(Azure Container Apps scaling only); `scripts/azure/db-tunnel.sh` (the Azure Flexible Server
tunnel — a local recovery run never needs it, README "Recovering from a changed master key");
`scripts/azure/exec_oneliner.py` (exists only because the Linux `az` cannot `exec` with a TTY).
Their structural tests went with them (`test_cd_pipeline.py`, `test_db_tunnel.py`,
`test_demo_mode.py`, `test_demo_guard.py`); the parts of `test_azure_diag.py` and
`test_key_recovery.py` that exercised `exec_oneliner.py`/`db-tunnel.sh` specifically were
trimmed, not the whole file.

**Kept on `next`** (a LOCAL target or CI still uses them — report format per the brief):

| File | Local/CI caller |
|---|---|
| `scripts/cd/gate_status.sh`, `scripts/cd/gate_publish.sh` | `scripts/gate.sh` itself calls `gate_publish.sh` after every real `--full` run, on ANY target — this is the general `secrag/gate-full` proof the DoD/promotion process relies on, not Azure-specific. Extracted test coverage: `backend/tests/test_gate_status.py` (new, split out of the deleted `test_cd_pipeline.py`); `test_gate_publish.py`/`test_gate_script.py` (untouched). |
| `scripts/azure/key_recovery.py`/`.sh`, `scripts/azure/diag_keys.py` | Explicitly dual-target per the README ("locally, against a throwaway copy of the database... or on Azure"); run directly with the local Python interpreter against the local dev DB. Tests: `test_key_recovery.py`, `test_azure_diag.py` (both kept, trimmed only of the removed `db-tunnel.sh`/`exec_oneliner.py` call sites). Security control: `THREAT_MODEL.md` REC-03. |
| `scripts/azure/exposed_files_check.sh` | Its own header: "used by the Azure smoke... and callable locally"; a generic HTTP probe for exposed repo/config files against any frontend URL. Test: `backend/tests/security/test_exposed_files.py` (REC-09, untouched). |
| `scripts/azure/sql/diag_counts.sql` | Its own header documents both uses: `Local: psql -X -At -f scripts/azure/sql/diag_counts.sql (against a throwaway copy)`. |

**Deferred, NOT removed this block** (out of safe scope — cascades into files `AZ-freeze-fix`'s
`touches` never named): `scripts/azure/openai_live_check.sh` is Azure-OpenAI-only live
cost-comparison tooling with no local/CI caller, but removing it would also require editing
`backend/src/rag_app/eval/azure_side_by_side.py` and `backend/src/rag_app/config.py`
(`effective_bound`), neither of which this block touches, plus retiring a ~3000-line ADR
narrative (`adr_phase14_assistant.md`). Recorded as a deviation in
the AZ-freeze-fix block review for a dedicated later block or the next phase close.

**Resolved by a later cleanup block:** `openai_live_check.sh`, `eval/azure_side_by_side.py`,
the `AzureOpenAIChat` provider in `llm.py`, every `azure_openai_*` setting including
`effective_bound`, and `backup_blob.py` (Blob-mode backup/restore, `--blob` on
`scripts/db/backup.sh`) were all removed from `next` together — this is the final Azure OpenAI
and Blob-storage code on `next`; `scripts/azure/key_recovery.py`/`.sh`, `diag_keys.py`,
`exposed_files_check.sh` and `sql/diag_counts.sql` are unrelated to this cascade and were
left as-is (kept dual-target per the table above). `scripts/db/backup-pull.sh` is also
unrelated and left as-is, but it is Azure-only (pulls dumps down from Blob storage via `az`),
kept while the Azure resources it reads from still exist.

**DA-AZ-freeze-1 resolved:** `.github/workflows/demo-guard.yml` logs into Azure (OIDC) and
scales Container Apps down on an hourly `schedule` — confirmed Azure-only, no gating, no local
caller. Removed per the instruction above, from `next` only. **Operational consequence,
correctly scoped (DA-AZ-freeze-fix-1):** GitHub only ever runs a `schedule` trigger from the
repository's *default* branch's own copy of the workflow file (the workflow's own header
comment said so). The default branch is `main`, and `main` is unaffected by this removal — it
still has `demo-guard.yml` and keeps firing the hourly scale-down exactly as before. The loss of
the safety net is **not current**: it only happens the moment `next` (with this file removed)
is promoted to `main`, at which point the schedule stops repo-wide. **`AZ-cycle` must restore an
equivalent scale-down safety net (from the private tools / `azure` branch) before any promotion
of `next` to `main` or any Azure wake-up** — whichever comes first. See the block's "Needs the
user's decision" for the options (the DEC row is retargeted at promotion time, not "now").

**DA-AZ-freeze-3 resolved (read-only check, 2026-12-10):** `gh api .../rulesets/29158860`
(`azure-frozen-readonly`) confirms `target: "branch"`, `conditions.ref_name.include:
["refs/heads/azure"]` — it protects the **branch** `azure` only. There is no ruleset (and no
tag-protection rule) covering the tag `azure-final`: it remains force-movable/deletable by the
repository owner. "Immutable" in this ADR's "Decision" bullet above is **enforced for the
branch, a convention only for the tag**.

## Addendum (T15.12.2, block `15-OSS-ci`, 2026-12-13): workflow hardening's scope boundary

T15.12.2's row text ("fork-PR secret isolation ... `environment: azure-prod` in `cd.yml` ...")
predates this ADR's own removal of `cd.yml` from `next` (above). By the time this block ran,
`.github/workflows/` on `next` held only `ci.yml` — `cd.yml` and `demo-guard.yml` were already
gone. Consequently:

- The GitHub **Environment** `azure-prod` (an approval gate on the Azure deploy job, T15.12.1's
  own scope, a different block) and `cd.yml`'s fork-PR/head-repository checks were **never
  implemented on `next`** — there is no Azure deploy job left on `next` to gate. Both still exist
  on the frozen `azure` branch (`azure-final` tag), unchanged, and apply there if/when `AZ-cycle`
  ever reactivates Azure CD from that branch.
- This block's actual hardening — workflow-level `permissions: contents: read`, every `uses:`
  pinned to a commit SHA, `persist-credentials: false` on every checkout, actionlint + zizmor
  clean (or inline-justified) — was applied to **`ci.yml` only**, the one workflow that still
  exists on `next`. The fork-PR secret-isolation proof reduces to: `ci.yml` only reacts to
  `pull_request` (never `pull_request_target`) and references no secret besides the
  auto-injected `GITHUB_TOKEN`, which the workflow-level `permissions:` already scopes to
  `contents: read` — so a fork PR run has nothing to leak, with no `head_repository` check
  needed (that check exists specifically to guard a `pull_request_target` job, which `ci.yml`
  never uses).
- DEBT-045 (the original expression-injection finding) lived entirely in `demo-guard.yml`, which
  is gone from `next`; `ci.yml` was independently checked and had no instance of the same
  pattern (an untrusted `github.event.*`/`github.head_ref`/`inputs.*`/`steps.*.outputs.*`
  context interpolated directly inside a `run:` script) — see
  `backend/tests/test_ci_workflow_hardening.py`'s generalised guard test. DEBT-045 itself closes
  once this is recorded (the file it described no longer exists on `next` or `main`).

**CI-on-`azure`-branch conclusion (verified, no `ci.yml` change needed):** `ci.yml` triggers on
`push: branches: ["**"]`, which includes `azure`, but the `azure-frozen-readonly` ruleset
(above) makes the branch read-only — it was pushed to exactly once (branch creation at
`7f43460`) and never again. A GitHub Actions workflow run always resolves its own workflow
definition AND every file it reads from the pushed commit's own tree, never from `next`/`main`
retroactively — so nothing this or any later block changes on `next` can affect that one
already-completed `azure` CI run. No `ci.yml` edit is needed for this.

**Pre-push hook fix (DEBT-079):** the literal removal above was blocked once by the pre-push
hook itself — publishing the `azure` branch (pointing at the already-pushed, already-gated
commit `7f43460`) re-ran today's gate against yesterday's code, which legitimately failed
checks `7f43460` was never written to satisfy. `.githooks/pre-push` now skips the gate (and the
`--k8s` requirement) for any SHA that is itself, or is an ancestor of, a ref already known under
`refs/remotes/*` — see the hook's own comments and `backend/tests/test_prepush_remote_skip.py`.
Also covered in this pass: DEBT-079(1), a `blk/*` branch unaffected by `origin/next` gaining an
unrelated k8s change *after* the branch point (`test_k8s_prepush_scope.py`, proves the
merge-base is sound by construction); DEBT-079(2), the pre-existing "first ref wins" dedupe when
one SHA is pushed to two refs in one invocation — documented and pinned with a regression test,
not changed (low severity, rare).

## Follow-ups

- `AZ-cycle` (teardown/recreate scripts + drill), `AZ-video` (recorded demo), later `AZ-delete`
  (final encrypted backup, restore locally, delete the costly resources, keep identities) —
  all `depends_on`/soft-depend on this block, per the project plan's dependency graph.
- `END-promo` picks up the amended description ("merge `AZ-freeze` + `private-names-py` to
  `main`") in place of the dropped `END-keyless`/original `END-promo` text.
