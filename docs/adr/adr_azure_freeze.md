# ADR — Azure frozen, local-only from here on (DEC-091)

- **Status:** Accepted (2026-12-09)
- **Context:** Phase 15, block `AZ-freeze`. 112 blocks (≈ 324 h) remained in the plan at the
  time of this decision; only 12 of them (≈ 36 h) actually needed a live Azure subscription.
  Azure's fixed cost runs whether or not anyone uses the app (`secrag-ollama`/`secrag-backend`/
  `secrag-frontend` scale to zero, but the managed Postgres Flexible Server does not — roughly
  14.5 $/month plus disk) against an 86 $ student credit. Keeping three fully-parity targets
  (Azure Container Apps, Docker, Kubernetes) alive and tested for the rest of the project taxes
  nearly every later block with an Azure-specific sub-task it will mostly never be demoed with.
  Full analysis: `status/proposals/2026-12-05_azure-congelado-revision-en-cascada.md` (option
  P1, amended by the user's A1 on 2026-12-05 16:55).

## Decision

- **Azure is frozen, not decommissioned.** The exact code and infrastructure that ran on Azure
  through phase 14 (`main`@`7f43460`) is preserved at the immutable tag `azure-final` and a
  read-only branch `azure`, both created from that commit. Nothing on Azure is deleted by this
  block; **credentials are not revoked** — a later block (`AZ-cycle`) adds the teardown/
  recreate scripts, so the demo can be brought back on demand (an interview, a cost-budget
  decision) without starting from scratch.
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
  files, now dormant by default.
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
  `docs/DEPLOYMENT_TARGETS.md`'s settings matrix — see "Decision" above for why.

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
  video`) replaces a live walkthrough for the portfolio/interviews until then.
- `docs/DEFINITION_OF_DONE.md`'s `gate --final` (zero dormant features, DEC-076) is unaffected:
  the CD gate itself is not a `FeatureEntry` and was never subject to that check; it is ordinary
  CI/CD configuration, dormant by a repo variable the same way other infra toggles already are.

## Follow-ups

- `AZ-cycle` (teardown/recreate scripts + drill), `AZ-video` (recorded demo), later `AZ-delete`
  (final encrypted backup, restore locally, delete the costly resources, keep identities) —
  all `depends_on`/soft-depend on this block, per `PARALLEL_PLAN.md`.
- `END-promo` picks up the amended description ("merge `AZ-freeze` + `private-names-py` to
  `main`") in place of the dropped `END-keyless`/original `END-promo` text.
