# Azure runbook — pointer (DEC-091, Azure frozen 2026-12-09)

This repository never commits the full Azure operational runbook — the real `az` commands,
resource names and recovery procedures live in the owner's private planning notes, not in
version control (several of the steps carry real resource identifiers and credentials-adjacent
detail that have no place in a public repo).

**Since the freeze (`docs/adr/adr_azure_freeze.md`), the procedures that matter to anyone
reading this repository are split like this:**

- **What is frozen and why, and how to read the current state** —
  [`docs/adr/adr_azure_freeze.md`](adr/adr_azure_freeze.md) and
  [`docs/DEPLOYMENT_TARGETS.md`](DEPLOYMENT_TARGETS.md).
- **The exact code and CI/CD pipeline that was deployed, as it stood through phase 14** — tag
  `azure-final` and the read-only branch `azure` (both cut from `main`@`7f43460`). Checking
  either out reproduces `.github/workflows/cd.yml`, `scripts/cd/**` and `deploy/azure/**`
  exactly as they ran in production.
- **How to turn the deployment back on, or tear it down** — the owner's private runbook (not
  committed here), kept in step with whatever `AZ-cycle`/`AZ-video`/`AZ-delete` land on the
  `azure` branch (teardown/recreate scripts, final-backup/restore drill). `AZURE_CD_ENABLED`
  must be set to `'true'` as a repository variable before CD will run automatically again —
  see [`.github/workflows/cd.yml`](../.github/workflows/cd.yml)'s header comment.
- **Re-enabling CD on `main`/`next` for a one-off manual dry run** — `workflow_dispatch` on
  `cd.yml` still needs `AZURE_CD_ENABLED == 'true'` first; without it the `plan` job (and
  everything downstream) is skipped, by design.

Nothing on Azure is deleted by the freeze — credentials are kept so the demo can be
re-created on request; see `docs/adr/adr_azure_freeze.md` for the full decision and its
boundaries.
