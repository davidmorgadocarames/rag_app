# Azure runbook — pointer (DEC-091/DEC-098, Azure frozen 2026-12-09)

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
  either out reproduces `.github/workflows/cd.yml`, `scripts/cd/**`, `deploy/azure/**` and the
  Azure-only half of `scripts/azure/**` exactly as they ran in production.
- **`next`/`main` no longer have this code at all (DEC-098, 2026-12-10).** Earlier (DEC-091)
  the plan was to keep it, gated off by a repository variable (`AZURE_CD_ENABLED`); it was
  removed instead, so a debugging/fix branch off `next` never carries Azure-only code forward.
  There is no `.github/workflows/cd.yml` and no `AZURE_CD_ENABLED` toggle on `next`/`main` any
  more — a push there can never trigger an Azure deploy, by construction.
- **How to turn the deployment back on, or tear it down** — the owner's private runbook (not
  committed here), kept in step with whatever `AZ-cycle`/`AZ-video`/`AZ-delete` land on the
  `azure` branch (teardown/recreate scripts, final-backup/restore drill). That work happens
  directly on the `azure` branch (it already has the full pipeline); nothing on `next` needs
  touching for it.
- **A one-off manual dry run** now means checking out the `azure` branch itself and dispatching
  its own `cd.yml` there (still gated by `AZURE_CD_ENABLED == 'true'`, unset by default) — not
  a toggle on `next`/`main`.

Nothing on Azure is deleted by the freeze — credentials are kept so the demo can be
re-created on request; see `docs/adr/adr_azure_freeze.md` for the full decision and its
boundaries.
