# Contributing

Thanks for your interest in this project. It is a solo-maintained, self-hosted security/RAG
application; the process below is the same one the maintainer follows, so a contribution gets
the same checks a maintainer's own change would.

## Before you open a pull request

1. **Open an issue first** for anything bigger than a typo or a one-line fix, using the Bug
   report or Feature request template under "New issue". It saves you writing a PR that the
   design direction would reject.
2. **Fork the repository** and branch from `main`.
3. Read `README.md` "Quickstart" to get the stack running locally, and the relevant doc under
   `docs/` for the area you are changing (`docs/BACKEND_SCHEMA.md`, `docs/APP_FLOW.md`,
   `docs/security/THREAT_MODEL.md`, `docs/adr/` for design decisions already made).

## While you work

- **Tests that fail on the old code.** A change without a test that would have caught the bug
  (or missed the feature) does not get merged. `scripts/gate.sh` (fast mode; see
  `scripts/gate.sh --help`) is the same check CI runs.
- **Migrations are expand-only** (`backend/migrations/`): a migration that narrows, drops or
  renames a column in a way the *previous* image can no longer read needs an explicit
  `# contract: DEC-xxx` comment justifying the break — the static migration guard fails the
  build otherwise. Ask in your issue first if you think you need one.
- **Adding or removing a backend route.** Once the route-parity check is present in the tree
  (`backend/tests/security/test_bff_parity.py` with its committed route list
  `frontend/lib/backend_routes.json`), any change to the backend route set must regenerate
  that list:
  `SECRAG_REGENERATE_BACKEND_ROUTES=1 pytest backend/tests/security/test_bff_parity.py -k matches_the_live_app`
  — commit the regenerated file together with the route change.
- **No secrets, ever, in a commit** — not in code, not in a test fixture, not in a comment,
  not even a "clearly fake" one that happens to match a real secret's shape. `gitleaks` scans
  every push and every pull request; a planted secret-shaped string must be built at runtime
  (e.g. string concatenation of harmless pieces), never written as a literal.
- Keep documentation (README, ADRs, `docs/`) in English and keep it truthful — if you are
  documenting a design, also say what it does *not* yet handle.

## Opening the pull request

- Fill in the pull request template; link the issue it closes.
- A **fork pull request never gets repository secrets** (`pull_request`, not
  `pull_request_target`, in every workflow) — your CI run will still run the full test suite
  against your code with a read-only token.
- A first-time contributor's workflow runs may need a maintainer's manual approval before
  Actions executes them (a GitHub anti-abuse setting, not something this repository's workflows
  control) — this is normal, not a sign something is wrong with your PR.

## Review

- Every pull request is reviewed and approved by a code owner before it is merged; files under
  a zone listed in `.github/CODEOWNERS` (migrations, deploy manifests, CI/CD workflows,
  backup/erasure/purger/retention/e-mail code, database roles, the audit-exceptions and
  gitleaks allow-lists) are owned explicitly — see that file for the up-to-date list of zones.
- The required CI status checks must be green before anything reaches `main`; `main` cannot
  be force-pushed or deleted.
- Pull requests are merged by squash or rebase, so a pull request adds no merge commit of its
  own. (`main` does contain merge commits: the maintainer's releases fast-forward `main` to
  the integration branch, which is merged with merge commits.)

## Reporting a security issue

Do **not** open a public issue for a vulnerability. See `SECURITY.md`.
