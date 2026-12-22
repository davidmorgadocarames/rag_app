# Security policy

## Supported versions

This is a self-hosted application; there is a single maintained line (the `main` branch and
its tagged phase releases). There is no older release line receiving separate security
fixes — update to the latest tag.

## Reporting a vulnerability

**Please do not open a public GitHub issue for a security vulnerability.**

Use GitHub's **private vulnerability reporting** instead: on this repository, go to the
**Security** tab → **Report a vulnerability** (or
`https://github.com/<owner>/<repo>/security/advisories/new`). This opens a private draft
security advisory visible only to the maintainer and to you, with its own discussion thread,
until a fix is ready and the advisory is published.

Private vulnerability reporting is enabled on this repository (see
`scripts/github/apply_governance.sh`); if for some reason it ever shows as unavailable, email
the maintainer directly — see the GitHub profile link on the commit history — rather than
filing a public issue.

When reporting, please include:

- The affected version/commit.
- Steps to reproduce (a minimal request/payload is ideal).
- The impact you believe it has (what an attacker gains, what data/control it exposes).
- Whether you have already tried the fix, if you have one in mind.

## What to expect

- An acknowledgement within a reasonable time given this is a solo-maintained project (there
  is no SLA commitment, but silence beyond a couple of weeks is itself worth a follow-up
  message on the same advisory thread).
- The maintainer will work the fix on a private branch tied to the advisory, so the fix does
  not go out as a public commit before a patched release is available.
- Credit in the published advisory, unless you ask to stay anonymous.

## Scope

This project already runs its own continuous security program, documented under
`docs/security/` (`THREAT_MODEL.md`, `ASVS_L2_MATRIX.md`, `SECURITY_REVIEW.md`,
`ATTACK_INVENTORY.md`, `WSTG_CHECKLIST.md`) and in the "Security" sections of `README.md`.
A report that duplicates a gap already tracked there (check `DEBT_REGISTER.md`-style entries
referenced from those docs, where public) is still welcome — confirming real-world
exploitability of a known gap is useful — but will likely be triaged faster if you link the
existing doc section.

Out of scope: findings that only apply to a deliberately insecure local developer/demo
configuration that the documentation already calls out as such (e.g. a seeded demo account's
published password in a local-only quickstart).
