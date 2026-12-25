## What this changes

<!-- One or two sentences: what behaviour changes and why. -->

## Linked issue

Closes #

## How it was tested

<!-- Name the new/updated test(s) and confirm they fail on the old code. -->

- [ ] Added or updated a test that fails without this change.
- [ ] `scripts/gate.sh` (fast mode) passes locally.
- [ ] If this touches `backend/migrations/`: it is expand-only, or carries an explicit
      `# contract: DEC-xxx` comment justifying the break.

## Checklist

- [ ] No secret-shaped literal was added anywhere (code, test, fixture, comment) — not even a
      "fake" one that matches a real secret's shape.
- [ ] Docs updated if this changes behaviour a doc already describes (`README.md`, `docs/`,
      an ADR).
- [ ] This PR does not touch a `.github/CODEOWNERS` zone without being ready for that
      zone's required review, or it does and that is expected.

## Anything the reviewer should know

<!-- Trade-offs, things deliberately left out, follow-up work. -->
