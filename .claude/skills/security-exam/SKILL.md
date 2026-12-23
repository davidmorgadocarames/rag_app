---
name: security-exam
description: Runs the local attack-lab campaign against an allow-listed target, with the rules-of-engagement checks built in, and reports what ran.
---

# security-exam

Runs the project's local attack-lab campaign (`scripts/attack/campaign.sh`) against an
allow-listed target in one command, with the rules of engagement
(`docs/security/PENTEST_ROE.md`) enforced before anything starts.

**What this skill does today:** rules-of-engagement check, then the campaign script. It does
not yet chain a findings normaliser, automated triage, an option/counter-analysis step or a
red-team bypass review after the scan, because those pipeline stages are not built yet in this
repository — this skill is not extended with stub call-outs for stages that do not exist; it
is widened once they do.

## Steps

1. Ask the user for the target URL (and confirm the account running this session is allowed
   to attack it, per `docs/security/PENTEST_ROE.md` §2).
2. Run the rules-of-engagement guard first, always, before any tool: `bash
   .claude/skills/security-exam/guard.sh <target_url>` (add `--active` only when the
   requested run includes an active scanner, e.g. ZAP's active mode or sqlmap — this refuses
   an Azure-shaped target outright and any other target outside the allow-list). A non-zero
   exit stops here; report the refusal reason to the user verbatim and do not retry with a
   different target or wording.
3. Only if the guard passes, run the campaign: `scripts/attack/campaign.sh <target_url>`.
   Leave `DRY_RUN` at its default (prints every command, runs nothing) unless the user has
   explicitly asked for a live run; a live run additionally needs every tool's pinned image
   digest resolved (`security-lab/images.lock`), enforced by the wrappers themselves.
4. Report what ran (or what the dry run printed), where the per-run results directory is
   (`~/secrag-attack-results/<run>/` — never read or print its raw contents into chat; they
   are not committed to the repository), and that the manual triage/report steps that follow
   a real run are not yet part of this skill.

## Why the checks live here, not only in the wrappers

Each tool wrapper under `scripts/attack/` already enforces the rules of engagement
(`attack_roe_guard`, the kill-switch file, the pinned-image check). This skill's own guard
step is a second, earlier gate: it stops the exam before any lab account is even created, and
gives one place to point at when asked "how do you know this only ever touches what it is
allowed to touch".
