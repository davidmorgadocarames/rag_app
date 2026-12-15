"""``private-names`` gate step: no public, tracked Markdown file names a private planning
file (DEBT-026).

``PHASE_PLANNING.md``, ``PHASE_STATUS.md``, ``PHASE_TASKS.md``, ``DEBT_REGISTER.md``,
``HANDOFF.md``, ``ORCHESTRATION.md``, ``RUNBOOK_AZURE.md`` and ``ROADMAP.md`` are private
(git-excluded; ORCHESTRATION.md §1) — some live only on the orchestrator's machine. A public
doc that names one (even just "see PHASE_STATUS" or a path like ``status/phase-11a.md``) tells
a reader private planning material exists and roughly what it is about, for no benefit: the
*reasoning* behind a decision belongs in public docs, reworded in public terms; the private
file's name never needs to appear there (11b's ADR named eight of these before DEBT-026 fixed
it — this step is the regression test for that).

    python -m rag_app.devtools.private_names [--root REPO] [FILE ...]

Matches the bare identifiers as whole words (case-sensitive: these are all-caps tokens, not
ordinary prose) plus the path-shaped names that are not safe as bare words on their own
(``ROADMAP.md`` — "our roadmap" is unremarkable prose; the literal filename is not — and any
``status/phase-...``/``status/blocks/...``/``status/proposals/...``/``status/sessions/...``
path: the whole ``status/`` tree is the same private, git-excluded planning folder, only
``status/phase-`` was ever matched until now — DA-22-attack-inventory-2 found a doc heading
that named ``status/blocks/21-0.md`` and the gate did not catch it). Exit code: 0 no hit, 1 at
least one.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

# Private, git-excluded planning files (ORCHESTRATION.md §1) a public doc must never name.
_BARE_NAMES = (
    "DEBT_REGISTER",
    "PHASE_STATUS",
    "PHASE_PLANNING",
    "PHASE_TASKS",
    "HANDOFF",
    "ORCHESTRATION",
    "RUNBOOK_AZURE",
)
_PATTERNS = [re.compile(rf"\b{name}\b") for name in _BARE_NAMES] + [
    re.compile(r"\bROADMAP\.md\b"),
    # DA-22-attack-inventory-2: widened from the single `status/phase-` shape to the whole
    # private `status/` tree's known subfolders (status/ itself is a symlink into the private
    # rag_ia folder in every real checkout -- ORCHESTRATION.md §1). Does NOT match plain
    # English uses of "status/" as shorthand ("status/cancel flag", "status/progress/
    # attempts") -- those have no `phase-`/`blocks/`/`proposals/`/`sessions/` after the slash.
    re.compile(r"\bstatus/(phase-|blocks/|proposals/|sessions/)"),
]

# Pre-existing citations of a per-block report ("see status/blocks/X.md for the numbers") in
# already-shipped ADRs predate the status/blocks|proposals|sessions widening above and are a
# different, much lower-risk thing than the leak DA-22-attack-inventory-2 found: that was a
# document HEADING naming a private path with no surrounding context, telling a reader
# unfamiliar with the project that this private material exists; these are evidentiary
# footnotes a reader already reading an ADR's reasoning understands as "the detailed working
# notes live elsewhere" (the convention itself is not secret -- the ADRs already say so).
# Rewriting ~38 lines across 10 ADRs to drop the literal paths is real work, out of this tiny
# fix's scope (tracked as a follow-up debt row in the tiny-fix-2 report) -- grandfathered here
# by EXACT file + line text, not by file, so editing one of these lines, or any new occurrence
# anywhere else (including a new line added to one of these same files), is still caught.
_GRANDFATHERED: frozenset[tuple[str, str]] = frozenset(
    [
        (
            "docs/TRD.md",
            "golden-set failure, `status/proposals/es-judge-measure_2026-12-08.md` section 5): a",
        ),
        (
            "docs/adr/adr_azure_freeze.md",
            "Full analysis: "
            "`status/proposals/2026-12-05_azure-congelado-revision-en-cascada.md` (option",
        ),
        (
            "docs/adr/adr_azure_freeze.md",
            "`status/blocks/AZ-freeze-fix.md` for a dedicated later block or the next phase close.",
        ),
        (
            "docs/adr/adr_data_export.md",
            "- **Related:** "
            "`status/proposals/2026-12-05_partes-sin-definir-fase22-revision-en-cascada.md`",
        ),
        (
            "docs/adr/adr_phase11_stability.md",
            "**Scope.** `answer-followup-fix`'s own "
            "measurement (status/blocks/answer-followup-fix.md,",
        ),
        (
            "docs/adr/adr_phase11_stability.md",
            "**Scope.** DEC-099 (= package P1', "
            "`status/proposals/2026-12-09_debt-090-ruta-revision-en-cascada.md`",
        ),
        (
            "docs/adr/adr_phase11_stability.md",
            "Ronda 2 + Gemini's reply "
            "`status/proposals/contestacion_gemini_debt090_busqueda.md`): measure, in",
        ),
        (
            "docs/adr/adr_phase11_stability.md",
            "`status/blocks/fusion-pool_revision-usuario.md`): "
            "(1) hierarchical heading prefixed to the text the",
        ),
        (
            "docs/adr/adr_phase11_stability.md",
            "`status/blocks/fusion-pool_revision-usuario.md`) "
            "— measured, not gating.** 1 of its 6 brand-new",
        ),
        (
            "docs/adr/adr_phase14_assistant.md",
            "check) — recorded for the orchestrator in "
            "`status/blocks/14-A2.md` rather than acted on here",
        ),
        (
            "docs/adr/adr_phase14_assistant.md",
            "orchestrator/user in `status/blocks/14-A2.md`, not applied here.",
        ),
        (
            "docs/adr/adr_phase14_assistant.md",
            "Ollama server already running WITHOUT the var — recorded in `status/blocks/",
        ),
        (
            "docs/adr/adr_phase14_assistant.md",
            "agent had no web-fetch tool this session, so per-1M-token prices in `status/blocks/",
        ),
        (
            "docs/adr/adr_phase14_assistant.md",
            "`TOKENS_OUT_PER_QUESTION`, `status/blocks/14.7-migration.md` "
            "§4's arithmetic), not measured",
        ),
        (
            "docs/adr/adr_phase14_assistant.md",
            "own `status/` tracks only `status/blocks/` in "
            "git, never `azure_prices.json`. A user running",
        ),
        (
            "docs/adr/adr_phase14_assistant.md",
            "`status/blocks/14.7-migration-live.md` for the "
            "quoted output. A second run with the gate lock",
        ),
        (
            "docs/adr/adr_phase14_assistant.md",
            "`status/proposals/2026-12-06_medicion-multipeticion-espanol.md` section 2) found that",
        ),
        (
            "docs/adr/adr_phase14_assistant.md",
            "**Measured.** `status/proposals/es-judge-measure_2026-12-08.md` "
            "section 5, from 9 real",
        ),
        (
            "docs/adr/adr_phase14_assistant.md",
            "`--full` run (see `status/blocks/answer-followup-fix.md`), "
            "not by a synthetic live test here.",
        ),
        (
            "docs/adr/adr_phase14_assistant.md",
            "**Principle (DEC-115, recon "
            "`status/blocks/guardrail-confirm.md`).** An important rule about",
        ),
        (
            "docs/adr/adr_phase14_assistant.md",
            "**Eval floors (re-measured, see "
            "`status/blocks/guardrail-fix-1.md` for the exact numbers).**",
        ),
        (
            "docs/adr/adr_phase14_assistant.md",
            "Three independent, small controls, confirmed-gap-driven "
            "(`status/blocks/guardrail-confirm.md`",
        ),
        ("docs/adr/adr_phase14_assistant.md", "(`status/blocks/guardrail-fix-2.md`)."),
        (
            "docs/adr/adr_phase15_answer_cache.md",
            "read-only audit of the result "
            "(`status/proposals/2026-12-05_auditoria-cache-A.md`) found one real",
        ),
        (
            "docs/adr/adr_phase15_exam_v2.md",
            "- **Related:** `status/proposals/2026-12-04_examen-e-iac-revision-en-cascada.md` (the",
        ),
        (
            "docs/adr/adr_phase15_exam_v2.md",
            "extends); `status/blocks/exam-quarantine.md` (the quarantine mechanism this block's",
        ),
        (
            "docs/adr/adr_phase15_exam_v2.md",
            "deterministic checks are deliberately excluded "
            "from); `status/blocks/F79-investigate.md`",
        ),
        (
            "docs/adr/adr_phase15_exam_v2.md",
            "Two follow-ups from the DA review of `exam-v2-gate` "
            "(`status/blocks/exam-v2-gate.md`), both",
        ),
        (
            "docs/adr/adr_phase15_requests_panel.md",
            "short lifetime; see this block's own "
            "`status/blocks/reqpanel-wire.md` \"Needs the user's",
        ),
        (
            "docs/adr/adr_phase15_security_advanced.md",
            "and `status/blocks/15-C.md`'s \"20-run loop ... "
            'on all three tests together" claim (DA-15-C-',
        ),
        (
            "docs/adr/adr_phase15_security_advanced.md",
            "not only in its `status/blocks/<block>.md` report. Summarised here from that report,",
        ),
        (
            "docs/adr/adr_phase15_security_advanced.md",
            "living-graph rule; see `status/blocks/15-G3.md` for the full list and reasoning.",
        ),
        (
            "docs/adr/adr_phase15_security_advanced.md",
            "living-graph rule; see `status/blocks/15-modular.md` for the full list.",
        ),
        (
            "docs/adr/adr_phase15_security_advanced.md",
            "`docs/THREAT_MODEL.md` — listed in "
            '`status/blocks/15-D.md`\'s "Deviations" section per F59',
        ),
        (
            "docs/adr/adr_phase15_security_advanced.md",
            "check-touches`) — listed in `status/blocks/15-H-alerts-fix.md` "
            "for the orchestrator to fold",
        ),
        (
            "docs/adr/adr_phase15_security_advanced.md",
            "touched outside `15-H-mfa`'s declared `touches` "
            "— listed in `status/blocks/15-H-mfa.md` for",
        ),
        (
            "docs/adr/adr_phase15_switches.md",
            'block\'s run) — see "Deviations" in '
            "`status/blocks/15-switches-be.md` for why this extra",
        ),
        ("docs/adr/adr_phase16_kubernetes.md", "`status/blocks/16-C2.md`."),
    ]
)


@dataclass(frozen=True)
class PrivateNameHit:
    source: Path
    line: int
    text: str

    def __str__(self) -> str:
        return f"{self.source}:{self.line}: {self.text.strip()}"


def check_file(path: Path, rel_path: str | None = None) -> list[PrivateNameHit]:
    """Every line of ``path`` that names a private planning file.

    ``rel_path`` (repo-root-relative, forward slashes, e.g. ``"docs/adr/x.md"``) is looked up
    against ``_GRANDFATHERED``; pass it for a repository-wide scan. Leave it ``None`` (the
    default, used by every test that builds its own ``tmp_path`` fixture) so a test file never
    accidentally matches a grandfathered entry by coincidence.
    """
    hits: list[PrivateNameHit] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if any(pattern.search(line) for pattern in _PATTERNS):
            if rel_path is not None and (rel_path, line.strip()) in _GRANDFATHERED:
                continue
            hits.append(PrivateNameHit(path, number, line))
    return hits


def tracked_markdown(root: Path) -> list[Path]:
    out = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--", "*.md"],
        check=True,
        capture_output=True,
    ).stdout.decode("utf-8")
    return [root / name for name in out.split("\0") if name and (root / name).is_file()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Public docs must never name a private planning file (DEBT-026)."
    )
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("files", nargs="*", type=Path, help="default: every tracked *.md")
    args = parser.parse_args(argv)

    files = args.files or tracked_markdown(args.root)
    hits: list[PrivateNameHit] = []
    for path in files:
        try:
            rel = path.resolve().relative_to(args.root.resolve()).as_posix()
        except ValueError:
            rel = path.as_posix()
        hits.extend(check_file(path, rel))
    print(f"private-names: {len(files)} Markdown files checked")
    for hit in hits:
        print(f"  NAMED {hit}", file=sys.stderr)
    return 1 if hits else 0


if __name__ == "__main__":
    raise SystemExit(main())
