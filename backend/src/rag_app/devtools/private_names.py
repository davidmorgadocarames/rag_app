"""``private-names`` gate step: no public, tracked Markdown file names a private planning
file (DEBT-026), or uses CV/portfolio/academic wording that reveals this project was built as
a personal portfolio piece or a university assignment (T15.10.4, DEC-123).

``PHASE_PLANNING.md``, ``PHASE_STATUS.md``, ``PHASE_TASKS.md``, ``DEBT_REGISTER.md``,
``DEBT_SUMMARY.md``, ``HANDOFF.md``, ``ORCHESTRATION.md``, ``RUNBOOK_AZURE.md``,
``PARALLEL_PLAN.md``, ``ROADMAP_VIEW.md``, ``TASKS_STATUS.md``, ``COLA_DE_MERGES.md`` and
``ROADMAP.md`` are private (git-excluded; ORCHESTRATION.md §1 and the Concurrency C2
single-writer list) — some live only on the orchestrator's machine. A public doc that names one
(even just "see PHASE_STATUS" or a path like ``status/phase-11a.md``) tells a reader private
planning material exists and roughly what it is about, for no benefit: the *reasoning* behind a
decision belongs in public docs, reworded in public terms; the private file's name never needs
to appear there (11b's ADR named eight of these before DEBT-026 fixed it — this step is the
regression test for that; DA-gaps-docs-1 found ``PARALLEL_PLAN`` itself leaking in 4 public ADRs
because the checker had never been widened past the original eight).

    python -m rag_app.devtools.private_names [--root REPO] [--fail-on-added BASE_REF]
        [--verbose-ids] [FILE ...]

This step also reports (WARN-only, see ``rag_app.devtools.private_ids`` for the
patterns and false-positive guards) every tracked line that looks like a private planning id --
a DEC numeric id, a DEBT numeric id, a DA id, a T-row id (phase.minor.leaf, optionally lettered)
or an F-row id -- plus an internal block name when ``SECRAG_PRIVATE_IDS_FILE`` points at a local
denylist file outside the repo. An
id hit never changes this step's exit code (existing checks below still govern it). By default
the WARN-ID report is a per-label/per-top-level-directory count summary plus a total (thousands
of individual lines would otherwise bury a real NAMED/DENYLISTED/FAIL-ADDED hit); pass
``--verbose-ids`` to print every WARN-ID line instead. Pass
``--fail-on-added BASE_REF`` to additionally FAIL when a line ADDED since
``git merge-base HEAD BASE_REF`` matches one of those id shapes; default: not passed, so this
stays WARN-only until a later block turns it on. A base ref with no merge-base (e.g. an unknown
ref, or a shallow CI clone without ``fetch-depth: 0``) is reported as a one-line error and exit
code 2, never a traceback. Not wired into ``scripts/gate.sh`` yet -- flipping it on is a
follow-up once the existing tree has been swept. A companion ``.githooks/commit-msg`` warns
(never blocks) on the same shapes in a new commit message.

Matches the bare identifiers as whole words (case-sensitive: these are all-caps tokens, not
ordinary prose) plus the path-shaped names that are not safe as bare words on their own
(``ROADMAP.md`` — "our roadmap" is unremarkable prose; the literal filename is not — and any
``status/phase-...``/``status/blocks/...``/``status/proposals/...``/``status/sessions/...``
path: the whole ``status/`` tree is the same private, git-excluded planning folder, only
``status/phase-`` was ever matched until now — DA-22-attack-inventory-2 found a doc heading
that named ``status/blocks/21-0.md`` and the gate did not catch it). DEBT-105: this check runs
over every tracked Markdown file AND every tracked ``*.py``/``*.sh``/``*.ts``/``*.tsx``/
``*.yaml``/``*.yml``/``*.toml`` source file (comments and strings are public too) -- ~27
tracked source files were found naming a private planning file in a comment and reworded. The
source-file set was later widened again to the remaining tracked text types that can carry a
comment or a human-readable string: ``*.json``/``*.jsonl``/``*.txt``/``*.mjs``/``*.sql``/
``*.tmpl``/``*.css``/``*.ini``/``*.in``/``*.mako``/``*.pl``, every ``Dockerfile`` in the tree,
everything under ``.github/`` and the two root dotfiles (``.gitignore``, ``.gitleaksignore``)
whose own comments had leaked a private path -- reworded, not exempted, like any other hit. The
wording denylist (below) is a second, independent check folded into the same step, scanning the
same Markdown + source files. Both checks exempt this module's own file and the handful of its
own regression-test files that must literally name the denylisted words/private names to
define/exercise the lists (see ``_SOURCE_SELF_EXEMPT``). Exit code: 0 no hit, 1 at least one.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from rag_app.devtools import private_ids

# Private, git-excluded planning files (ORCHESTRATION.md §1 table + the Concurrency C2
# single-writer list) a public doc must never name. DA-gaps-docs-1: widened past the original
# eight to every file either list names (PARALLEL_PLAN/DEBT_SUMMARY/ROADMAP_VIEW were missing;
# TASKS_STATUS and COLA_DE_MERGES are the same class of private status/ artifact). ROADMAP and
# DOCUMENTATION were checked and left out: neither is a current private filename (ROADMAP.md was
# superseded by ROADMAP_VIEW.md; no DOCUMENTATION.md exists) and both are common English words
# that would false-positive on ordinary prose.
_BARE_NAMES = (
    "DEBT_REGISTER",
    "DEBT_SUMMARY",
    "PHASE_STATUS",
    "PHASE_PLANNING",
    "PHASE_TASKS",
    "HANDOFF",
    "ORCHESTRATION",
    "PARALLEL_PLAN",
    "ROADMAP_VIEW",
    "TASKS_STATUS",
    "COLA_DE_MERGES",
)
_PATTERNS = [re.compile(rf"\b{name}\b") for name in _BARE_NAMES] + [
    re.compile(r"\bROADMAP\.md\b"),
    # DA-privnames-source-1: `RUNBOOK_AZURE` is NOT a plain bare name like the others above --
    # `docs/RUNBOOK_AZURE.md` is a real, tracked, PUBLIC doc in this repo (unlike the private
    # root-level `RUNBOOK_AZURE.md`), so a bare `\bRUNBOOK_AZURE\b` match false-positives on
    # every legitimate reference to it. The negative lookbehind excludes only the exact public
    # path shape (`docs/RUNBOOK_AZURE`); a bare mention or any other path (e.g. the private
    # root-level file, or `foo/RUNBOOK_AZURE.md`) still matches.
    re.compile(r"(?<!docs/)\bRUNBOOK_AZURE\b"),
    # status/token_ledger.jsonl (the token reservation ledger) and the status/RELAY_* session
    # logs / status/RELAY_READY control file: snake_case/underscore-prefixed, not ordinary
    # prose, so no trailing \b needed after the leading boundary.
    re.compile(r"\btoken_ledger\b"),
    re.compile(r"\bRELAY_"),
    # DA-22-attack-inventory-2: widened from the single `status/phase-` shape to the whole
    # private `status/` tree's known subfolders (status/ itself is a symlink into the private
    # rag_ia folder in every real checkout -- ORCHESTRATION.md §1). Does NOT match plain
    # English uses of "status/" as shorthand ("status/cancel flag", "status/progress/
    # attempts") -- those have no `phase-`/`blocks/`/`proposals/`/`sessions/` after the slash.
    re.compile(r"\bstatus/(phase-|blocks/|proposals/|sessions/)"),
]

# Neutrality wording denylist (T15.10.4, DEC-123): a public doc read by a future employer must
# never reveal that this project was built as a personal portfolio/CV piece, a university
# assignment or for a job interview -- the repo speaks only of "the project" / "the cloud
# option" (DEC-103 wording). Case-insensitive whole-word matches (ordinary English prose, not
# all-caps tokens like `_BARE_NAMES` above). Each word was checked against real use in this
# repository before being added, and two candidates from the original brief were deliberately
# LEFT OUT because they have a real, current, non-revealing technical meaning here:
#   - "CV": used throughout as the product's own document type/feature name (curriculum-vitae
#     upload and generation, e.g. `17-cv-upload`, the MR-03/MR-04 attack-inventory rows) -- a
#     domain term, not a reveal that the author has a CV on this repo.
#   - "university": used throughout as a deployment-profile/customer type (the "university
#     install" target, the `uni-golden` eval set) -- a real planned feature, not a reveal of
#     where the author studied.
# "student" is also NOT a bare entry for the same reason (checked, not assumed): the PRD's
# "Target users" section legitimately lists "Students / juniors learning the OWASP Top 10" and
# the attack inventory legitimately describes a university install's own "personal records" --
# only the specific funding phrase ("student credit"/"student budget", revealing this project's
# funding) was denylisted, narrowly, so those two legitimate lines keep passing.
_DENYLIST_WORDS = (
    "portfolio",
    "coursework",
    "recruiter",
    "TFM",
    "TFG",
)
_DENYLIST_PATTERNS = [
    re.compile(rf"\b{re.escape(word)}\b", re.IGNORECASE) for word in _DENYLIST_WORDS
] + [
    # Catches interview/interviews/interviewer/interviewers; no legitimate use found in this
    # repo (no user-research or job-interview feature exists here).
    re.compile(r"\binterview", re.IGNORECASE),
    # Narrow phrase, not the bare word -- see the rationale above.
    re.compile(r"\bstudent[ -](credit|budget)\b", re.IGNORECASE),
]

# Source file extensions both the private-name check and the wording denylist scan
# (comments/docstrings/strings in source are just as public as a Markdown doc; DEBT-105
# extended the private-name check from Markdown-only to this same source-file set). Widened
# again to every remaining tracked text type that can carry a comment or human-readable string
# -- data/config/template files, every `Dockerfile`, `.github/**` and the two root dotfiles
# that had a live leak in their own comments (`.gitignore`, `.gitleaksignore`). Kept to text
# types only: a wide glob over a binary-ish tracked file (e.g. an archive) would read garbage.
_SOURCE_GLOBS = (
    "*.py",
    "*.sh",
    "*.ts",
    "*.tsx",
    "*.yaml",
    "*.yml",
    "*.toml",
    "*.json",
    "*.jsonl",
    "*.txt",
    "*.mjs",
    "*.sql",
    "*.tmpl",
    "*.css",
    "*.ini",
    "*.in",
    "*.mako",
    "*.pl",
    "*Dockerfile*",
    ".github/**",
    ".gitignore",
    ".gitleaksignore",
)

# This module's own file names every denylisted word/private name (to define the lists); its
# own regression-test files deliberately contain fixture lines that must match (to prove the
# positive case). All are excluded from the source scan for the same reason `_BARE_NAMES` is
# never scanned against this module itself: a checker is allowed to name the things it checks
# for. (`test_devtools.py` carries a handful of `private_names`-specific fixture lines among its
# many unrelated devtools tests -- excluding the whole file is simpler and no less safe than
# splitting those few lines into their own file.)
_SOURCE_SELF_EXEMPT = frozenset(
    {
        "backend/src/rag_app/devtools/private_names.py",
        "backend/tests/test_private_names_wording_denylist.py",
        "backend/tests/test_private_names_status_paths.py",
        "backend/tests/test_devtools.py",
    }
)


@dataclass(frozen=True)
class PrivateNameHit:
    source: Path
    line: int
    text: str

    def __str__(self) -> str:
        return f"{self.source}:{self.line}: {self.text.strip()}"


def check_file(path: Path) -> list[PrivateNameHit]:
    """Every line of ``path`` that names a private planning file."""
    hits: list[PrivateNameHit] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if any(pattern.search(line) for pattern in _PATTERNS):
            hits.append(PrivateNameHit(path, number, line))
    return hits


def check_wording(path: Path) -> list[PrivateNameHit]:
    """Every line of ``path`` that uses denylisted CV/portfolio/academic-reveal wording."""
    hits: list[PrivateNameHit] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if any(pattern.search(line) for pattern in _DENYLIST_PATTERNS):
            hits.append(PrivateNameHit(path, number, line))
    return hits


def tracked_markdown(root: Path) -> list[Path]:
    out = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--", "*.md"],
        check=True,
        capture_output=True,
    ).stdout.decode("utf-8")
    return [root / name for name in out.split("\0") if name and (root / name).is_file()]


def tracked_source(root: Path) -> list[Path]:
    """Every tracked source file both the private-name check and the wording denylist also
    scan -- excludes this module and its own regression-test files (see
    `_SOURCE_SELF_EXEMPT`)."""
    out = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--", *_SOURCE_GLOBS],
        check=True,
        capture_output=True,
    ).stdout.decode("utf-8")
    return [
        root / name
        for name in out.split("\0")
        if name and name not in _SOURCE_SELF_EXEMPT and (root / name).is_file()
    ]


def _print_id_summary(hits: list[private_ids.IdHit]) -> None:
    """Default (non-`--verbose-ids`) WARN-ID report: counts per label and per top-level
    directory, plus a total -- thousands of individual `WARN-ID` lines otherwise bury a real
    `NAMED`/`DENYLISTED`/`FAIL-ADDED` line in the same gate output."""
    if not hits:
        return
    by_label: dict[str, int] = {}
    by_top_dir: dict[str, int] = {}
    for hit in hits:
        by_label[hit.label] = by_label.get(hit.label, 0) + 1
        # `hit.source` is `--root`-relative (e.g. "../docs/x.md" when --root is ".."); drop the
        # "../"/"./" prefix segments so the grouping reflects the repo-relative top-level
        # directory, not the --root argument's own relative depth. A bare filename with no
        # directory component groups under ".".
        parts = [p for p in hit.source.split("/") if p not in ("..", ".", "")]
        top_dir = parts[0] if len(parts) > 1 else "."
        by_top_dir[top_dir] = by_top_dir.get(top_dir, 0) + 1
    print("private-names: WARN-ID by label:", file=sys.stderr)
    for label, count in sorted(by_label.items()):
        print(f"    {label}: {count}", file=sys.stderr)
    print("private-names: WARN-ID by top-level directory:", file=sys.stderr)
    for top_dir, count in sorted(by_top_dir.items()):
        print(f"    {top_dir}: {count}", file=sys.stderr)
    print(
        f"private-names: {len(hits)} WARN-ID total (pass --verbose-ids to list every line)",
        file=sys.stderr,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Public docs must never name a private planning file (DEBT-026)."
    )
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument(
        "--fail-on-added",
        metavar="BASE_REF",
        default=None,
        help=(
            "Also fail if a line ADDED since `git merge-base HEAD BASE_REF` matches a private "
            "id shape. Default: off (WARN-only id reporting)."
        ),
    )
    parser.add_argument(
        "--verbose-ids",
        action="store_true",
        help=(
            "Print every WARN-ID hit line (default: a per-label/per-top-level-directory summary "
            "plus a total, so a real FAIL line never scrolls off behind thousands of WARNs)."
        ),
    )
    parser.add_argument(
        "files", nargs="*", type=Path, help="default: every tracked *.md plus source files"
    )
    args = parser.parse_args(argv)

    md_files = args.files or tracked_markdown(args.root)
    source_files: list[Path] = [] if args.files else tracked_source(args.root)
    all_files = md_files + source_files

    name_hits: list[PrivateNameHit] = []
    wording_hits: list[PrivateNameHit] = []
    for path in md_files:
        name_hits.extend(check_file(path))
        wording_hits.extend(check_wording(path))
    for path in source_files:
        name_hits.extend(check_file(path))
        wording_hits.extend(check_wording(path))

    block_patterns = private_ids.load_block_name_patterns()
    id_hits: list[private_ids.IdHit] = []
    for path in all_files:
        id_hits.extend(private_ids.check_file(path, block_patterns))

    print(
        f"private-names: {len(md_files)} Markdown files checked, "
        f"{len(source_files)} source files checked"
    )
    for hit in name_hits:
        print(f"  NAMED {hit}", file=sys.stderr)
    for hit in wording_hits:
        print(f"  DENYLISTED {hit}", file=sys.stderr)
    print(f"private-names: {len(id_hits)} private-id-shaped line(s) found (WARN-only)")
    if args.verbose_ids:
        for id_hit in id_hits:
            print(f"  WARN-ID {id_hit}", file=sys.stderr)
    else:
        _print_id_summary(id_hits)

    exit_code = 1 if (name_hits or wording_hits) else 0

    if args.fail_on_added:
        try:
            added_hits = private_ids.find_added_id_hits(
                args.root, args.fail_on_added, block_patterns
            )
        except private_ids.AddedLinesError as exc:
            print(f"private-names: --fail-on-added error: {exc}", file=sys.stderr)
            return 2
        if added_hits:
            print(
                f"private-names: --fail-on-added found {len(added_hits)} new private-id-shaped "
                f"line(s) since {args.fail_on_added}:",
                file=sys.stderr,
            )
            for added_hit in added_hits:
                print(f"  FAIL-ADDED {added_hit}", file=sys.stderr)
            exit_code = 1

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
