"""DA-22-attack-inventory-2: `private_names.py` must catch a private planning path under
`status/` beyond the original `status/phase-` shape -- `status/blocks/`, `status/proposals/`
and `status/sessions/` are the same private, git-excluded `status/` tree (ORCHESTRATION.md
§1). Each test here reproduces exactly the leak the DA found (a doc naming
`status/blocks/21-0.md`) and fails on the pre-widening pattern set.

DEBT-105 adds: the private-name check (`check_file`) is extended from Markdown-only to the
same tracked source files (`*.py`/`*.sh`/`*.ts`/`*.tsx`/`*.yaml`/`*.yml`/`*.toml`) the
wording denylist already scans (`tracked_source`) -- a comment/docstring in source is just as
public as a Markdown doc. Later widened again to the remaining tracked text types (data/config/
template files, every `Dockerfile`, `.github/**` and the root dotfiles) -- see the tests below.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from rag_app.devtools import private_names


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _git_repo_with(tmp_path: Path, files: dict[str, str]) -> Path:
    """A minimal git repo (init + add, no commit needed for `git ls-files`) so
    `tracked_source` sees exactly the given tracked files."""
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    for rel, text in files.items():
        _write(tmp_path / rel, text)
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    return tmp_path


def test_status_blocks_proposals_sessions_are_caught_in_a_new_file(tmp_path: Path) -> None:
    doc = _write(
        tmp_path / "doc.md",
        "Carried over from the 21-0 re-check (status/blocks/21-0.md, 2026-12-08).\n"
        "Full analysis in status/proposals/2026-12-05_x.md.\n"
        "See status/sessions/2026-12-15.md for the session log.\n",
    )
    hits = private_names.check_file(doc)
    assert [h.line for h in hits] == [1, 2, 3]
    assert private_names.main([str(doc)]) == 1


def test_plain_english_status_slash_is_not_a_false_positive(tmp_path: Path) -> None:
    """`status/cancel` and `status/progress/attempts/last error` are ordinary prose ("status
    or cancel", "status or progress or attempts..."), not a path into the private tree --
    must not be flagged."""
    doc = _write(
        tmp_path / "doc.md",
        "The task's status/cancel flag and its status/progress/attempts/last error columns"
        " are updated on every event.\n",
    )
    assert private_names.check_file(doc) == []


def test_no_grandfather_list_remains(tmp_path: Path) -> None:
    """DEBT-102: the exact-text allowlist for pre-existing ADR citations was dropped once
    those 38 lines were reworded to neutral prose (no literal private path left) -- there is
    no longer any grandfathering mechanism to bypass."""
    assert not hasattr(private_names, "_GRANDFATHERED")


def test_a_path_reintroduced_into_a_previously_grandfathered_adr_file_fails(
    tmp_path: Path,
) -> None:
    """Re-adding a `status/blocks/...`-style private path to one of the ADR files that used
    to carry a grandfathered citation (e.g. `adr_phase14_assistant.md`) is caught like any
    other new leak -- there is no per-file or per-line exemption left (DEBT-102)."""
    doc = _write(
        tmp_path / "adr_phase14_assistant.md",
        "Recorded for the orchestrator in `status/blocks/14-A2.md` rather than acted on here.\n",
    )
    hits = private_names.check_file(doc)
    assert len(hits) == 1
    assert private_names.main([str(doc)]) == 1


def test_names_widened_by_da_gaps_docs_1_are_caught(tmp_path: Path) -> None:
    """DA-gaps-docs-1: `PARALLEL_PLAN` (and the rest of the Concurrency C2 single-writer list
    -- `DEBT_SUMMARY`, `ROADMAP_VIEW`, `TASKS_STATUS`, `COLA_DE_MERGES` -- plus the
    `status/token_ledger.jsonl` ledger and `status/RELAY_*` session-relay files) were missing
    from `_BARE_NAMES`/`_PATTERNS` before this fix; a doc naming any of them must fail."""
    doc = _write(
        tmp_path / "doc.md",
        "See PARALLEL_PLAN.md for the graph entry.\n"
        "DEBT_SUMMARY regenerated after the tick.\n"
        "ROADMAP_VIEW folded the new dates in.\n"
        "TASKS_STATUS regenerated too.\n"
        "Queue state lives in COLA_DE_MERGES.\n"
        "The reservation is tracked in status/token_ledger.jsonl.\n"
        "See status/RELAY_2026-12-15_evening.md for the session.\n",
    )
    hits = private_names.check_file(doc)
    assert [h.line for h in hits] == [1, 2, 3, 4, 5, 6, 7]
    assert private_names.main([str(doc)]) == 1


def test_roadmap_and_documentation_bare_words_are_not_flagged(tmp_path: Path) -> None:
    """`ROADMAP` and `DOCUMENTATION` are common English words (checked against the real
    private folder before this fix: no current `ROADMAP.md` or `DOCUMENTATION.md` file exists
    -- `ROADMAP.md` was superseded by `ROADMAP_VIEW.md`) -- ordinary prose using them must not
    false-positive."""
    doc = _write(
        tmp_path / "doc.md",
        "See the project roadmap for upcoming phases and the API documentation for details.\n",
    )
    assert private_names.check_file(doc) == []


# --- DEBT-105: the private-name check also scans tracked source files -----------------------


def test_a_private_name_in_a_source_comment_fails(tmp_path: Path) -> None:
    """Reproduces the exact pre-fix leaks this repo carried: a private planning file named in
    a `.py`/`.sh` comment, invisible to the Markdown-only check."""
    repo = _git_repo_with(
        tmp_path,
        {
            "scripts/example.sh": "#!/usr/bin/env bash\n# see PARALLEL_PLAN.md for the graph\n",
            "backend/src/rag_app/example.py": "# per PHASE_PLANNING's migration map\n",
        },
    )
    tracked = private_names.tracked_source(repo)
    hits = [h for path in tracked for h in private_names.check_file(path)]
    assert len(hits) == 2
    assert private_names.main(["--root", str(repo)]) == 1


def test_legitimate_source_comment_passes_the_name_check(tmp_path: Path) -> None:
    """Ordinary technical comments (no private planning file named) over tracked source files
    keep passing."""
    repo = _git_repo_with(
        tmp_path,
        {
            "scripts/example.sh": "#!/usr/bin/env bash\n# see the project plan for the graph\n",
            "backend/src/rag_app/example.py": "# per the project plan's migration map\n",
        },
    )
    assert private_names.main(["--root", str(repo)]) == 0


def test_the_checker_module_and_its_own_test_files_are_exempt_from_the_name_check(
    tmp_path: Path,
) -> None:
    """`private_names.py` and its own regression-test files must name every private planning
    file/pattern (to define/exercise the check) without failing their own source scan."""
    repo = _git_repo_with(
        tmp_path,
        {
            "backend/src/rag_app/devtools/private_names.py": (
                "PARALLEL_PLAN PHASE_PLANNING DEBT_REGISTER status/blocks/x.md\n"
            ),
            "backend/tests/test_private_names_status_paths.py": "PARALLEL_PLAN DEBT_REGISTER\n",
            "backend/tests/test_private_names_wording_denylist.py": "portfolio recruiter\n",
            "backend/tests/test_devtools.py": "PHASE_STATUS RUNBOOK_AZURE\n",
        },
    )
    assert private_names.tracked_source(repo) == []
    assert private_names.main(["--root", str(repo)]) == 0


# --- DA-privnames-source-1: docs/RUNBOOK_AZURE.md is a real PUBLIC file -----------------------


def test_the_public_docs_runbook_azure_path_is_not_flagged(tmp_path: Path) -> None:
    """`docs/RUNBOOK_AZURE.md` is a real, tracked, public doc (unlike the private root-level
    `RUNBOOK_AZURE.md`) -- a legitimate reference to it, in prose or as a `docs:` field value,
    must not be treated as naming the private file."""
    doc = _write(
        tmp_path / "doc.md",
        "See docs/RUNBOOK_AZURE.md#email for the operator runbook entry.\n",
    )
    assert private_names.check_file(doc) == []


def test_a_bare_or_non_public_runbook_azure_mention_still_fails(tmp_path: Path) -> None:
    """A bare `RUNBOOK_AZURE` mention, or the private root-level `RUNBOOK_AZURE.md` (no
    `docs/` prefix), still names the private planning file and must keep failing."""
    doc = _write(
        tmp_path / "doc.md",
        "See RUNBOOK_AZURE.md for the Azure secret-rotation steps.\n"
        "Also see other/RUNBOOK_AZURE.md, which is not the public docs/ copy.\n",
    )
    hits = private_names.check_file(doc)
    assert [h.line for h in hits] == [1, 2]


# --- _SOURCE_GLOBS widened past the Markdown/.py/.sh/.ts/.yaml/.toml set ---------------------


def test_data_and_template_text_types_are_caught(tmp_path: Path) -> None:
    """A private name in a tracked `.json`, `.txt` or `Dockerfile` comment/string is just as
    public as one in a `.py` comment -- caught the same way (was unscanned before this
    widening)."""
    repo = _git_repo_with(
        tmp_path,
        {
            "fixture.json": '{"note": "see PARALLEL_PLAN.md for the graph"}\n',
            "notes.txt": "per PHASE_PLANNING's migration map\n",
            "frontend/Dockerfile": "# see DEBT_REGISTER.md before touching this stage\n",
        },
    )
    tracked = private_names.tracked_source(repo)
    hits = [h for path in tracked for h in private_names.check_file(path)]
    assert len(hits) == 3
    assert private_names.main(["--root", str(repo)]) == 1


def test_github_dir_and_root_dotfiles_are_caught(tmp_path: Path) -> None:
    """`.github/**` workflow files and the root `.gitignore`/`.gitleaksignore` dotfiles are
    tracked and public too -- a private name in their comments must fail, not be silently
    skipped for lacking a file extension."""
    repo = _git_repo_with(
        tmp_path,
        {
            ".github/workflows/example.yml": "# PARALLEL_PLAN tracks this job\n",
            ".gitignore": "# per PHASE_PLANNING, ignore the scratch dir\nscratch/\n",
            ".gitleaksignore": "# reviewed per PHASE_STATUS\n",
        },
    )
    tracked = private_names.tracked_source(repo)
    hits = [h for path in tracked for h in private_names.check_file(path)]
    assert len(hits) == 3
    assert private_names.main(["--root", str(repo)]) == 1


def test_legitimate_text_in_the_new_types_still_passes(tmp_path: Path) -> None:
    """Ordinary content in the newly-scanned types (no private name) keeps passing."""
    repo = _git_repo_with(
        tmp_path,
        {
            "fixture.json": '{"note": "see the project plan for the graph"}\n',
            "notes.txt": "per the project plan's migration map\n",
            "frontend/Dockerfile": "FROM node:22-slim\n",
            ".gitignore": "scratch/\n",
        },
    )
    assert private_names.main(["--root", str(repo)]) == 0
