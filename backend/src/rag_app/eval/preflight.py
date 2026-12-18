"""Pre-flight checks for a corpus-version change (T-corpus-eval-process, DEC-151).

Origin: F114 (status/failures.md) -- a corpus change revealed its problems ONE AT A TIME,
at the very end (promotion), because nothing checked the cheap, structural things first:
whether the manifests even exist (F113), whether the new corpus is really a superset of the
old one (DEC-149), whether the golden set's own questions can even resolve in the target
version, and whether the eval environment itself is the one the exam is pinned to (DEC-090
D2/D3) -- the cascade's own hypothesis for the non-reproducible "capital of France" item in
a real exam run (status/proposals/2026-12-18_corpus-v2-eval-revision-en-cascada.md §4 F6).

These checks are the `corpus-change` skill's step 2 ("automatic, fail loud"): every one of
them is cheap (seconds, no LLM call) and FAILS LOUD with a clear, specific message instead
of letting a structural problem surface later as a confusing eval score. Called by
``scripts/promote_corpus_version.sh`` BEFORE it activates a new version (never after), and
usable standalone via this module's own CLI.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.orm import Session

from rag_app.eval.dataset import (
    DEFAULT_GOLDEN_SET,
    DEFAULT_GOLDEN_SET_V2,
    Dialogue,
    GoldenItem,
    load_dialogues,
    load_golden_set,
)
from rag_app.eval.exam_env import EXAM_ENV_PATH, ExamEnvError, check_exam_env, load_exam_env
from rag_app.indexing import get_active_corpus_version
from rag_app.ingestion.pipeline import DEFAULT_DATA_DIR

EXTENDED_MANIFEST_FILENAME = "corpus_manifest_extended.json"


def _manifest_slugs(path: Path) -> set[str]:
    """Every ``slug`` named by a corpus manifest file; ``set()`` for a missing one (the
    caller decides whether that is itself a failure -- see :func:`check_manifests_present`).
    Deliberately a SEPARATE copy of ``rag_app.ingestion.pipeline._manifest_slugs`` (not an
    import of that private helper): this module must stay importable/usable without ever
    requiring the ingestion package's other symbols, and the two files are small enough that
    keeping them independently readable outweighs the tiny duplication."""
    if not path.exists():
        return set()
    data = json.loads(path.read_text(encoding="utf-8"))
    return {item["slug"] for item in data.get("items", []) if item.get("slug")}


def check_manifests_present(data_dir: Path = DEFAULT_DATA_DIR) -> list[str]:
    """Both the default and extended manifests must exist on disk (F113's own precondition:
    an ``--allow-default-slug-overlap`` ingestion with a missing default manifest can never
    detect a real overlap). Returns an empty list on success."""
    failures: list[str] = []
    default_path = data_dir / "corpus_manifest.json"
    extended_path = data_dir / EXTENDED_MANIFEST_FILENAME
    if not default_path.exists():
        failures.append(f"preflight: default corpus manifest missing at {default_path}")
    if not extended_path.exists():
        failures.append(f"preflight: extended corpus manifest missing at {extended_path}")
    return failures


def check_v1_subset_v2(data_dir: Path = DEFAULT_DATA_DIR) -> list[str]:
    """Every default-manifest slug must also be in the extended manifest (DEC-149's
    "v2 = superset of v1" rule) -- the exact gap that produced ``retrieval_recall=0.000`` on
    the first real promotion attempt (2026-12-18, see ``docs/corpus/CORPUS_VERSIONS.md``).
    A no-op (empty list) if either manifest is missing -- :func:`check_manifests_present`
    reports that on its own, this never piles a second, confusing failure on top."""
    default_path = data_dir / "corpus_manifest.json"
    extended_path = data_dir / EXTENDED_MANIFEST_FILENAME
    if not default_path.exists() or not extended_path.exists():
        return []
    v1_slugs = _manifest_slugs(default_path)
    v2_slugs = _manifest_slugs(extended_path)
    missing = sorted(v1_slugs - v2_slugs)
    if missing:
        return [
            f"preflight: {len(missing)} v1 slug(s) missing from the extended manifest "
            f"(DEC-149, v2 must be a superset of v1): {missing}"
        ]
    return []


def _resolved_corpus_slugs(session: Session, corpus_version: int) -> set[str]:
    """Every document slug actually indexed under ``corpus_version`` in the DATABASE (not a
    manifest file -- the two can disagree, e.g. a `status="failed"` fetch item that was
    skipped at ingestion, see ``ingestion.pipeline.run_ingestion``). Derived from
    ``chunk_uid`` via the SAME ``"<doc_slug>::<ordinal>"`` convention every other consumer
    uses (``rag_app.retrieval.doc_slug``)."""
    from rag_app.retrieval import doc_slug

    rows = session.execute(
        text("SELECT DISTINCT chunk_uid FROM chunks WHERE corpus_version = :v"),
        {"v": corpus_version},
    )
    return {doc_slug(row[0]) for row in rows}


def check_golden_docs_resolve(
    session: Session,
    corpus_version: int,
    items: list[GoldenItem] | None = None,
    dialogues: list[Dialogue] | None = None,
) -> list[str]:
    """Every answerable golden-set item/turn's ``expected_doc``/``expected_docs`` must
    resolve to a document actually indexed under ``corpus_version`` -- the exact gap the
    first real promotion attempt hit (0/6 ``expected_doc`` slugs existed in the renamed v2).
    Needs a reachable database (the caller requires the stack, same as the eval gate
    itself); a version-scoped turn (``Turn.corpus_min_version``) is resolved for
    ``corpus_version`` first (``Turn.effective``), so a turn not yet answerable at this
    version is correctly skipped, never flagged as missing."""
    items = items if items is not None else load_golden_set(DEFAULT_GOLDEN_SET)
    dialogues = dialogues if dialogues is not None else load_dialogues(DEFAULT_GOLDEN_SET_V2)
    slugs = _resolved_corpus_slugs(session, corpus_version)
    failures: list[str] = []
    for item in items:
        if not item.answerable:
            continue
        wanted = item.expected_docs or ((item.expected_doc,) if item.expected_doc else ())
        if wanted and not any(doc in slugs for doc in wanted):
            failures.append(
                f"preflight: golden item {item.id!r} expected_doc(s) {list(wanted)} do not "
                f"resolve in corpus version {corpus_version}"
            )
    for dialogue in dialogues:
        for index, raw_turn in enumerate(dialogue.turns):
            turn = raw_turn.effective(corpus_version)
            if turn.answerable and turn.expected_doc and turn.expected_doc not in slugs:
                failures.append(
                    f"preflight: dialogue turn {dialogue.id!r}#{index} expected_doc "
                    f"{turn.expected_doc!r} does not resolve in corpus version {corpus_version}"
                )
    return failures


def check_eval_environment(host: str, *, require_stack: bool) -> list[str]:
    """The exam-environment manifest (``eval/exam_env.toml``, DEC-090 D2) against the live
    Ollama -- the SAME check ``scripts/gate.sh``'s ``exam-env`` step runs, reused here so
    ``scripts/promote_corpus_version.sh`` (which calls ``rag_app.eval.gate`` directly,
    never through ``gate.sh``) gets it too (F6: the cascade's own hypothesis for why
    "capital of France" failed in a real exam run but not in a direct probe -- the probe
    never went through this check either, nor through ``OLLAMA_NUM_PARALLEL=1``, verified
    separately by ``scripts/ci/check_ollama_num_parallel.sh`` -- see that script's own
    docstring for why it is a standalone script rather than a second Python copy of the
    same /proc inspection ``gate.sh`` already does in bash)."""
    try:
        exam_env = load_exam_env(EXAM_ENV_PATH)
    except ExamEnvError as exc:
        return [f"preflight: {exc}"]
    failures = check_exam_env(exam_env, host)
    if failures and not require_stack:
        # Unreachable Ollama is a SKIP, not a FAIL, when the caller did not require the
        # stack -- same convention as rag_app.eval.gate._stack_available.
        if any("unreachable" in f for f in failures):
            return []
    return [f"preflight: {f}" for f in failures]


def run_preflight(
    session: Session,
    corpus_version: int,
    *,
    data_dir: Path = DEFAULT_DATA_DIR,
    ollama_host: str | None = None,
    require_stack: bool = True,
) -> list[str]:
    """Run every pre-flight check for promoting ``corpus_version`` and return the combined
    list of failures (empty = PASS). Never raises on a check's own failure -- only a
    malformed/missing exam-env manifest or an unreachable DB would raise, and those are the
    caller's problem to handle (same "fail loud, but as a clean list of strings" convention
    every other check in this module/the eval gate follows)."""
    if ollama_host is None:
        from rag_app.config import get_settings

        ollama_host = get_settings().ollama_host
    failures = list(check_manifests_present(data_dir))
    failures += check_v1_subset_v2(data_dir)
    failures += check_golden_docs_resolve(session, corpus_version)
    failures += check_eval_environment(ollama_host, require_stack=require_stack)
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the corpus-change pre-flight checks (DEC-151, corpus-change skill)."
    )
    parser.add_argument(
        "--corpus-version",
        type=int,
        default=None,
        help="the candidate corpus version to check (default: whichever is active)",
    )
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument(
        "--require-stack",
        action="store_true",
        help="fail (instead of skipping) the environment check when Ollama is unreachable",
    )
    args = parser.parse_args(argv)

    from rag_app.db.session import make_session_factory

    session_factory = make_session_factory()
    with session_factory() as session:
        corpus_version = (
            args.corpus_version
            if args.corpus_version is not None
            else get_active_corpus_version(session)
        )
        failures = run_preflight(
            session,
            corpus_version,
            data_dir=args.data_dir,
            require_stack=args.require_stack,
        )
    if failures:
        print(f"preflight (corpus version {corpus_version}): FAIL")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print(f"preflight (corpus version {corpus_version}): PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
