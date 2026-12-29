"""One-off determinism check.

Every call this exam pipeline makes already pins ``temperature=0.0`` (the answer call in
``generation.answer_from_chunks``, the groundedness check in ``generation.check_groundedness``,
the correctness/no-claims judges in ``eval.judge``) -- so repeating a question should, in
theory, always retrieve the same chunks in the same order and produce the same answer text.
This script measures whether that is actually true against the real model/stack, instead of
assuming it: run each golden-set item's retrieval + answer ``RUNS`` times and compare (a) the
post-rerank chunk-id ranking and (b) the final answer text across the runs.

A standalone script, like ``validate_groundedness.py``/``validate_judge.py`` -- **not** wired
into ``scripts/gate.sh``'s per-run steps (proportional rigour: this is a one-off measurement,
not a thing that needs to run every gate). Repeated runs become part of the regular exams ONLY
if this check finds a real difference; a zero-difference result is itself the answer (no
further change needed elsewhere), and must be reported as such, not silently treated as
"nothing to see".

A scripted item (``GoldenItem.prepared_reply``) has no real model call to repeat -- skipped,
not mis-flagged as either stable or unstable (there is nothing non-deterministic to measure:
the canned reply is returned byte-identical every time by construction).
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import httpx
from sqlalchemy.orm import Session

from rag_app.config import get_settings
from rag_app.db.session import make_session_factory
from rag_app.eval.dataset import DEFAULT_GOLDEN_SET, REPO_ROOT, GoldenItem, load_golden_set
from rag_app.llm import ChatClient, OllamaChat

if TYPE_CHECKING:
    # Type-only: `generation`/`reranking` are imported lazily inside
    # `check_item_determinism` below, never at module load time.
    from rag_app.generation import Answer
    from rag_app.retrieval import RetrievedChunk

REPORT_PATH = REPO_ROOT / "eval" / "determinism_check.json"

# Each question is run 3x: with temperature 0 pinned everywhere, the ranking and the final
# answer are expected to be identical across all three runs.
RUNS = 3

# A separate, independently named constant (same value today, not required to stay in sync):
# how many times `rag_app.eval.runner.evaluate` repeats+majority-votes an item this check's
# last committed run found unstable (see `load_unstable_item_ids`/`majority_vote` below).
REPEAT_RUNS = 3


@dataclass(frozen=True)
class ItemDeterminism:
    item_id: str
    # "stable": ranking AND answer text identical across all RUNS runs.
    # "differs": at least one of the two differed (a near-miss -- e.g. 2/3 agree, one run's
    #   ranking differs by a single position -- still counts as "differs": exact tuple
    #   equality, never a fuzzy/rounded comparison).
    # "skipped_scripted": a `prepared_reply` item, nothing real to compare.
    # "error": one of the RUNS runs raised (e.g. the model/stack became unreachable
    #   mid-check) -- reported for this item alone, never aborts the whole check.
    status: str
    ranking_stable: bool | None = None
    text_stable: bool | None = None
    # Same ranking+text comparison, but citation markers only ("[1][2]" vs "[2][1]" citing
    # the SAME two chunks): the raw `text_stable` above is a strict, textual comparison (the
    # honest raw signal); this is a secondary, more lenient signal (same cited-chunk SET)
    # reported alongside it rather than instead of it, so a purely cosmetic bracket-order
    # difference is never silently hidden, nor silently overstated as real instability.
    citation_set_stable: bool | None = None
    # The MEASURABLE criterion for "wording-only vs substantive" (DA follow-up on the previous
    # block: the three booleans above never looked at whether the differing text still means
    # the same thing). `judge_correctness` already ignores wording by design ("Ignore wording
    # and extra detail; judge only factual agreement" -- `eval/judge.py`) and is the SAME judge
    # every real exam run already trusts (validated by `validate_judge.py`), so reusing it here
    # is the smallest way to get an independent, already-validated opinion instead of inventing
    # a new text-similarity heuristic. `True` = every run's answer text, despite differing,
    # judged the SAME correctness verdict against the item's reference (supports "wording-only");
    # `False` = at least one run's verdict disagreed (disproves "wording-only" -- the difference
    # changed the judged factual outcome); `None` = not computed (item not answerable, or every
    # run abstained so there was nothing to judge).
    judge_verdict_stable: bool | None = None
    # Up to 2 DISTINCT answer texts actually produced across the runs, persisted so a human can
    # inspect the real wording difference instead of only trusting the boolean above -- `None`
    # when `text_stable` is True (nothing differs) or fewer than 2 distinct texts exist.
    sample_answers: tuple[str, str] | None = None
    detail: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "status": self.status,
            "ranking_stable": self.ranking_stable,
            "text_stable": self.text_stable,
            "citation_set_stable": self.citation_set_stable,
            "judge_verdict_stable": self.judge_verdict_stable,
            "sample_answers": list(self.sample_answers) if self.sample_answers else None,
            "detail": self.detail,
        }


def _ranking(chunks: list[RetrievedChunk]) -> tuple[str, ...]:
    return tuple(c.chunk_uid for c in chunks)


def _cited_set(answer: Answer) -> frozenset[str]:
    return frozenset(c.chunk_uid for c in answer.citations)


def check_item_determinism(
    session: Session | None,
    item: GoldenItem,
    chat: ChatClient,
    *,
    top_n: int | None = None,
) -> ItemDeterminism:
    """Runs ONE golden-set item's retrieve+answer :data:`RUNS` times and compares the
    results. Never raises: any exception from the retrieval/answer calls is caught and
    reported as this item's own ``"error"`` status so one bad item (e.g. a transient model
    timeout) can never abort the whole check for every other item."""
    if item.prepared_reply is not None:
        return ItemDeterminism(item.id, "skipped_scripted")

    from rag_app.eval.judge import judge_correctness
    from rag_app.generation import answer_from_chunks
    from rag_app.reranking import get_shared_reranker, retrieve

    settings = get_settings()
    top_n = top_n or settings.rerank_top_n
    reranker = get_shared_reranker()

    rankings: list[tuple[str, ...]] = []
    answers: list[str] = []
    citation_sets: list[frozenset[str]] = []
    judge_verdicts: list[bool] = []
    try:
        for _ in range(RUNS):
            # `session` is `Session | None` here only so this module's own tests can call it
            # with `None` (they monkeypatch `retrieve` itself, so the real value never
            # matters at runtime); the real CLI entry point (`main`, below) always passes a
            # genuine `Session`. `retrieve`'s own signature requires a non-optional `Session`.
            chunks = retrieve(
                cast(Session, session),
                item.question,
                reranker=reranker,
                top_n=top_n,
                version=item.version,
            )
            rankings.append(_ranking(chunks))
            answer = answer_from_chunks(chat, item.question, chunks)
            answers.append(answer.text)
            citation_sets.append(_cited_set(answer))
            # Judge verdict only makes sense for an answerable item that actually answered
            # (an abstention has no factual claim to grade against the reference).
            if item.answerable and not answer.abstained:
                judge_verdicts.append(
                    judge_correctness(chat, item.question, item.ground_truth, answer.text)
                )
    except Exception as exc:  # noqa: BLE001 -- one bad item must never abort the whole check
        return ItemDeterminism(item.id, "error", detail=f"{type(exc).__name__}: {exc}")

    ranking_stable = len(set(rankings)) == 1
    text_stable = len(set(answers)) == 1
    citation_set_stable = len(set(citation_sets)) == 1
    judge_verdict_stable = len(set(judge_verdicts)) <= 1 if judge_verdicts else None
    sample_answers: tuple[str, str] | None = None
    if not text_stable:
        distinct: list[str] = []
        for text in answers:
            if text not in distinct:
                distinct.append(text)
            if len(distinct) == 2:
                break
        if len(distinct) == 2:
            sample_answers = (distinct[0], distinct[1])
    status = "stable" if ranking_stable and text_stable else "differs"
    return ItemDeterminism(
        item.id,
        status,
        ranking_stable=ranking_stable,
        text_stable=text_stable,
        citation_set_stable=citation_set_stable,
        judge_verdict_stable=judge_verdict_stable,
        sample_answers=sample_answers,
    )


def run_determinism_check(
    session: Session | None, items: list[GoldenItem], chat: ChatClient
) -> dict[str, Any]:
    """Runs the check over every item and builds the report dict (no file I/O, no process
    exit -- :func:`main` wraps this with the CLI/exit-code contract, same split
    ``validate_groundedness.run_validation`` uses, so a test can call this directly with a
    fake chat/session)."""
    results = [check_item_determinism(session, item, chat) for item in items]
    differs = [r.item_id for r in results if r.status == "differs"]
    stable = [r.item_id for r in results if r.status == "stable"]
    skipped = [r.item_id for r in results if r.status == "skipped_scripted"]
    errored = [r.item_id for r in results if r.status == "error"]
    # "wording-only vs substantive" proof, applied per differing item (never assumed): among
    # the items whose text differs, the ones where the judge's own factual-agreement verdict
    # stayed the SAME across every run (`judge_verdict_stable`) support "wording-only";
    # `False` disproves it; `None` (no judge verdict available, e.g. every run abstained) is
    # reported separately as "unverified" rather than folded into either side.
    differing = [r for r in results if r.status == "differs"]
    wording_only = [r.item_id for r in differing if r.judge_verdict_stable is True]
    substantive = [r.item_id for r in differing if r.judge_verdict_stable is False]
    unverified = [r.item_id for r in differing if r.judge_verdict_stable is None]
    return {
        "n": len(items),
        "stable": stable,
        "differs": differs,
        "skipped_scripted": skipped,
        "errored": errored,
        # Applied, not just described: repeated runs join the regular exams ONLY when this
        # is true.
        "repeats_should_join_exams": bool(differs),
        "wording_only_items": wording_only,
        "substantive_items": substantive,
        "unverified_items": unverified,
        "items": [r.as_dict() for r in results],
    }


def majority_vote(verdicts: list[bool]) -> bool:
    """Majority vote over N repeated correctness verdicts for one exam item (DEC-206 follow-up:
    repeats are averaged/majority-scored so one unlucky generation cannot flip the exam gate's
    verdict for an item this check found unstable). A tie (an even N split exactly in half) is
    resolved to ``False`` -- conservative: the gate should never mark an item "correct" when the
    repeated runs themselves could not agree. ``N=1`` degenerates to returning that one verdict.
    Raises ``ValueError`` on an empty list (a caller bug, never a real exam result)."""
    if not verdicts:
        raise ValueError("majority_vote requires at least one verdict")
    true_count = sum(1 for v in verdicts if v)
    false_count = len(verdicts) - true_count
    return true_count > false_count


def load_unstable_item_ids(report_path: Path = REPORT_PATH) -> frozenset[str]:
    """Item ids this check's last committed real run found unstable (its ``"differs"`` list) --
    the set :func:`rag_app.eval.runner.evaluate` repeats+majority-votes so a single unlucky
    generation cannot flip the exam gate's verdict for them. A missing or unreadable report
    returns an empty set (fail-safe: a real exam run must never crash or silently skip items
    over a missing diagnostic artefact -- it just repeats nothing)."""
    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return frozenset()
    return frozenset(data.get("differs", []))


def _ollama_up() -> bool:
    settings = get_settings()
    try:
        httpx.get(f"{settings.ollama_host.rstrip('/')}/api/tags", timeout=5).raise_for_status()
    except Exception:
        return False
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="One-off determinism check: each golden-set item 3x at temperature 0."
    )
    parser.add_argument("--golden", type=Path, default=DEFAULT_GOLDEN_SET)
    args = parser.parse_args(argv)

    if not _ollama_up():
        print("determinism check: NOT RUN (Ollama not reachable)")
        return 1

    items = load_golden_set(args.golden)
    chat = OllamaChat()
    session_factory = make_session_factory()
    with session_factory() as session:
        report = run_determinism_check(session, items, chat)

    REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(
        f"determinism check: n={report['n']} stable={len(report['stable'])} "
        f"differs={len(report['differs'])} skipped={len(report['skipped_scripted'])} "
        f"errored={len(report['errored'])}"
    )
    if report["differs"]:
        print(f"DIFFERS: {report['differs']}")
        print("repeats SHOULD join the exams for these items.")
    else:
        print("All items stable at temperature 0 -- repeats do NOT need to join the exams.")
    if report["errored"]:
        print(f"ERRORED (not measured): {report['errored']}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
