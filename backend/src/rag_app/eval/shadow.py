"""Shadow exam: run the eval against an explicit, INACTIVE corpus version, without ever
activating it, and diff the result against the ACTIVE version's own last recorded run
(T-corpus-eval-process, DEC-151, `corpus-change` skill step 3).

"Shadow" means the database's ``corpus_versions.active`` flag is never touched by anything
in this module -- ``runner.evaluate``/``evaluate_dialogues`` are called with an explicit
``corpus_version=<candidate>``, which only changes what ``WHERE corpus_version = ...``
retrieval searches, never which version answers a live request. The active version's own
side of the diff is read from the LAST real gate run's own output files
(``eval/results.json``/``eval/golden_set_v2_results.json``, written by every
``rag_app.eval.gate`` run) rather than re-running it a second time -- that run already IS the
active version's own, real, already-verified result; re-running it would cost the same
heavy LLM calls for no new information. A caller that wants a FRESH active-version run
instead (e.g. because the cached files are stale) can pass ``rerun_active=True``.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

from sqlalchemy.orm import Session

from rag_app.config import get_settings
from rag_app.eval.dataset import (
    DEFAULT_GOLDEN_SET,
    DEFAULT_GOLDEN_SET_V2,
    load_dialogues,
    load_golden_set,
)
from rag_app.eval.gate import RESULTS_PATH, V2_RESULTS_PATH, golden_set_sha256
from rag_app.eval.metrics import DialogueTurnResult, ItemResult
from rag_app.eval.runner import evaluate, evaluate_dialogues
from rag_app.indexing import get_active_corpus_version

REPO_ROOT = Path(__file__).resolve().parents[4]
DEFAULT_SHADOW_REPORT_PATH = REPO_ROOT / "eval" / "shadow_report.json"

Classification = Literal[
    "unchanged",
    "pass_to_fail",
    "fail_to_pass",
    "abstention_reason_changed",
    "new_item",
    "removed_item",
]


@dataclass(frozen=True)
class ShadowDiffItem:
    id: str
    kind: Literal["v1", "v2"]
    active_passed: bool | None
    candidate_passed: bool | None
    active_abstention_reason: str | None
    candidate_abstention_reason: str | None
    classification: Classification


def _item_passed(result: ItemResult) -> bool:
    """A v1 item "passed" if: answerable -> correctly answered, grounded and the expected
    doc(s) were retrieved; negative -> abstained. Mirrors exactly what
    ``rag_app.eval.metrics.compute_metrics`` counts as a hit for each category, but at the
    single-item level (the aggregate metric has no per-item verdict of its own)."""
    from rag_app.eval.metrics import _recall_hit

    if not result.answerable:
        return result.abstained
    return bool(result.correct) and result.grounded and _recall_hit(result)


def _turn_passed(result: DialogueTurnResult) -> bool:
    """Same rule as :func:`_item_passed`, for a v2 dialogue turn -- only turns with a known
    ``answerable`` (security/followup turns; conversational turns carry ``None``, see
    ``rag_app.eval.dataset.Turn``'s own docstring) have a meaningful pass/fail verdict."""
    if result.answerable is None:
        return result.observed_intent == result.expected_intent
    if not result.answerable:
        return result.abstained
    hit = bool(result.expected_doc) and result.expected_doc in result.retrieved_docs
    return bool(result.correct) and hit


def _classify(active: bool, candidate: bool, active_r: Any, candidate_r: Any) -> Classification:
    """Only called when BOTH sides have a result for the id -- a missing counterpart is
    classified as ``new_item``/``removed_item`` by the caller instead, never routed
    through here."""
    if active is True and candidate is False:
        return "pass_to_fail"
    if active is False and candidate is True:
        return "fail_to_pass"
    active_reason = getattr(active_r, "abstention_reason", None)
    candidate_reason = getattr(candidate_r, "abstention_reason", None)
    if (
        getattr(active_r, "abstained", False)
        and getattr(candidate_r, "abstained", False)
        and active_reason != candidate_reason
    ):
        return "abstention_reason_changed"
    return "unchanged"


def _active_model_identity() -> str:
    """The model currently configured to answer production traffic (``Settings.llm_model`` /
    the ``LLM_MODEL`` env var), read fresh on every call (``get_settings()`` is uncached) so
    a config change takes effect with no process restart -- same freshness discipline as the
    corpus-version/golden-set checks this is paired with. A cached run's own
    ``active_model`` provenance field (``gate._write_results_provenance``) must match THIS
    value before the cache is trusted; a candidate exam
    (``rag_app.models_catalog.exam_gate.run_model_exam``) overrides ``LLM_MODEL`` for its own
    duration, so a PASS it wrote (even if somehow found at this path instead of its own
    isolated one) can never be mistaken for the active model's own run."""
    return get_settings().llm_model


def _cache_is_fresh(
    raw: dict[str, Any],
    *,
    active_version: int,
    golden_sha256: str,
    golden_v2_sha256: str,
    active_model: str,
) -> bool:
    """A cached run is trusted only if it was measured against the SAME active
    corpus version, the SAME golden-set content (both v1 and v2 -- one gate run produces
    both files together), the SAME active model and actually PASSED -- never a FAIL or an
    ``--update-baseline`` run that skipped the real checks (see
    ``gate._write_results_provenance``'s own docstring). Missing fields (a cache written
    before this check existed, or before the ``active_model`` field existed) fail closed,
    same as a mismatch -- a cache with no model identity is exactly as untrustworthy as one
    with the wrong model identity."""
    return (
        raw.get("corpus_version") == active_version
        and raw.get("golden_set_sha256") == golden_sha256
        and raw.get("golden_set_v2_sha256") == golden_v2_sha256
        and raw.get("verdict") == "PASS"
        and raw.get("active_model") == active_model
    )


def _load_cached_v1(
    path: Path,
    *,
    active_version: int,
    golden_sha256: str,
    golden_v2_sha256: str,
    active_model: str,
) -> dict[str, ItemResult] | None:
    if not path.exists():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        # A corrupted/truncated cache file is exactly as untrustworthy as a missing one --
        # never crash the shadow exam over ancillary cache bookkeeping; re-run the active
        # side instead (the safe direction, same as every other freshness-check failure here).
        return None
    if not isinstance(raw, dict):
        return None
    if not _cache_is_fresh(
        raw,
        active_version=active_version,
        golden_sha256=golden_sha256,
        golden_v2_sha256=golden_v2_sha256,
        active_model=active_model,
    ):
        return None
    results = {}
    for row in raw.get("items", []):
        results[row["id"]] = ItemResult(
            id=row["id"],
            answerable=row["answerable"],
            retrieved_docs=row["retrieved_docs"],
            expected_doc=row.get("expected_doc"),
            abstained=row["abstained"],
            grounded=row["grounded"],
            correct=row.get("correct"),
            answer_text=row.get("answer_text", ""),
            abstention_reason=row.get("abstention_reason"),
            expected_docs=tuple(row.get("expected_docs", ())),
            # M4 fix: absent in a cache file written before this fix -- default True (the
            # OLD, unpenalised behaviour for a result this shadow run never reruns).
            citations_valid=row.get("citations_valid", True),
        )
    return results


def _load_cached_v2(
    path: Path,
    *,
    active_version: int,
    golden_sha256: str,
    golden_v2_sha256: str,
    active_model: str,
) -> dict[str, DialogueTurnResult] | None:
    if not path.exists():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(raw, dict):
        return None
    if not _cache_is_fresh(
        raw,
        active_version=active_version,
        golden_sha256=golden_sha256,
        golden_v2_sha256=golden_v2_sha256,
        active_model=active_model,
    ):
        return None
    results = {}
    for row in raw.get("turns", []):
        turn_id = f"{row['dialogue_id']}#{row['turn_index']}"
        results[turn_id] = DialogueTurnResult(
            dialogue_id=row["dialogue_id"],
            turn_index=row["turn_index"],
            expected_intent=row["expected_intent"],
            observed_intent=row["observed_intent"],
            is_noisy=row["is_noisy"],
            retrieved_docs=row["retrieved_docs"],
            expected_doc=row.get("expected_doc"),
            answerable=row.get("answerable"),
            abstained=row["abstained"],
            reply_text=row.get("reply_text", ""),
            correct=row.get("correct"),
            clarified=row.get("clarified", False),
            abstention_no_claims=row.get("abstention_no_claims"),
            latency_s=row.get("latency_s", 0.0),
            router_latency_s=row.get("router_latency_s"),
            abstention_reason=row.get("abstention_reason"),
        )
    return results


@dataclass
class ShadowReport:
    active_version: int
    candidate_version: int
    generated_at: str
    items: list[ShadowDiffItem]
    # Triage (corpus-change skill step 4): an operator who reviewed every
    # pass_to_fail id as a known-good relabel/environment cause records which ids and the
    # justifying decision reference here -- never a bare "trust me", always on the record in
    # the report that also names the ids.
    accepted_ids: tuple[str, ...] = ()
    accept_ref: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "active_version": self.active_version,
            "candidate_version": self.candidate_version,
            "generated_at": self.generated_at,
            "items": [asdict(item) for item in self.items],
            "summary": self.summary(),
            "accepted_ids": list(self.accepted_ids),
            "accept_ref": self.accept_ref,
        }

    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for item in self.items:
            counts[item.classification] = counts.get(item.classification, 0) + 1
        return counts


def run_shadow_exam(
    session: Session,
    *,
    candidate_version: int,
    active_version: int | None = None,
    golden_path: Path = DEFAULT_GOLDEN_SET,
    v2_path: Path = DEFAULT_GOLDEN_SET_V2,
    rerun_active: bool = False,
) -> ShadowReport:
    """Run the eval against ``candidate_version`` (NEVER activating it -- see the module
    docstring) and diff it per-item against the active version's results.

    ``active_version``'s own results come from the last real gate run's cached JSON files
    (``eval/results.json``/``eval/golden_set_v2_results.json``) unless ``rerun_active=True``
    or no cache exists yet, in which case a fresh pass is run with an EXPLICIT
    ``corpus_version=active_version`` (never ``None`` -- this module never relies on
    whatever happens to be active in the database changing mid-run)."""
    items = load_golden_set(golden_path)
    dialogues = load_dialogues(v2_path)
    resolved_active = (
        active_version if active_version is not None else get_active_corpus_version(session)
    )
    # The cache is trusted only if it was produced for THIS active version, THIS
    # golden-set content and THIS active model and actually PASSED -- see
    # `_cache_is_fresh`'s own docstring.
    golden_sha256 = golden_set_sha256(golden_path)
    golden_v2_sha256 = golden_set_sha256(v2_path)
    active_model = _active_model_identity()

    cached_v1 = (
        None
        if rerun_active
        else _load_cached_v1(
            RESULTS_PATH,
            active_version=resolved_active,
            golden_sha256=golden_sha256,
            golden_v2_sha256=golden_v2_sha256,
            active_model=active_model,
        )
    )
    if cached_v1 is not None:
        active_v1 = cached_v1
    else:
        active_v1 = {r.id: r for r in evaluate(session, items, corpus_version=resolved_active)}

    cached_v2 = (
        None
        if rerun_active
        else _load_cached_v2(
            V2_RESULTS_PATH,
            active_version=resolved_active,
            golden_sha256=golden_sha256,
            golden_v2_sha256=golden_v2_sha256,
            active_model=active_model,
        )
    )
    if cached_v2 is not None:
        active_v2 = cached_v2
    else:
        active_v2 = {
            f"{r.dialogue_id}#{r.turn_index}": r
            for r in evaluate_dialogues(session, dialogues, corpus_version=resolved_active)
        }

    candidate_v1 = {r.id: r for r in evaluate(session, items, corpus_version=candidate_version)}
    candidate_v2 = {
        f"{r.dialogue_id}#{r.turn_index}": r
        for r in evaluate_dialogues(session, dialogues, corpus_version=candidate_version)
    }

    diff_items: list[ShadowDiffItem] = []
    for item_id, candidate_r in candidate_v1.items():
        active_r = active_v1.get(item_id)
        candidate_passed = _item_passed(candidate_r)
        if active_r is None:
            # A golden item missing from the active side's cache (e.g. new since the
            # last gate run) is a NEW item, never silently "unchanged".
            diff_items.append(
                ShadowDiffItem(
                    id=item_id,
                    kind="v1",
                    active_passed=None,
                    candidate_passed=candidate_passed,
                    active_abstention_reason=None,
                    candidate_abstention_reason=candidate_r.abstention_reason,
                    classification="new_item",
                )
            )
            continue
        active_passed = _item_passed(active_r)
        diff_items.append(
            ShadowDiffItem(
                id=item_id,
                kind="v1",
                active_passed=active_passed,
                candidate_passed=candidate_passed,
                active_abstention_reason=active_r.abstention_reason,
                candidate_abstention_reason=candidate_r.abstention_reason,
                classification=_classify(active_passed, candidate_passed, active_r, candidate_r),
            )
        )
    for item_id, active_r in active_v1.items():
        if item_id in candidate_v1:
            continue
        # An id present only on the active side (removed from the candidate's golden
        # set resolution, or dropped from the cache) is a REMOVED item -- listed, never
        # dropped from the report silently.
        diff_items.append(
            ShadowDiffItem(
                id=item_id,
                kind="v1",
                active_passed=_item_passed(active_r),
                candidate_passed=None,
                active_abstention_reason=active_r.abstention_reason,
                candidate_abstention_reason=None,
                classification="removed_item",
            )
        )

    for turn_id, candidate_turn in candidate_v2.items():
        active_turn = active_v2.get(turn_id)
        candidate_turn_passed = _turn_passed(candidate_turn)
        if active_turn is None:
            diff_items.append(
                ShadowDiffItem(
                    id=turn_id,
                    kind="v2",
                    active_passed=None,
                    candidate_passed=candidate_turn_passed,
                    active_abstention_reason=None,
                    candidate_abstention_reason=candidate_turn.abstention_reason,
                    classification="new_item",
                )
            )
            continue
        active_turn_passed = _turn_passed(active_turn)
        diff_items.append(
            ShadowDiffItem(
                id=turn_id,
                kind="v2",
                active_passed=active_turn_passed,
                candidate_passed=candidate_turn_passed,
                active_abstention_reason=active_turn.abstention_reason,
                candidate_abstention_reason=candidate_turn.abstention_reason,
                classification=_classify(
                    active_turn_passed, candidate_turn_passed, active_turn, candidate_turn
                ),
            )
        )
    for turn_id, active_turn in active_v2.items():
        if turn_id in candidate_v2:
            continue
        diff_items.append(
            ShadowDiffItem(
                id=turn_id,
                kind="v2",
                active_passed=_turn_passed(active_turn),
                candidate_passed=None,
                active_abstention_reason=active_turn.abstention_reason,
                candidate_abstention_reason=None,
                classification="removed_item",
            )
        )

    return ShadowReport(
        active_version=resolved_active,
        candidate_version=candidate_version,
        generated_at=dt.datetime.now(dt.UTC).isoformat(),
        items=diff_items,
    )


def write_shadow_report(report: ShadowReport, path: Path = DEFAULT_SHADOW_REPORT_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report.as_dict(), indent=2, sort_keys=True), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the corpus-change shadow exam (DEC-151, corpus-change skill step 3)."
    )
    parser.add_argument("--candidate-version", type=int, required=True)
    parser.add_argument("--active-version", type=int, default=None)
    parser.add_argument("--rerun-active", action="store_true")
    parser.add_argument("--out", type=Path, default=DEFAULT_SHADOW_REPORT_PATH)
    parser.add_argument(
        "--accept",
        nargs="*",
        default=None,
        metavar="ID",
        help=(
            "pass_to_fail ids the operator has reviewed and accepts on purpose (corpus-"
            "change skill step 4 triage) -- needs --accept-ref too; must cover every "
            "pass_to_fail id for the exam to pass"
        ),
    )
    parser.add_argument(
        "--accept-ref",
        default=None,
        metavar="REF",
        help="the decision reference that justifies --accept; required together with --accept",
    )
    args = parser.parse_args(argv)
    if bool(args.accept) != bool(args.accept_ref):
        parser.error("--accept and --accept-ref must be given together")

    from rag_app.db.session import make_session_factory

    session_factory = make_session_factory()
    with session_factory() as session:
        report = run_shadow_exam(
            session,
            candidate_version=args.candidate_version,
            active_version=args.active_version,
            rerun_active=args.rerun_active,
        )
    accepted = set(args.accept or [])
    report.accepted_ids = tuple(sorted(accepted))
    report.accept_ref = args.accept_ref
    write_shadow_report(report, args.out)
    print(f"shadow exam: active={report.active_version} candidate={report.candidate_version}")
    print(f"  written -> {args.out}")
    for classification, count in sorted(report.summary().items()):
        print(f"  {classification}: {count}")

    # The exam itself must block the promotion script on ANY pass_to_fail item --
    # never just print a "review before continuing" line and let the caller activate
    # regardless. An accepted id needs a decision reference (corpus-change skill step 4)
    # and must cover EVERY pass_to_fail id, never a partial list.
    pass_to_fail_ids = {item.id for item in report.items if item.classification == "pass_to_fail"}
    uncovered = pass_to_fail_ids - accepted
    if uncovered:
        print(
            f"shadow exam: FAIL -- {len(uncovered)} pass_to_fail item(s) not accepted: "
            f"{sorted(uncovered)}"
        )
        return 1
    if pass_to_fail_ids:
        print(
            f"shadow exam: pass_to_fail item(s) accepted under {report.accept_ref}: "
            f"{sorted(pass_to_fail_ids)}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
