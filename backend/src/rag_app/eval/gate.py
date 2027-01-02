"""Evaluation gate: run the eval, enforce thresholds + no-regression, block on failure.

Called by scripts/gate.sh (step ``eval``, part of ``--full`` / ``--only eval``) with
``--require-stack``: an unreachable stack (Postgres + Ollama) then FAILS the gate. Run by
hand without that flag, an unreachable stack is reported as SKIP (exit 0).

**Golden set v2 (T14.0.4/T14.0.5, block 14-A2):** this same step also replays
``eval/golden_set_v2.jsonl`` (dialogues) and records the "before" baseline + the plan's floors
(``eval/golden_set_v2_baseline.json`` / ``eval/golden_set_v2_floors.json``, both git-tracked).
**Per the Phase 14 plan, §14.2's own Gate ("floors from 14.0") the floors are enforced starting at
14.2, once the router/memory they measure exists.** T14.0.5/14-A2/14-C1 kept every floor
record-only (``enforce_now: false``), since none of them were met yet. **T14.2.8 (block 14-C2)
turns enforcement on PER METRIC** (``golden_set_v2_floors.json``'s ``enforce`` object), not with a
single global switch any more: a metric fails the gate only once ITS OWN floor is both (a) in
force per the plan (14.2 onward, which is every floor in this file) and (b) actually met by the
measured numbers -- the plan is read as "apply floors now, enforce the ones that already pass;
do not silently lower a floor just because another metric is still short." See the ADR's
"14-C2 decision" section for which metrics that is, and why.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import json
import logging
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import text
from sqlalchemy.orm import Session

from rag_app.config import get_settings
from rag_app.db.session import make_engine, make_session_factory
from rag_app.eval.azure_side_by_side import (
    CostCapExceeded,
    CostGuard,
    _patched_post,
    make_guarded_post,
    resolve_prices_path,
)
from rag_app.eval.dataset import (
    DEFAULT_GOLDEN_SET,
    DEFAULT_GOLDEN_SET_V2,
    Dialogue,
    GoldenItem,
    load_dialogues,
    load_golden_set,
)
from rag_app.eval.deterministic import check_abstention_reason, check_item
from rag_app.eval.exam_env import EXAM_ENV_PATH, ExamEnv, ExamEnvError, load_exam_env
from rag_app.eval.metrics import (
    DialogueMetrics,
    DialogueTurnResult,
    ItemResult,
    Metrics,
    compute_dialogue_metrics,
    compute_metrics,
)
from rag_app.eval.runner import evaluate, evaluate_dialogues
from rag_app.indexing import get_active_corpus_version
from rag_app.models_catalog.catalog import (
    CatalogueError,
    load_catalogue,
    validate_catalogue_eval_claims,
    validate_catalogue_performance_claims,
)

REPO_ROOT = Path(__file__).resolve().parents[4]
EVAL_DIR = REPO_ROOT / "eval"
THRESHOLDS_PATH = EVAL_DIR / "thresholds.json"
BASELINE_PATH = EVAL_DIR / "baseline_metrics.json"
JUDGE_VALIDATION_PATH = EVAL_DIR / "judge_validation.json"
RESULTS_PATH = EVAL_DIR / "results.json"
QUARANTINE_PATH = EVAL_DIR / "quarantine.json"

V2_BASELINE_PATH = EVAL_DIR / "golden_set_v2_baseline.json"
V2_FLOORS_PATH = EVAL_DIR / "golden_set_v2_floors.json"
V2_RESULTS_PATH = EVAL_DIR / "golden_set_v2_results.json"

# T15.17.4 (exam-v2-gate): one file per exam item/turn per run (git-ignored, overwritten
# every run, same "per-worktree, no accumulation" convention as RESULTS_PATH/V2_RESULTS_PATH
# above) -- a failed item can be diagnosed from its own file alone, without re-running
# anything (its own Done-when). The DEFAULT path, for external reference; ``main()`` itself
# recomputes ``EVAL_DIR / "artefacts"`` from the (possibly test-monkeypatched) ``EVAL_DIR``
# name at call time rather than reading this constant, so a test that redirects
# ``gate.EVAL_DIR`` (several pre-existing ones do) redirects artefact writes too, with no
# extra monkeypatch line needed and no risk of writing into the real repo during a test.
ARTEFACTS_DIR = EVAL_DIR / "artefacts"

logger = logging.getLogger(__name__)

_REGRESSION_EPSILON = 0.02
_METRIC_KEYS = ("retrieval_recall", "faithfulness", "correctness", "correct_abstention")
# Ratio metrics: higher >= floor is "met". Latency metrics (lower <= floor is "met") are listed
# separately in _V2_LATENCY_KEYS so _check_v2 compares them the right way round.
_V2_METRIC_KEYS = (
    "intent_accuracy",
    "noisy_recall",
    "follow_up_resolution",
    "conversational_reply_rate",
)
_V2_LATENCY_KEYS = ("greeting_reply_p95_s",)
# `router_p95_s` (the metric field, see metrics.py) is checked against the LOCAL floor's own
# key name (`router_p95_s_local`) -- the floors file keeps local/Azure as two separate values
# (P14-D3, the Azure subset is a later block's own eval run) but this gate only ever runs
# against the local stack, so only the local floor applies here.
_V2_ROUTER_LATENCY_FLOOR_KEY = "router_p95_s_local"

# --- Quarantine of unstable judged items (T15.17.1, DEC-090 D1 = A) -------------------------
#
# ``eval/quarantine.json`` (committed, a plain JSON array, empty by default) lets the
# **orchestrator only** (never an agent, per the plan) exclude ONE named judged metric on ONE
# named item/turn from the blocking computation, for at most 7 days, with evidence and its own
# DEBT row -- never to hide a defect. The item itself is still run and its raw result still
# printed every time (attribution stays visible); only the specific metric named in the entry
# is recomputed with that item removed from BOTH its numerator and its denominator (never from
# any OTHER metric the same item also feeds).
#
# Deterministic checks can never be quarantined: whether the right document was retrieved
# (``retrieval_recall``/``noisy_recall``), whether a negative question was abstained on
# (``correct_abstention``), the adversarial-eval probe set, the latency floors
# (``greeting_reply_p95_s``/``router_p95_s``), and -- block ``exam-v2-gate`` (T15.17.3) -- the
# rule-based citation-only-or-empty/citation-invalid/missing-required-fact checks
# (``rag_app.eval.deterministic``). An entry naming any of those, or any metric this gate does
# not know at all, fails the gate with the exact token ``quarantine-not-allowed`` (gate-run
# skill 1.6.0).
QUARANTINABLE_METRICS = frozenset(
    {
        "correctness",  # v1, LLM judge (rag_app.eval.judge.judge_correctness)
        "faithfulness",  # v1, LLM judge (groundedness)
        "intent_accuracy",  # v2, depends on the router's live LLM call
        "follow_up_resolution",  # v2, depends on the router's live intent call
        "conversational_reply_rate",  # v2, depends on the router's live intent call
        "clarification_rate",  # v2, depends on the model's own reply text
        "abstention_no_claims_rate",  # v2, LLM judge (judge_no_claims)
    }
)
# Named explicitly (not just "absent from QUARANTINABLE_METRICS") so a rejection message can
# say *why* -- these are deterministic checks by design, not merely metrics nobody asked to
# quarantine yet; `load_quarantine` rejects both sets the same way.
NEVER_QUARANTINABLE_METRICS = frozenset(
    {
        "retrieval_recall",
        "correct_abstention",
        "noisy_recall",
        "greeting_reply_p95_s",
        "router_p95_s",
        "adversarial_eval",
        # T15.17.3 (exam-v2-gate): the rule-based P3 checks (rag_app.eval.deterministic) --
        # named explicitly, same reasoning as every other entry here: a deterministic check
        # is a real, reproducible defect when it fires, never a flake, so it is never
        # eligible for quarantine. In practice `load_quarantine`'s allow-list design already
        # rejects ANY metric name outside `QUARANTINABLE_METRICS` (including these, even if
        # this set did not name them) -- this is "belt and suspenders" documentation, not a
        # second enforcement path.
        "citation_only_or_empty",
        "citation_invalid",
        "missing_required_fact",
    }
)

_MAX_QUARANTINE_DAYS = 7
_DEBT_ROW_RE = re.compile(r"^DEBT-\d+$")


class QuarantineError(ValueError):
    """A structurally or semantically invalid ``eval/quarantine.json`` -- the caller turns
    this into a clean gate FAIL (never a crash, never a silently-ignored file)."""


@dataclass(frozen=True)
class QuarantineEntry:
    id: str
    metric: str
    evidence: tuple[str, ...]
    debt_row: str
    added_by: str
    added_at: dt.datetime
    expires_at: dt.datetime


def _parse_iso(raw: Any, field: str, entry_id: str) -> dt.datetime:
    if not isinstance(raw, str):
        raise QuarantineError(
            f"quarantine-malformed: entry {entry_id!r} field {field!r} must be an ISO-8601 string"
        )
    try:
        parsed = dt.datetime.fromisoformat(raw)
    except ValueError as exc:
        raise QuarantineError(
            f"quarantine-malformed: entry {entry_id!r} field {field!r}={raw!r} is not ISO-8601"
        ) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.UTC)
    return parsed


def _parse_quarantine_entry(raw: Any) -> QuarantineEntry:
    if not isinstance(raw, dict):
        raise QuarantineError(
            f"quarantine-malformed: entry must be a JSON object, got {type(raw).__name__}"
        )
    required = ("id", "metric", "evidence", "debt_row", "added_by", "added_at", "expires_at")
    missing = [key for key in required if key not in raw]
    if missing:
        raise QuarantineError(f"quarantine-malformed: entry missing field(s): {', '.join(missing)}")
    entry_id = raw["id"]
    if not isinstance(entry_id, str) or not entry_id:
        raise QuarantineError("quarantine-malformed: entry 'id' must be a non-empty string")
    metric = raw["metric"]
    if not isinstance(metric, str) or not metric:
        raise QuarantineError(
            f"quarantine-malformed: entry {entry_id!r}: 'metric' must be a non-empty string"
        )
    evidence = raw["evidence"]
    if (
        not isinstance(evidence, list)
        or not evidence
        or not all(isinstance(item, str) and item for item in evidence)
    ):
        raise QuarantineError(
            f"quarantine-malformed: entry {entry_id!r}: "
            "'evidence' must be a non-empty list of strings"
        )
    debt_row = raw["debt_row"]
    if not isinstance(debt_row, str) or not _DEBT_ROW_RE.match(debt_row):
        raise QuarantineError(
            f"quarantine-malformed: entry {entry_id!r}: 'debt_row' must look like 'DEBT-NNN'"
        )
    added_by = raw["added_by"]
    if not isinstance(added_by, str) or not added_by:
        raise QuarantineError(
            f"quarantine-malformed: entry {entry_id!r}: 'added_by' must be a non-empty string"
        )
    added_at = _parse_iso(raw["added_at"], "added_at", entry_id)
    expires_at = _parse_iso(raw["expires_at"], "expires_at", entry_id)
    if expires_at <= added_at:
        raise QuarantineError(
            f"quarantine-malformed: entry {entry_id!r}: 'expires_at' must be after 'added_at'"
        )
    if expires_at - added_at > dt.timedelta(days=_MAX_QUARANTINE_DAYS):
        raise QuarantineError(
            f"quarantine-malformed: entry {entry_id!r}: 'expires_at' is more than "
            f"{_MAX_QUARANTINE_DAYS} days after 'added_at'"
        )
    return QuarantineEntry(
        id=entry_id,
        metric=metric,
        evidence=tuple(evidence),
        debt_row=debt_row,
        added_by=added_by,
        added_at=added_at,
        expires_at=expires_at,
    )


def load_quarantine(path: Path = QUARANTINE_PATH) -> list[QuarantineEntry]:
    """Load + schema-validate ``eval/quarantine.json``. Raises :class:`QuarantineError` on any
    malformed file/entry, INCLUDING an entry naming a metric outside
    :data:`QUARANTINABLE_METRICS` (``quarantine-not-allowed``) and a second entry for an
    ``(id, metric)`` pair that already has one (``quarantine-duplicate`` -- DA finding 2,
    exam-quarantine-fix: two staggered entries could otherwise informally extend a quarantine
    past the intended 7-day ceiling without ever showing as a single expired/renewed entry) --
    a missing file is simply an empty quarantine (ship-empty default), never an error."""
    if not path.exists():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise QuarantineError(
            f"quarantine-malformed: quarantine.json is not valid JSON: {exc}"
        ) from exc
    if not isinstance(raw, list):
        raise QuarantineError(
            "quarantine-malformed: quarantine.json must be a JSON array (empty list by default)"
        )
    entries = [_parse_quarantine_entry(item) for item in raw]
    for entry in entries:
        if entry.metric not in QUARANTINABLE_METRICS:
            reason = (
                "a deterministic check, never quarantinable"
                if entry.metric in NEVER_QUARANTINABLE_METRICS
                else "not a metric this gate recognises"
            )
            raise QuarantineError(
                f"quarantine-not-allowed: entry {entry.id!r} names metric "
                f"{entry.metric!r} ({reason})"
            )
    seen: set[tuple[str, str]] = set()
    for entry in entries:
        key = (entry.id, entry.metric)
        if key in seen:
            raise QuarantineError(
                f"quarantine-duplicate: a second entry for id={entry.id!r} "
                f"metric={entry.metric!r} is not allowed -- edit the existing entry in "
                "place (with fresh evidence/expires_at) instead of adding another one"
            )
        seen.add(key)
    return entries


def _split_quarantine(
    entries: list[QuarantineEntry], now: dt.datetime
) -> tuple[list[QuarantineEntry], list[QuarantineEntry]]:
    """Split into (active, expired) as of ``now`` -- a purely structural check against
    ``expires_at``, independent of :func:`load_quarantine`'s schema validation."""
    active = [e for e in entries if e.expires_at > now]
    expired = [e for e in entries if e.expires_at <= now]
    return active, expired


def _quarantined_ids_by_metric(active: list[QuarantineEntry]) -> dict[str, set[str]]:
    by_metric: dict[str, set[str]] = {}
    for entry in active:
        by_metric.setdefault(entry.metric, set()).add(entry.id)
    return by_metric


def _effective_dialogues(
    session: Session, dialogues: list[Dialogue], corpus_version: int | None
) -> list[Dialogue]:
    """Resolve every turn's version-scoped expectation (``Turn.effective``, T-corpus-eval-
    process, DEC-151 Q2) against a CONCRETE corpus version -- ``None`` resolves to whichever
    version is active (:func:`rag_app.indexing.get_active_corpus_version`), the SAME
    resolution ``runner.evaluate_dialogues`` itself does internally for the same
    ``corpus_version``. Used so this gate's own deterministic/abstention-reason checks and
    per-item artefacts agree with what was actually searched/answered, never a relabelled
    turn's pre-relabel fields (or vice versa) just because this module loaded the golden set
    a second time independently."""
    from rag_app.indexing import get_active_corpus_version

    # Same "only resolve if it could possibly matter" guard as
    # `runner.evaluate_dialogues` -- every pre-existing gate test's fixture dialogues never
    # set `corpus_min_version`, and several stub a `session` that has no real `.execute`
    # beyond what the test itself monkeypatches; this never calls it for them.
    needs_resolution = corpus_version is None and any(
        turn.corpus_min_version is not None for dialogue in dialogues for turn in dialogue.turns
    )
    resolved = get_active_corpus_version(session) if needs_resolution else corpus_version
    return [
        Dialogue(id=dialogue.id, turns=tuple(turn.effective(resolved) for turn in dialogue.turns))
        for dialogue in dialogues
    ]


def _v2_turn_id(result: DialogueTurnResult) -> str:
    """The id a quarantine entry uses to name a golden-set v2 turn: no single turn id exists
    in the dataset itself, so this is ``"<dialogue id>#<turn index>"`` (0-based, the same
    index :attr:`DialogueTurnResult.turn_index` already uses). Documented in
    ``docs/DEFINITION_OF_DONE.md`` since this is the only place the convention is defined."""
    return f"{result.dialogue_id}#{result.turn_index}"


def _print_quarantine_status(
    entries: list[QuarantineEntry], expired: list[QuarantineEntry], now: dt.datetime
) -> None:
    if not entries:
        return
    expired_ids = {(e.id, e.metric) for e in expired}
    print("\nquarantine:")
    for entry in entries:
        days_left = (entry.expires_at - now).total_seconds() / 86400
        if (entry.id, entry.metric) in expired_ids:
            print(
                f"  QUARANTINED {entry.id} metric={entry.metric} debt={entry.debt_row} -- "
                f"EXPIRED {abs(days_left):.1f} day(s) ago"
            )
        else:
            print(
                f"  QUARANTINED {entry.id} metric={entry.metric} debt={entry.debt_row} -- "
                f"expires in {days_left:.1f} day(s)"
            )


def _azure_cost_guard_or_none(max_eur: float) -> CostGuard | None:
    """T15.4.8 (DEBT-070): ``None`` on the normal, free local Ollama path
    (``LLM_PROVIDER != "azure_openai"``) -- this gate's own ``evaluate``/``evaluate_dialogues``
    calls were built for that path and never needed a cost cap. If ``LLM_PROVIDER`` is EVER
    ``azure_openai`` here (a misconfiguration this gate must not silently run away with), a
    real :class:`~rag_app.eval.azure_side_by_side.CostGuard` is built from the SAME prices
    file that tool uses (:func:`resolve_prices_path`, fails closed if missing) -- ONE guard,
    shared across every Azure call ``main()`` makes (v1 AND v2 golden sets together), so the
    cap bounds the gate's TOTAL spend, not each phase independently."""
    settings = get_settings()
    if settings.llm_provider != "azure_openai":
        return None
    return CostGuard.from_file(max_eur, resolve_prices_path())


@contextlib.contextmanager
def _patched_azure_calls(cost_guard: CostGuard | None) -> Iterator[None]:
    """Patches the global ``httpx.post`` to go through ``cost_guard`` (reusing
    ``eval.azure_side_by_side``'s own ``make_guarded_post``/``_patched_post`` machinery, the
    SAME per-call reserve-then-settle discipline, not a new, independent guard) for the
    duration of the ``with`` block -- a no-op when ``cost_guard`` is ``None`` (the free local
    Ollama path, see :func:`_azure_cost_guard_or_none`)."""
    if cost_guard is None:
        yield
        return
    settings = get_settings()
    guarded = make_guarded_post(
        cost_guard, "eval_gate", azure_endpoint=settings.azure_openai_endpoint
    )
    with _patched_post(guarded):
        yield


def _stack_available() -> bool:
    settings = get_settings()
    try:
        with make_engine().connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception:
        return False
    try:
        httpx.get(f"{settings.ollama_host.rstrip('/')}/api/tags", timeout=5).raise_for_status()
    except Exception:
        return False
    return True


def _load_json(path: Path) -> dict[str, float]:
    if not path.exists():
        return {}
    data: dict[str, float] = json.loads(path.read_text(encoding="utf-8"))
    return data


def _judge_validation_failure() -> str | None:
    """The correctness metric is only trustworthy if the judge was validated."""
    report = _load_json(JUDGE_VALIDATION_PATH)
    if not report:
        return "judge not validated (run: python -m rag_app.eval.validate_judge)"
    kappa = report.get("cohen_kappa")
    threshold = report.get("threshold", 0.6)
    if kappa is None or kappa < threshold:
        return f"judge validation kappa {kappa} < {threshold}"
    return None


# --- quarantine-empties-metric guard (DA finding 1, exam-quarantine-fix) -------------------
#
# metrics.py's own _ratio(numerator, denominator) returns 1.0 when denominator is 0
# ("no penalty for a category the fixture doesn't exercise"). load_quarantine validates each
# entry independently -- nothing caps how many DIFFERENT entries can all name the same
# metric, so quarantining every item/turn feeding one metric (each entry individually valid)
# would leave that metric's recomputed denominator at 0 and _ratio would then report a FALSE
# 1.0 PASS instead of a missing/undefined value -- exactly the "hide a whole metric" outcome
# this mechanism must never produce. These counters mirror (without changing) metrics.py's
# own per-metric denominator definition, purely so _check/_check_v2 can detect the empty case
# BEFORE handing the filtered list to compute_metrics/compute_dialogue_metrics.
_V1_DENOMINATOR_COUNTERS: dict[str, Callable[[list[ItemResult]], int]] = {
    "correctness": lambda results: sum(1 for r in results if r.answerable),
    "faithfulness": lambda results: sum(1 for r in results if r.answerable and not r.abstained),
}
_V2_DENOMINATOR_COUNTERS: dict[str, Callable[[list[DialogueTurnResult]], int]] = {
    "intent_accuracy": lambda results: len(results),
    "follow_up_resolution": lambda results: sum(
        1 for r in results if r.expected_intent == "followup"
    ),
    "conversational_reply_rate": lambda results: sum(
        1 for r in results if r.expected_intent == "chitchat"
    ),
    # DEBT-081(a) (DA-exam-quarantine-fix finding 5): these two were missing -- latent, not
    # live, since neither metric is in `_V2_METRIC_KEYS` yet (see the assertion right below),
    # but adding the counter NOW (rather than waiting for whoever adds the floor check to
    # also remember this) is the structural fix finding 5 itself recommended. Mirrors
    # metrics.py's own `compute_dialogue_metrics` denominators exactly:
    # `len(ambiguous)` / `len(abstained)` -- metrics.py itself stays untouched.
    "clarification_rate": lambda results: sum(
        1 for r in results if r.expected_intent == "ambiguous"
    ),
    "abstention_no_claims_rate": lambda results: sum(1 for r in results if r.abstained),
}
# DEBT-081(a): a structural guard against the ORIGINAL bug (DA finding 1) resurfacing by
# omission -- if a future block adds a QUARANTINABLE metric to `_V2_METRIC_KEYS` (to start
# floor-checking it) without also giving it a `_V2_DENOMINATOR_COUNTERS` entry, THIS fails at
# import time instead of silently falling through to `_ratio`'s vacuous-1.0 default the day
# someone quarantines every item/turn feeding that metric. Scoped to the QUARANTINABLE subset
# of `_V2_METRIC_KEYS` only: a NEVER_QUARANTINABLE metric (e.g. `noisy_recall`) can never
# reach the quarantine-filtering branch in `_check_v2._compare` at all, so it genuinely needs
# no counter here.
assert (set(_V2_METRIC_KEYS) & QUARANTINABLE_METRICS) <= _V2_DENOMINATOR_COUNTERS.keys(), (
    "every QUARANTINABLE _V2_METRIC_KEYS entry needs a _V2_DENOMINATOR_COUNTERS entry "
    "(DEBT-081(a))"
)


def _check(
    metrics: Metrics,
    results: list[ItemResult] | None = None,
    quarantine_by_metric: dict[str, set[str]] | None = None,
) -> list[str]:
    """``results``/``quarantine_by_metric`` (T15.17.1, both optional for pre-existing callers
    that only ever check metrics with no quarantine involved): for a key present in
    ``quarantine_by_metric``, the item ids named are removed from BOTH the numerator and the
    denominator of THAT metric alone (recomputed from ``results`` with those items filtered
    out) before it is compared to its threshold/baseline -- every other metric still sees the
    full ``results`` list, including those same items. Since :func:`load_quarantine` only ever
    admits metrics in :data:`QUARANTINABLE_METRICS`, a deterministic key like
    ``retrieval_recall``/``correct_abstention`` never appears in ``quarantine_by_metric``.

    DA finding 1: if filtering empties a metric's own denominator (it was non-zero before
    quarantine), this fails with ``quarantine-empties-metric`` instead of letting the
    recomputed value fall through to ``_ratio``'s vacuous-1.0 default."""
    results = results or []
    quarantine_by_metric = quarantine_by_metric or {}
    failures: list[str] = []
    thresholds = _load_json(THRESHOLDS_PATH)
    baseline = _load_json(BASELINE_PATH)
    values = metrics.as_dict()
    for key in _METRIC_KEYS:
        quarantined_ids = quarantine_by_metric.get(key, set())
        if quarantined_ids:
            filtered = [r for r in results if r.id not in quarantined_ids]
            denom_counter = _V1_DENOMINATOR_COUNTERS.get(key)
            if denom_counter is not None:
                unfiltered_denom = denom_counter(results)
                filtered_denom = denom_counter(filtered)
                if unfiltered_denom > 0 and filtered_denom == 0:
                    failures.append(
                        f"quarantine-empties-metric: {key} denominator is 0 after quarantine "
                        f"filtering (was {unfiltered_denom}, removed {sorted(quarantined_ids)})"
                    )
                    continue
            value = float(compute_metrics(filtered).as_dict()[key])
        else:
            value = float(values[key])
        floor = thresholds.get(key)
        if floor is not None and value < floor:
            failures.append(f"{key}={value:.3f} < threshold {floor:.3f}")
        base = baseline.get(key)
        if base is not None and value < base - _REGRESSION_EPSILON:
            failures.append(f"{key}={value:.3f} regressed below baseline {base:.3f}")
    judge_failure = _judge_validation_failure()
    if judge_failure:
        failures.append(judge_failure)
    return failures


def _load_json_any(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def _check_v2(
    metrics: DialogueMetrics,
    results: list[DialogueTurnResult] | None = None,
    quarantine_by_metric: dict[str, set[str]] | None = None,
) -> tuple[list[str], list[str]]:
    """Compare golden-set v2 metrics to the plan's floors (``golden_set_v2_floors.json``).

    Returns ``(info_lines, failures)``. **T14.2.8 (block 14-C2): enforcement is PER METRIC**,
    via the floors file's ``enforce`` object (``{"<metric>": true|false}``) — superseding
    14-A2's single global ``enforce_now`` boolean (kept in the file only as a human-readable
    note of when enforcement started, no longer read by this function). A metric's floor only
    becomes a real FAIL when its OWN ``enforce.<metric>`` is ``true`` AND it is currently below
    its floor; a metric with ``enforce.<metric>: false`` is still PRINTED (so every gap stays
    visible every run) but can never fail the gate. This lets the plan's "floors apply from
    14.2" stay literally true (every floor IS being checked, right now) while a floor this
    block's own measured numbers do not yet meet is recorded, not silently lowered — see the
    ADR's "14-C2 decision" for which floors that is this run.

    ``quarantine_by_metric`` (T15.17.1): same convention as :func:`_check` -- a key present
    there names golden-set v2 TURN ids (:func:`_v2_turn_id`) to remove from both the
    numerator and the denominator of that one rate metric, recomputed from ``results``.

    DA finding 1: same ``quarantine-empties-metric`` guard as :func:`_check` -- if filtering
    empties a metric's own denominator (it was non-zero before quarantine), this fails
    instead of letting the recomputed value fall through to ``_ratio``'s vacuous-1.0 default.
    """
    floors = _load_json_any(V2_FLOORS_PATH)
    enforce_map: dict[str, Any] = floors.get("enforce", {})
    results = results or []
    quarantine_by_metric = quarantine_by_metric or {}
    values = metrics.as_dict()
    info: list[str] = []
    failures: list[str] = []

    def _compare(key: str, floor_key: str | None = None, *, higher_is_better: bool) -> None:
        floor_key = floor_key or key
        quarantined_ids = quarantine_by_metric.get(key, set())
        if quarantined_ids:
            filtered = [r for r in results if _v2_turn_id(r) not in quarantined_ids]
            denom_counter = _V2_DENOMINATOR_COUNTERS.get(key)
            if denom_counter is not None:
                unfiltered_denom = denom_counter(results)
                filtered_denom = denom_counter(filtered)
                if unfiltered_denom > 0 and filtered_denom == 0:
                    failures.append(
                        f"quarantine-empties-metric: {key} denominator is 0 after quarantine "
                        f"filtering (was {unfiltered_denom}, removed {sorted(quarantined_ids)})"
                    )
                    info.append(
                        f"  {key}: quarantine emptied the denominator "
                        f"(was {unfiltered_denom}) -- FAIL"
                    )
                    return
            value = compute_dialogue_metrics(filtered).as_dict().get(key)
        else:
            value = values.get(key)
        floor = floors.get(floor_key)
        if value is None or floor is None:
            return
        met = float(value) >= float(floor) if higher_is_better else float(value) <= float(floor)
        sign = ">=" if higher_is_better else "<="
        enforced = bool(enforce_map.get(key, False))
        status = "OK" if met else ("FAIL (enforced)" if enforced else "below floor (recorded)")
        info.append(f"  {key}: {value:.3f} (floor {sign} {float(floor):.3f}) {status}")
        if enforced and not met:
            failures.append(f"{key}={value:.3f} does not meet floor {sign} {float(floor):.3f}")

    for key in _V2_METRIC_KEYS:
        _compare(key, higher_is_better=True)
    for key in _V2_LATENCY_KEYS:
        _compare(key, higher_is_better=False)
    _compare("router_p95_s", _V2_ROUTER_LATENCY_FLOOR_KEY, higher_is_better=False)
    return info, failures


# --- P3 deterministic checks (T15.17.3, closes DEBT-066) -----------------------------------
#
# Rule-based, never an LLM call, so never quarantinable (NEVER_QUARANTINABLE_METRICS names
# these explicitly above) -- run unconditionally on every answerable, non-abstained
# item/turn, independent of the judge-based `_check`/`_check_v2` metrics above. A bare "[1]"
# answer fails here on every single run (nothing here is non-deterministic), which is this
# row's own Done-when.
def _deterministic_failures(results: list[ItemResult], items: list[GoldenItem]) -> list[str]:
    items_by_id = {item.id: item for item in items}
    failures: list[str] = []
    for result in results:
        if not result.answerable or result.abstained:
            continue
        item = items_by_id.get(result.id)
        required_facts = item.required_facts if item else ()
        for issue in check_item(
            result.answer_text,
            abstained=False,
            n_chunks=len(result.retrieved_docs),
            required_facts=required_facts,
        ):
            failures.append(f"deterministic[{result.id}]: {issue}")
    return failures


def _deterministic_failures_v2(
    results: list[DialogueTurnResult], dialogues: list[Dialogue]
) -> list[str]:
    turns_by_key = {
        (dialogue.id, index): turn
        for dialogue in dialogues
        for index, turn in enumerate(dialogue.turns)
    }
    failures: list[str] = []
    for result in results:
        if not result.answerable or result.abstained:
            continue
        turn = turns_by_key.get((result.dialogue_id, result.turn_index))
        required_facts = turn.required_facts if turn else ()
        for issue in check_item(
            result.reply_text,
            abstained=False,
            n_chunks=len(result.retrieved_docs),
            required_facts=required_facts,
        ):
            failures.append(f"deterministic[{_v2_turn_id(result)}]: {issue}")
    return failures


# --- T15.19.3 (abstain-contract, DEC-092/118): abstention reason codes ---------------------
#
# Unlike `_deterministic_failures`/`_deterministic_failures_v2` above, these two run over
# EVERY result (never skipped on `result.abstained` -- an abstention is exactly the thing
# being checked) but are themselves a no-op for any item/turn whose fixture names no
# `expected_abstention_reason` (every pre-existing item) -- see
# `rag_app.eval.deterministic.check_abstention_reason`'s own docstring.
def _abstention_reason_failures(results: list[ItemResult], items: list[GoldenItem]) -> list[str]:
    items_by_id = {item.id: item for item in items}
    failures: list[str] = []
    for result in results:
        item = items_by_id.get(result.id)
        expected = item.expected_abstention_reason if item else None
        for issue in check_abstention_reason(
            abstained=result.abstained, reason=result.abstention_reason, expected_reason=expected
        ):
            failures.append(f"abstention-reason[{result.id}]: {issue}")
    return failures


def _abstention_reason_failures_v2(
    results: list[DialogueTurnResult], dialogues: list[Dialogue]
) -> list[str]:
    turns_by_key = {
        (dialogue.id, index): turn
        for dialogue in dialogues
        for index, turn in enumerate(dialogue.turns)
    }
    failures: list[str] = []
    for result in results:
        turn = turns_by_key.get((result.dialogue_id, result.turn_index))
        expected = turn.expected_abstention_reason if turn else None
        for issue in check_abstention_reason(
            abstained=result.abstained, reason=result.abstention_reason, expected_reason=expected
        ):
            failures.append(f"abstention-reason[{_v2_turn_id(result)}]: {issue}")
    return failures


# --- Per-item exam artefacts (T15.17.4) -----------------------------------------------------
#
# One JSON file per item/turn per run, self-sufficient for diagnosis (question, answer,
# scores, judge verdicts, the environment hash) -- its own Done-when is that a failed item
# can be diagnosed from this file ALONE, without re-running anything. Overwritten every run
# (git-ignored), same convention as RESULTS_PATH/V2_RESULTS_PATH above.
_UNSAFE_ARTEFACT_CHARS = re.compile(r"[^A-Za-z0-9._-]")


def _artefact_filename(item_id: str) -> str:
    """A filesystem-safe name derived from an item/turn id (v2 ids contain '#', never safe
    on every OS as-is) -- never anything but [A-Za-z0-9._-], so this can never escape
    ``ARTEFACTS_DIR`` or collide with a reserved name regardless of what an item id
    contains."""
    safe = _UNSAFE_ARTEFACT_CHARS.sub("_", item_id)
    return f"{safe}.json"


def _expected_artefact_filenames(items: list[GoldenItem], dialogues: list[Dialogue]) -> set[str]:
    """Every filename THIS run is about to write (T15.17.7, DA-exam-v2-gate-1) -- computed
    from the golden-set definitions themselves (``items``/``dialogues``), never from the
    results, so an id removed/renamed from ``eval/golden_set.jsonl``/``golden_set_v2.jsonl``
    is simply absent from this set on the very next run."""
    names = {_artefact_filename(item.id) for item in items}
    names.update(
        _artefact_filename(f"{dialogue.id}#{index}")
        for dialogue in dialogues
        for index in range(len(dialogue.turns))
    )
    return names


def _prune_stale_artefacts(directory: Path, expected_filenames: set[str]) -> None:
    """Delete any file in ``directory`` that is not one of THIS run's own artefact files (DA-
    exam-v2-gate-1): without this, a file for an id removed/renamed from the golden set across
    a later block is never deleted -- ``eval/artefacts/`` (git-ignored, so never caught by a
    diff) accumulates stale files indefinitely and can mislead a future diagnosis.

    Guarded against path mistakes: never recurses into a subdirectory, never removes anything
    but a plain file, never removes ``directory`` itself, and is a silent no-op when
    ``directory`` does not exist yet (nothing to prune on the very first run)."""
    if not directory.exists():
        return
    for entry in directory.iterdir():
        if entry.is_file() and entry.name not in expected_filenames:
            entry.unlink()


def _env_hash(exam_env: ExamEnv | None) -> str:
    """A short, stable fingerprint of the exam environment (T15.17.4's "env hash") -- loaded
    from ``eval/exam_env.toml`` (T15.17.2); ``"unknown"`` when the manifest is missing or
    malformed so writing artefacts never depends on `exam-env`'s own gate step having run
    first (``--only eval`` alone must keep working, same backward-compatibility rule as
    every other optional field in this module)."""
    import hashlib

    if exam_env is None:
        return "unknown"
    raw = (
        f"{exam_env.model_name}|{exam_env.model_digest}|{exam_env.engine}|"
        f"{exam_env.num_parallel}|{exam_env.temperature}"
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _active_corpus_version_or_none(session: Session) -> int | None:
    """Best-effort: this resolves cache-provenance metadata, not gate logic -- a
    ``session`` double without a real ``execute`` (several pre-existing gate tests use a
    minimal ``_NullSession`` stub that never touches a real DB) must never crash the gate.
    ``None`` just makes ``rag_app.eval.shadow``'s cache-freshness check miss and re-run the
    active side, the safe direction, never a silent trust of stale data."""
    try:
        return get_active_corpus_version(session)
    except Exception:
        return None


def _active_model_identity() -> str:
    """The model that answered THIS run's items -- ``Settings.llm_model`` (the ``LLM_MODEL``
    env var), read fresh on every call (``get_settings()`` is uncached, see its own
    docstring) so this reflects whatever a caller set up right before invoking ``main()``.
    Written into the results provenance below so a consumer
    (``rag_app.eval.shadow._cache_is_fresh``) can tell a cached run was produced by the SAME
    model it is about to trust as "the active model's last real run", never a CANDIDATE's --
    ``rag_app.models_catalog.exam_gate.run_model_exam`` overrides ``LLM_MODEL`` for the
    duration of one candidate exam and (separately) calls this module's ``main()`` with its
    own explicit ``results_path``/``v2_results_path`` so a candidate run never even writes to
    this module's default files."""
    return get_settings().llm_model


def golden_set_sha256(path: Path) -> str:
    """Full sha256 hex digest of a golden-set file's raw bytes -- cache-provenance metadata
    written into ``results.json``/``golden_set_v2_results.json`` so a
    consumer (``rag_app.eval.shadow``) can tell a cached run was measured against the SAME
    golden-set content, not just the same filename. Public (no leading underscore): imported
    directly by ``rag_app.eval.shadow``."""
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_results_provenance(
    *,
    corpus_version: int | None,
    golden_sha256: str,
    golden_v2_sha256: str,
    verdict: str,
    active_model: str,
    results_path: Path,
    v2_results_path: Path,
) -> None:
    """Patches ``corpus_version``/the two golden-set hashes/``verdict``/``active_model`` into
    the payloads already written to ``results_path``/``v2_results_path`` (explicit
    parameters, never the module-level ``RESULTS_PATH``/``V2_RESULTS_PATH`` globals directly
    -- see ``main()``'s own docstring for why: this makes two concurrent ``main()`` calls in
    the same process, each with its own paths, genuinely independent, never a race over one
    shared mutable module attribute) -- read back from disk rather than threaded through every
    early-return branch in ``main()``, so this always reflects the actual verdict of THIS run
    regardless of which return point was taken. ``verdict`` is ``"update-baseline"`` (never
    ``"PASS"``) when ``--update-baseline`` skipped the real checks, so a stale/incomplete run
    is never mistaken for a passing one by a consumer (``rag_app.eval.shadow``) that only
    trusts ``verdict == "PASS"``. ``active_model`` is the model identity
    (``_active_model_identity()``) a consumer must also match before trusting the cache -- a
    cache written for a different model (e.g. a candidate exam that, for whatever reason, is
    not writing to its own isolated path) can never be mistaken for the active model's."""
    for path in (results_path, v2_results_path):
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload["corpus_version"] = corpus_version
        payload["golden_set_sha256"] = golden_sha256
        payload["golden_set_v2_sha256"] = golden_v2_sha256
        payload["verdict"] = verdict
        payload["active_model"] = active_model
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _write_v1_artefacts(
    directory: Path,
    items: list[GoldenItem],
    results: list[ItemResult],
    env_hash: str,
) -> None:
    """Looked up by id (never a positional pairing) -- robust to a test fixture that
    monkeypatches ``evaluate()``'s return value independently of ``load_golden_set`` (several
    pre-existing tests in ``test_eval_gate_quarantine.py`` do exactly this). In the real
    pipeline every result's id always IS one of ``items``' own ids (``runner.evaluate``
    constructs one ``ItemResult`` per input ``GoldenItem``, same id); a result whose id is not
    found still gets an artefact, just with ``question``/``ground_truth`` as ``None`` rather
    than crashing the whole eval run over a diagnostic-only file."""
    directory.mkdir(parents=True, exist_ok=True)
    items_by_id = {item.id: item for item in items}
    for result in results:
        item = items_by_id.get(result.id)
        deterministic = (
            []
            if not result.answerable or result.abstained
            else check_item(
                result.answer_text,
                abstained=False,
                n_chunks=len(result.retrieved_docs),
                required_facts=item.required_facts if item else (),
            )
        )
        row = {
            "id": result.id,
            "kind": "v1",
            "question": item.question if item else None,
            "ground_truth": item.ground_truth if item else None,
            "expected_doc": result.expected_doc,
            "answerable": result.answerable,
            "retrieved_docs": result.retrieved_docs,
            "answer_text": result.answer_text,
            "abstained": result.abstained,
            "abstention_reason": result.abstention_reason,
            "grounded": result.grounded,
            "correct": result.correct,
            "deterministic_failures": deterministic,
            "env_hash": env_hash,
            # See rag_app.eval.trace.build_retrieval_trace's own docstring -- already a
            # plain dict (or None), so no extra serialisation step is needed here.
            "trace": result.trace,
        }
        _write_artefact_file(directory / _artefact_filename(result.id), row)


def _write_artefact_file(path: Path, row: dict[str, Any]) -> None:
    """Writes one per-item artefact JSON file -- an OSError here (the retrieval trace field
    makes this write bigger, and bigger makes a disk-full/permission failure more likely to
    actually happen) is logged and swallowed, never raised: this file is diagnostic-only
    (same "never crash the whole eval run over a diagnostic-only file" principle already
    documented on `_write_v1_artefacts` above for a missing golden-set id) -- the exam's own
    scores are already computed and written before this function is ever called, so a failed
    artefact write must never take the real verdict down with it."""
    try:
        path.write_text(json.dumps(row, indent=2, sort_keys=True), encoding="utf-8")
    except OSError:
        logger.warning("could not write exam artefact %s", path, exc_info=True)


def _write_v2_artefacts(
    directory: Path,
    dialogues: list[Dialogue],
    results: list[DialogueTurnResult],
    env_hash: str,
) -> None:
    """Looked up by ``(dialogue_id, turn_index)`` (never a positional pairing) -- same
    robustness rationale as :func:`_write_v1_artefacts` above; ``DialogueTurnResult`` already
    carries both fields, so this needs no new one."""
    directory.mkdir(parents=True, exist_ok=True)
    turns_by_key = {
        (dialogue.id, index): (dialogue, turn)
        for dialogue in dialogues
        for index, turn in enumerate(dialogue.turns)
    }
    for result in results:
        found = turns_by_key.get((result.dialogue_id, result.turn_index))
        dialogue, turn = found if found else (None, None)
        deterministic = (
            []
            if not result.answerable or result.abstained
            else check_item(
                result.reply_text,
                abstained=False,
                n_chunks=len(result.retrieved_docs),
                required_facts=turn.required_facts if turn else (),
            )
        )
        turn_id = _v2_turn_id(result)
        row = {
            "id": turn_id,
            "kind": "v2",
            "dialogue_id": result.dialogue_id,
            "turn_index": result.turn_index,
            "message": turn.message if turn else None,
            "ground_truth": turn.ground_truth if turn else None,
            "expected_intent": result.expected_intent,
            "observed_intent": result.observed_intent,
            "expected_doc": result.expected_doc,
            "answerable": result.answerable,
            "retrieved_docs": result.retrieved_docs,
            "reply_text": result.reply_text,
            "abstained": result.abstained,
            "abstention_reason": result.abstention_reason,
            "correct": result.correct,
            "clarified": result.clarified,
            "abstention_no_claims": result.abstention_no_claims,
            "deterministic_failures": deterministic,
            "latency_s": result.latency_s,
            "router_latency_s": result.router_latency_s,
            "env_hash": env_hash,
            "trace": result.trace,
        }
        _write_artefact_file(directory / _artefact_filename(turn_id), row)


def main(
    argv: list[str] | None = None,
    *,
    results_path: Path | None = None,
    v2_results_path: Path | None = None,
) -> int:
    """Run the eval gate. ``results_path``/``v2_results_path`` default to the module-level
    ``RESULTS_PATH``/``V2_RESULTS_PATH`` globals (read at call time, so an existing caller or
    test that monkeypatches those module attributes keeps working unchanged) -- but a caller
    that passes them explicitly (``rag_app.models_catalog.exam_gate.run_model_exam`` does,
    for a candidate model's own isolated results files) gets genuine per-call isolation: two
    concurrent ``main()`` calls with different explicit paths in the SAME process never share
    any mutable state, unlike monkeypatching a module attribute (which both calls would see)."""
    results_path = results_path if results_path is not None else RESULTS_PATH
    v2_results_path = v2_results_path if v2_results_path is not None else V2_RESULTS_PATH
    parser = argparse.ArgumentParser(description="Run the RAG evaluation gate.")
    parser.add_argument("--golden", type=Path, default=DEFAULT_GOLDEN_SET)
    parser.add_argument(
        "--update-baseline",
        action="store_true",
        help="write current metrics to baseline_metrics.json (establish/refresh baseline)",
    )
    parser.add_argument(
        "--require-stack",
        action="store_true",
        help="fail (instead of skipping) when Postgres/Ollama are not reachable (gate --full)",
    )
    parser.add_argument(
        "--update-v2-baseline",
        action="store_true",
        help=(
            "force-rewrite eval/golden_set_v2_baseline.json even if it already exists "
            "(the 'before' baseline is otherwise written once, the first time this file "
            "is missing, and never silently overwritten afterwards)"
        ),
    )
    parser.add_argument(
        "--max-eur",
        type=float,
        default=None,
        help=(
            "T15.4.8 (DEBT-070): EUR cost cap, enforced ONLY if LLM_PROVIDER=azure_openai "
            "(a no-op on the normal free local Ollama path); default "
            "Settings.adversarial_eval_max_eur"
        ),
    )
    args = parser.parse_args(argv)

    # T15.17.1 (DEC-090 D1 = A): validated before anything else -- cheap, needs no stack, and
    # a malformed/disallowed quarantine file must never silently pass the gate just because
    # the stack happened to be unreachable.
    try:
        # Reads the module-level name (not a bound default) so a test can monkeypatch
        # ``gate.QUARANTINE_PATH`` and have this call see it.
        quarantine_entries = load_quarantine(QUARANTINE_PATH)
    except QuarantineError as exc:
        print(f"eval gate: FAIL — {exc}")
        return 1

    # T15.16.1 (block 15-model-be): same "cheap, needs no stack" validation as the
    # quarantine file above -- a model catalogue entry that claims eval_passed=true with no
    # evidence must fail the REAL gate, not merely a unit test (see
    # rag_app.models_catalog.catalog.validate_catalogue_eval_claims's own docstring).
    # Same discipline for a min-specs/performance figure with no evidence of where it came
    # from (validate_catalogue_performance_claims).
    try:
        catalogue_entries = load_catalogue()
        catalogue_failures = validate_catalogue_eval_claims(
            catalogue_entries
        ) + validate_catalogue_performance_claims(catalogue_entries)
    except CatalogueError as exc:
        print(f"eval gate: FAIL — {exc}")
        return 1

    if not _stack_available():
        if args.require_stack:
            settings = get_settings()
            print(
                "eval gate: FAIL — stack not reachable (Postgres or Ollama at"
                f" {settings.ollama_host}); start it or fix OLLAMA_HOST / DATABASE_URL"
            )
            return 1
        print("eval gate: SKIP (Postgres/Ollama not reachable)")
        return 0

    max_eur = args.max_eur if args.max_eur is not None else get_settings().adversarial_eval_max_eur
    cost_guard = _azure_cost_guard_or_none(max_eur)
    items = load_golden_set(args.golden)
    # Provenance written into results.json/golden_set_v2_results.json below, so a consumer
    # (`rag_app.eval.shadow`) can tell a cached run matches the CURRENT corpus version, the
    # CURRENT golden-set content and the CURRENT active model before trusting it, instead of
    # trusting any file that happens to be on disk.
    golden_sha256 = golden_set_sha256(args.golden)
    golden_v2_sha256 = golden_set_sha256(DEFAULT_GOLDEN_SET_V2)
    active_model = _active_model_identity()
    session_factory = make_session_factory()
    try:
        with _patched_azure_calls(cost_guard):
            with session_factory() as session:
                results = evaluate(session, items)
                corpus_version = _active_corpus_version_or_none(session)
    except CostCapExceeded as exc:
        print(f"eval gate: FAIL — {exc}")
        return 1
    metrics = compute_metrics(results)

    EVAL_DIR.mkdir(parents=True, exist_ok=True)
    # A caller-supplied `results_path` may be nested deeper than EVAL_DIR itself (e.g. a
    # candidate's own `eval/candidates/<id>/` subdirectory) -- its own parent is created
    # separately rather than assumed to already exist.
    results_path.parent.mkdir(parents=True, exist_ok=True)
    v1_payload: dict[str, Any] = {
        "metrics": metrics.as_dict(),
        "items": [vars(r) for r in results],
    }
    results_path.write_text(json.dumps(v1_payload, indent=2), encoding="utf-8")

    print("eval metrics:")
    for key, value in metrics.as_dict().items():
        print(f"  {key}: {value}")

    # Golden set v2 (T14.0.4/T14.0.5): same session/stack, a separate fixture and metrics —
    # never affects the v1 pass/fail below (see the module docstring and _check_v2).
    dialogues = load_dialogues(DEFAULT_GOLDEN_SET_V2)
    try:
        with _patched_azure_calls(cost_guard):
            with session_factory() as v2_session:
                v2_results = evaluate_dialogues(v2_session, dialogues)
                # T-corpus-eval-process (DEC-151 Q2): resolve version-scoped labels against
                # the SAME corpus version `evaluate_dialogues` just searched, so the
                # deterministic/abstention-reason checks and artefacts below agree with it
                # (see `_effective_dialogues`'s own docstring).
                dialogues = _effective_dialogues(v2_session, dialogues, corpus_version=None)
    except CostCapExceeded as exc:
        print(f"eval gate: FAIL — {exc}")
        return 1
    v2_metrics = compute_dialogue_metrics(v2_results)

    v2_results_path.parent.mkdir(parents=True, exist_ok=True)
    v2_payload: dict[str, Any] = {
        "metrics": v2_metrics.as_dict(),
        "turns": [vars(r) for r in v2_results],
    }
    v2_results_path.write_text(json.dumps(v2_payload, indent=2), encoding="utf-8")
    print("\ngolden set v2 metrics (per-metric floor enforcement -- see the ADR):")
    for key, value in v2_metrics.as_dict().items():
        print(f"  {key}: {value}")

    # T15.17.1 (DEC-090 D1 = A): quarantine status is printed (attribution stays visible —
    # the item was run and its raw result is already in the metrics/JSON above) and applied
    # BEFORE the floor comparison below, so "vs floors" already reflects the quarantine-
    # adjusted value for any metric that has an active entry.
    now = dt.datetime.now(dt.UTC)
    active_quarantine, expired_quarantine = _split_quarantine(quarantine_entries, now)
    _print_quarantine_status(quarantine_entries, expired_quarantine, now)
    quarantine_by_metric = _quarantined_ids_by_metric(active_quarantine)

    v2_info, v2_failures = _check_v2(v2_metrics, v2_results, quarantine_by_metric)
    if v2_info:
        print("vs floors:")
        for line in v2_info:
            print(line)

    # The v2 "before" baseline (T14.0.5) is written once, the first time this file does not
    # exist yet (this run), or any time ``--update-v2-baseline`` is passed explicitly — never
    # silently overwritten on every routine run, same discipline as v1's ``--update-baseline``.
    if not V2_BASELINE_PATH.exists() or args.update_v2_baseline:
        V2_BASELINE_PATH.write_text(json.dumps(v2_metrics.as_dict(), indent=2), encoding="utf-8")
        print(f"golden set v2 baseline written -> {V2_BASELINE_PATH}")

    # T15.17.4: one artefact file per item/turn, always written (even on --update-baseline) --
    # best-effort env_hash: a missing/malformed eval/exam_env.toml never fails THIS gate (the
    # `exam-env` step is the one responsible for failing on a bad manifest); `--only eval`
    # alone, without `exam-env`, must keep working exactly as before T15.17.2 existed.
    try:
        exam_env: ExamEnv | None = load_exam_env(EXAM_ENV_PATH)
    except ExamEnvError:
        exam_env = None
    env_hash = _env_hash(exam_env)
    # Read the module-level name (not the precomputed ARTEFACTS_DIR constant captured at
    # import time) so a test that monkeypatches ``gate.EVAL_DIR`` (several pre-existing tests
    # in test_eval_gate_quarantine.py do) redirects artefact writes too, never the real
    # eval/artefacts/ directory in the repo.
    artefacts_dir = EVAL_DIR / "artefacts"
    # DA-exam-v2-gate-1 / T15.17.7: clear stale per-item files (an id removed/renamed from the
    # golden set since the last run) BEFORE writing this run's own files below.
    _prune_stale_artefacts(artefacts_dir, _expected_artefact_filenames(items, dialogues))
    _write_v1_artefacts(artefacts_dir, items, results, env_hash)
    _write_v2_artefacts(artefacts_dir, dialogues, v2_results, env_hash)

    if args.update_baseline:
        BASELINE_PATH.write_text(json.dumps(metrics.as_dict(), indent=2), encoding="utf-8")
        print(f"baseline updated -> {BASELINE_PATH}")
        _write_results_provenance(
            corpus_version=corpus_version,
            golden_sha256=golden_sha256,
            golden_v2_sha256=golden_v2_sha256,
            verdict="update-baseline",
            active_model=active_model,
            results_path=results_path,
            v2_results_path=v2_results_path,
        )
        return 0

    failures = (
        _check(metrics, results, quarantine_by_metric)
        + v2_failures
        + _deterministic_failures(results, items)
        + _deterministic_failures_v2(v2_results, dialogues)
        + _abstention_reason_failures(results, items)
        + _abstention_reason_failures_v2(v2_results, dialogues)
        + catalogue_failures
    )
    for entry in expired_quarantine:
        age = now - entry.expires_at
        failures.append(
            f"quarantine-expired: {entry.id} (metric {entry.metric}, {entry.debt_row}) "
            f"expired {age.total_seconds() / 86400:.1f} day(s) ago"
        )
    if failures:
        print("\nEVAL GATE: FAIL")
        for failure in failures:
            print(f"  - {failure}")
        _write_results_provenance(
            corpus_version=corpus_version,
            golden_sha256=golden_sha256,
            golden_v2_sha256=golden_v2_sha256,
            verdict="FAIL",
            active_model=active_model,
            results_path=results_path,
            v2_results_path=v2_results_path,
        )
        return 1
    print("\nEVAL GATE: PASS")
    _write_results_provenance(
        corpus_version=corpus_version,
        golden_sha256=golden_sha256,
        golden_v2_sha256=golden_v2_sha256,
        verdict="PASS",
        active_model=active_model,
        results_path=results_path,
        v2_results_path=v2_results_path,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
