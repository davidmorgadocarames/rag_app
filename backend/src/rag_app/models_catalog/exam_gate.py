"""The per-model exam runner: the golden-set v2 exam (``rag_app.eval.gate``)
examines ONE globally configured model (``rag_app.config.Settings.llm_model`` / the
``LLM_MODEL`` environment variable) -- there was no way to run that SAME exam against a
different catalogue entry before this module existed. Running it against another model needs
only a temporary override of that one setting around the existing exam, never a second
judge/scorer or a copy of the floor numbers (:func:`run_model_exam` reuses
``rag_app.eval.gate.main`` as-is).

A CANDIDATE model's exam must never be mistaken for the ACTIVE model's own last real gate
run -- ``rag_app.eval.shadow`` trusts ``eval/results.json``/``eval/golden_set_v2_results.json``
as exactly that (``corpus-change`` skill step 3). :func:`run_model_exam` therefore computes a
candidate-only subdirectory for its own results (``eval/candidates/<slug>-<hash of the raw
model id>/``, see :func:`_candidate_results_dir`) and passes it to ``gate.main()`` as EXPLICIT
``results_path``/``v2_results_path`` arguments -- never by mutating
``gate.RESULTS_PATH``/``gate.V2_RESULTS_PATH`` (a module-level, process-wide attribute two
concurrent calls in the same process would otherwise race over). Two candidate exams --
or a candidate exam and a real active-model gate run -- can therefore run at the same time in
the same process and never share a file, let alone a mutable global. The directory name's hash
suffix is derived from the RAW model id (never just the sanitised slug), so two different ids
that happen to sanitise to the same slug still get two different directories, and the slug
itself can never contain ``.``/``..``/``/`` at all (see the function's own docstring) --
``_candidate_results_dir`` also asserts the resolved directory is inside the resolved
candidates root before returning it, failing closed rather than ever writing outside that
root. ``gate.py`` also writes the active run's own model identity into its provenance
(``_write_results_provenance``'s ``active_model`` field, checked by
``rag_app.eval.shadow._cache_is_fresh``) as a second, independent safeguard against the same
mix-up.

On a FAILED exam the model is retired -- the ``models:retire:<id>`` switch
(``rag_app.switches.store``), never the catalogue YAML itself, which stays a reviewed,
human-changed-only file (see ``rag_app.models_catalog.catalog``'s own docstring) -- and a
security alert is recorded (``rag_app.alerts.events``) so the existing alert-mail path
(``rag_app.alerts.service.process_pending_alerts``) picks it up. A PASSED exam never touches
the switch: only a person clears a retire, whether it was set by a human or by this module,
so the two are deliberately indistinguishable to anyone reading the switch panel.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy.orm import Session

from rag_app.alerts.events import record_security_event
from rag_app.switches.store import models_retire_id, set_switch

from .catalog import ModelEntry

ExamRunner = Callable[[], int]

EXAM_FAILED_KIND = "model_exam_failed"


@dataclass(frozen=True)
class ExamOutcome:
    model_id: str
    passed: bool
    exit_code: int


@contextmanager
def _llm_model_override(engine_model_name: str) -> Iterator[None]:
    """Points the exam at ``engine_model_name`` for the duration of the call, then restores
    whatever ``LLM_MODEL`` held before -- never a permanent process-wide change (a later
    caller in the same process must see the original value again)."""
    previous = os.environ.get("LLM_MODEL")
    os.environ["LLM_MODEL"] = engine_model_name
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("LLM_MODEL", None)
        else:
            os.environ["LLM_MODEL"] = previous


# Only letters/digits/underscore/hyphen survive into the slug -- in particular NEVER "." or
# "/", so the slug alone can never spell "." or ".." or introduce a path separator, however
# the raw model id is spelled.
_UNSAFE_SLUG_CHARS = re.compile(r"[^A-Za-z0-9_-]")
_MAX_SLUG_LEN = 60


def _candidate_results_dir(model_id: str) -> Path:
    """A filesystem-safe, collision-resistant, traversal-proof directory for one candidate
    model's own exam results (``eval/candidates/<slug>-<hash>/``) -- never the active model's
    own ``eval/results.json``/``eval/golden_set_v2_results.json`` (see the module docstring).

    ``<hash>`` is 12 hex characters of the RAW ``model_id``'s own sha256 -- always present
    (never dropped, even when the slug is non-empty), so two different ids that happen to
    sanitise to the same (or an empty) slug still land in two different directories, and the
    slug portion can never equal the whole name on its own. The slug itself is capped at
    :data:`_MAX_SLUG_LEN` characters (an arbitrarily long/adversarial id must never produce an
    arbitrarily long path) and, after sanitising, can contain no ``.`` or ``/`` at all -- so it
    can never spell ``.``/``..`` or add a path component, regardless of input (an empty
    ``model_id`` is), case covered too). As a final, independent safety net (fail closed, never
    trust the construction above alone): the resolved directory is asserted to be inside the
    resolved ``eval/candidates`` root before being returned."""
    from rag_app.eval import gate

    digest = hashlib.sha256(model_id.encode("utf-8")).hexdigest()[:12]
    slug = _UNSAFE_SLUG_CHARS.sub("_", model_id).strip("_")[:_MAX_SLUG_LEN] or "id"
    candidates_root = (gate.EVAL_DIR / "candidates").resolve()
    candidate_dir = (candidates_root / f"{slug}-{digest}").resolve()
    if candidate_dir != candidates_root and candidates_root not in candidate_dir.parents:
        raise ValueError(f"candidate results dir {candidate_dir} escaped {candidates_root}")
    return candidate_dir


def run_model_exam(entry: ModelEntry, *, runner: ExamRunner | None = None) -> ExamOutcome:
    """Runs the golden-set v2 exam against ``entry``'s own engine/model (never whatever is
    globally configured) and reports pass/fail. ``runner`` defaults to ``None``, meaning: call
    the real exam's own CLI entry point with THIS candidate's own isolated results paths
    (``gate.main([], results_path=..., v2_results_path=...)``, built fresh for this call --
    never a shared default bound once at import time, since the paths differ per ``entry``).
    A test passes its own zero-argument ``runner`` (the pre-existing ``ExamRunner = Callable[[],
    int]`` contract, unchanged) so the env-override and pass/fail mapping here are checked
    without a live model; such a test observes the isolated paths independently, by calling
    :func:`_candidate_results_dir` itself, rather than through ``runner``'s own signature."""
    candidate_dir = _candidate_results_dir(entry.id)
    results_path = candidate_dir / "results.json"
    v2_results_path = candidate_dir / "golden_set_v2_results.json"

    if runner is None:

        def _isolated_default_runner() -> int:
            from rag_app.eval import gate

            return gate.main([], results_path=results_path, v2_results_path=v2_results_path)

        active_runner: ExamRunner = _isolated_default_runner
    else:
        active_runner = runner

    with _llm_model_override(entry.engine_model_name):
        exit_code = active_runner()
    return ExamOutcome(model_id=entry.id, passed=exit_code == 0, exit_code=exit_code)


def apply_exam_outcome(
    session: Session, outcome: ExamOutcome, *, report: str, exam_date: str
) -> None:
    """On a failed exam: retires the model (the switch, never the catalogue file) and records
    a security alert. On a passed exam: does nothing -- in particular, never clears an
    existing retire switch (see the module docstring for why). The caller commits, same
    contract as every other ``rag_app.switches.store``/``rag_app.alerts.events`` write."""
    if outcome.passed:
        return
    set_switch(
        session,
        switch_id=models_retire_id(outcome.model_id),
        category="models",
        mode="on",
        admin_user_id=None,
        reason=f"auto-retired: exam failed (exit {outcome.exit_code}), report {report}",
    )
    record_security_event(
        session,
        kind=EXAM_FAILED_KIND,
        dedup_key=f"{EXAM_FAILED_KIND}:{outcome.model_id}:{exam_date}",
        detail=f"model {outcome.model_id} auto-retired after a failed exam ({report})",
    )
