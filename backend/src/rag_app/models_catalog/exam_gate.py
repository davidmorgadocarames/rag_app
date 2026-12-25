"""The per-model exam runner: the golden-set v2 exam (``rag_app.eval.gate``)
examines ONE globally configured model (``rag_app.config.Settings.llm_model`` / the
``LLM_MODEL`` environment variable) -- there was no way to run that SAME exam against a
different catalogue entry before this module existed. Running it against another model needs
only a temporary override of that one setting around the existing exam, never a second
judge/scorer or a copy of the floor numbers (:func:`run_model_exam` reuses
``rag_app.eval.gate.main`` as-is).

On a FAILED exam the model is retired -- the ``models:retire:<id>`` switch
(``rag_app.switches.store``), never the catalogue YAML itself, which stays a reviewed,
human-changed-only file (see ``rag_app.models_catalog.catalog``'s own docstring) -- and a
security alert is recorded (``rag_app.alerts.events``) so the existing alert-mail path
(``rag_app.alerts.service.process_pending_alerts``) picks it up. A PASSED exam never touches
the switch: only a person clears a retire, whether it was set by a human or by this module,
so the two are deliberately indistinguishable to anyone reading the switch panel.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass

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


def _default_exam_runner() -> int:
    """The real exam, imported lazily so a caller that injects a fake ``runner`` (every unit
    test here) never has to import the whole exam machinery."""
    from rag_app.eval import gate

    return gate.main([])


def run_model_exam(entry: ModelEntry, *, runner: ExamRunner = _default_exam_runner) -> ExamOutcome:
    """Runs the golden-set v2 exam against ``entry``'s own engine/model (never whatever is
    globally configured) and reports pass/fail. ``runner`` defaults to the real exam's own
    CLI entry point; a test injects a fake one so the env-override and pass/fail mapping here
    are checked without a live model."""
    with _llm_model_override(entry.engine_model_name):
        exit_code = runner()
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
