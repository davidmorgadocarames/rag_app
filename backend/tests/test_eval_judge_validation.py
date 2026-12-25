"""L4 fix (bugs-now review 2026-12-23): the judge-validation report now carries an identity
(model, prompt hash, labels hash, item count, timestamp) and the gate rejects a report that
is missing any of these, measured for a different judge, or built from too few labeled
items. ``validate_judge.main()`` also fails closed (non-zero) under ``--require`` when
Ollama is unreachable, instead of silently returning 0 the way it always has.

No live database/LLM: ``validate_judge._ollama_up`` is monkeypatched directly; the gate
checks below exercise ``gate._judge_validation_failure`` as a pure function over a report
dict written to a temp path, the same style ``test_eval_gate_quarantine.py`` already uses.
Every test here fails on the pre-L4 code: the report had none of the new fields, and
``gate._judge_validation_failure`` trusted any stored ``cohen_kappa`` at or above the
threshold with no further check at all.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rag_app.config import get_settings
from rag_app.eval import gate, judge, validate_judge
from rag_app.eval.validate_judge import judge_prompt_sha256, labels_sha256


def _valid_report(tmp_path: Path, **overrides: object) -> dict[str, object]:
    labels_path = tmp_path / "labels.jsonl"
    labels_path.write_text('{"id": "x"}\n', encoding="utf-8")
    report: dict[str, object] = {
        "n": validate_judge._MIN_LABELED_ITEMS,
        "cohen_kappa": 0.9,
        "threshold": 0.6,
        "judge_model": get_settings().llm_model,
        "judge_prompt_sha256": judge_prompt_sha256(),
        "labels_sha256": labels_sha256(labels_path),
        "generated_at": "2026-12-23T00:00:00+00:00",
    }
    report.update(overrides)
    return report, labels_path


def _write_report(path: Path, report: dict[str, object]) -> None:
    path.write_text(json.dumps(report), encoding="utf-8")


def _patch_paths(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, labels_path: Path) -> Path:
    validation_path = tmp_path / "judge_validation.json"
    monkeypatch.setattr(gate, "JUDGE_VALIDATION_PATH", validation_path)
    monkeypatch.setattr(gate, "JUDGE_LABELS_PATH", labels_path)
    return validation_path


# --- gate._judge_validation_failure ---------------------------------------------------


def test_judge_validation_failure_none_when_everything_matches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report, labels_path = _valid_report(tmp_path)
    validation_path = _patch_paths(monkeypatch, tmp_path, labels_path)
    _write_report(validation_path, report)
    assert gate._judge_validation_failure() is None


def test_judge_validation_failure_on_missing_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, labels_path = _valid_report(tmp_path)
    _patch_paths(monkeypatch, tmp_path, labels_path)  # never written
    failure = gate._judge_validation_failure()
    assert failure is not None
    assert "not validated" in failure


@pytest.mark.parametrize(
    "missing_field",
    ["judge_model", "judge_prompt_sha256", "labels_sha256", "n", "generated_at"],
)
def test_judge_validation_failure_on_missing_field(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, missing_field: str
) -> None:
    """Fails on the pre-L4 code: none of these fields existed, so there was nothing to
    check -- any report with a passing ``cohen_kappa`` was trusted outright."""
    report, labels_path = _valid_report(tmp_path)
    del report[missing_field]
    validation_path = _patch_paths(monkeypatch, tmp_path, labels_path)
    _write_report(validation_path, report)
    failure = gate._judge_validation_failure()
    assert failure is not None
    assert missing_field in failure


def test_judge_validation_failure_on_n_below_minimum(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report, labels_path = _valid_report(tmp_path, n=1)
    validation_path = _patch_paths(monkeypatch, tmp_path, labels_path)
    _write_report(validation_path, report)
    failure = gate._judge_validation_failure()
    assert failure is not None
    assert "n=1" in failure


def test_judge_validation_failure_on_model_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report, labels_path = _valid_report(tmp_path, judge_model="a-different-model")
    validation_path = _patch_paths(monkeypatch, tmp_path, labels_path)
    _write_report(validation_path, report)
    failure = gate._judge_validation_failure()
    assert failure is not None
    assert "a-different-model" in failure


def test_judge_validation_failure_on_prompt_hash_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report, labels_path = _valid_report(tmp_path, judge_prompt_sha256="0" * 64)
    validation_path = _patch_paths(monkeypatch, tmp_path, labels_path)
    _write_report(validation_path, report)
    failure = gate._judge_validation_failure()
    assert failure is not None
    assert "judge prompt" in failure


def test_judge_validation_failure_on_labels_hash_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report, labels_path = _valid_report(tmp_path, labels_sha256="0" * 64)
    validation_path = _patch_paths(monkeypatch, tmp_path, labels_path)
    _write_report(validation_path, report)
    failure = gate._judge_validation_failure()
    assert failure is not None
    assert "labels file" in failure


def test_judge_validation_failure_on_a_stale_kappa_still_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pre-existing behaviour (unchanged): a below-threshold kappa still fails, even with a
    fully matching, fully-fielded report."""
    report, labels_path = _valid_report(tmp_path, cohen_kappa=0.1)
    validation_path = _patch_paths(monkeypatch, tmp_path, labels_path)
    _write_report(validation_path, report)
    failure = gate._judge_validation_failure()
    assert failure is not None
    assert "kappa" in failure


# --- validate_judge.main(): SKIP behaviour under --require ------------------------------


def test_main_skip_without_require_returns_zero_and_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(validate_judge, "_ollama_up", lambda: False)
    validation_path = tmp_path / "judge_validation.json"
    monkeypatch.setattr(validate_judge, "VALIDATION_PATH", validation_path)
    rc = validate_judge.main([])
    assert rc == 0
    assert not validation_path.exists()


def test_main_skip_under_require_fails_closed_and_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fails on the pre-L4 code: SKIP always returned 0, so a gate that needs a FRESH
    validation (rather than trusting a possibly-stale on-disk file) could never tell
    "Ollama was down" apart from "validated and fine" by exit code alone."""
    monkeypatch.setattr(validate_judge, "_ollama_up", lambda: False)
    validation_path = tmp_path / "judge_validation.json"
    monkeypatch.setattr(validate_judge, "VALIDATION_PATH", validation_path)
    rc = validate_judge.main(["--require"])
    assert rc == 1
    assert not validation_path.exists()


# --- committed artifact schema (regression guard) -----------------------------------------
#
# The required-fields check above is only as good as the committed artifact it reads: a
# prior commit added the check but shipped `eval/judge_validation.json` unchanged (still the
# older, provenance-less shape) -- every real gate run failed deterministically on a legacy
# report, a schema gap rather than a kappa or identity problem. This checks the REAL,
# unpatched, git-tracked file (not a temp fixture) against the same required-fields list the
# gate itself enforces, so a future commit that changes the required fields without
# refreshing the committed artifact fails here instead of only surfacing downstream in a
# full gate run. Deliberately schema-only (never compares `judge_model`/hash values against
# the CURRENT environment's settings): those can legitimately differ across machines/CI
# without the file being stale, and re-asserting identity here would just reintroduce the
# same class of environment-coupling bug.
def test_committed_judge_validation_report_has_every_required_field() -> None:
    report = json.loads(gate.JUDGE_VALIDATION_PATH.read_text(encoding="utf-8"))
    missing = [f for f in gate._JUDGE_VALIDATION_REQUIRED_FIELDS if report.get(f) is None]
    assert missing == [], f"committed judge_validation.json missing field(s): {missing}"


# --- hashing helpers ---------------------------------------------------------------------


def test_labels_sha256_is_sensitive_to_the_file_content(tmp_path: Path) -> None:
    a = tmp_path / "a.jsonl"
    b = tmp_path / "b.jsonl"
    a.write_text('{"id": "x"}\n', encoding="utf-8")
    b.write_text('{"id": "y"}\n', encoding="utf-8")
    assert labels_sha256(a) != labels_sha256(b)
    assert labels_sha256(a) == labels_sha256(a)


def test_judge_prompt_sha256_is_stable() -> None:
    assert judge_prompt_sha256() == judge_prompt_sha256()
    assert len(judge_prompt_sha256()) == 64


# --- judge prompt wording parity ---------------------------------------------------------


class _CapturingChat:
    """Records the ``messages`` a single ``chat()`` call received -- no live LLM."""

    def __init__(self) -> None:
        self.messages: list[dict[str, str]] = []

    def chat(self, messages: list[dict[str, str]], **_kw: object) -> str:
        self.messages = messages
        return "CORRECT"


def test_judge_user_template_matches_the_real_judge_prompt_wording() -> None:
    """``validate_judge._JUDGE_USER_TEMPLATE`` is a DUPLICATE of the fixed (non-interpolated)
    half of ``judge.judge_correctness``'s own inline user message, kept separately because
    that function builds its message inline with no constant to import. Nothing previously
    asserted the two stay in sync -- a wording change in one without the other would silently
    make ``judge_prompt_sha256()`` describe a prompt that is no longer the real one, defeating
    the staleness check L4 added. Fails on the pre-fix code (no such test existed at all;
    this one would also fail today if either copy drifted from the other)."""
    chat = _CapturingChat()
    judge.judge_correctness(chat, "Q?", "REFERENCE TEXT", "CANDIDATE TEXT")  # type: ignore[arg-type]
    real_user_message = chat.messages[-1]["content"]
    assert real_user_message == validate_judge._JUDGE_USER_TEMPLATE.format(
        question="Q?", reference="REFERENCE TEXT", candidate="CANDIDATE TEXT"
    )
