"""Unit tests for the corpus-change pre-flight checks (T-corpus-eval-process, DEC-151).

No live database/Ollama: `check_golden_docs_resolve` gets a fake session that returns
canned ``chunk_uid`` rows; `check_eval_environment` monkeypatches the exam-env network call.
Every test here fails on pre-corpus-eval-process code: this module did not exist.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rag_app.eval import preflight
from rag_app.eval.dataset import Dialogue, GoldenItem, Turn
from rag_app.eval.exam_env import ExamEnvError

# --- check_manifests_present / check_v1_subset_v2 (F113 / DEC-149) -----------------------


def _write_manifest(path: Path, slugs: list[str]) -> None:
    path.write_text(json.dumps({"items": [{"slug": s} for s in slugs]}), encoding="utf-8")


def test_check_manifests_present_fails_when_either_manifest_is_missing(tmp_path: Path) -> None:
    failures = preflight.check_manifests_present(tmp_path)
    assert len(failures) == 2
    assert any("default" in f for f in failures)
    assert any("extended" in f for f in failures)


def test_check_manifests_present_passes_when_both_exist(tmp_path: Path) -> None:
    _write_manifest(tmp_path / "corpus_manifest.json", ["doc-a"])
    _write_manifest(tmp_path / preflight.EXTENDED_MANIFEST_FILENAME, ["doc-a"])
    assert preflight.check_manifests_present(tmp_path) == []


def test_check_v1_subset_v2_is_a_no_op_when_a_manifest_is_missing(tmp_path: Path) -> None:
    """check_manifests_present reports the missing file on its own; this must never pile a
    second, confusing failure on top."""
    assert preflight.check_v1_subset_v2(tmp_path) == []


def test_check_v1_subset_v2_fails_on_a_missing_v1_slug(tmp_path: Path) -> None:
    """Fails on pre-corpus-eval-process code (no such check at all): reproduces the exact
    DEC-149 gap (v2 missing v1's own documents) that produced retrieval_recall=0.000 on the
    first real promotion attempt."""
    _write_manifest(tmp_path / "corpus_manifest.json", ["cs-sql-injection-prevention", "doc-b"])
    _write_manifest(
        tmp_path / preflight.EXTENDED_MANIFEST_FILENAME, ["cs-sql-injection-prevention"]
    )
    failures = preflight.check_v1_subset_v2(tmp_path)
    assert len(failures) == 1
    assert "doc-b" in failures[0]


def test_check_v1_subset_v2_passes_when_v1_is_a_true_subset(tmp_path: Path) -> None:
    _write_manifest(tmp_path / "corpus_manifest.json", ["doc-a"])
    _write_manifest(tmp_path / preflight.EXTENDED_MANIFEST_FILENAME, ["doc-a", "doc-b"])
    assert preflight.check_v1_subset_v2(tmp_path) == []


# --- check_golden_docs_resolve -------------------------------------------------------------


class _FakeSession:
    def __init__(self, chunk_uids: list[str]) -> None:
        self._chunk_uids = chunk_uids

    def execute(self, _stmt: object, _params: dict[str, object] | None = None) -> list[tuple[str]]:
        return [(uid,) for uid in self._chunk_uids]


def test_check_golden_docs_resolve_fails_when_an_expected_doc_is_missing() -> None:
    """Fails on pre-corpus-eval-process code (no such check at all): reproduces the exact
    gap (0/6 expected_doc slugs existed in the renamed v2) from the first real promotion."""
    session = _FakeSession(["other-doc::0"])
    items = [
        GoldenItem(
            id="sqli-prevent",
            question="q",
            ground_truth="gt",
            expected_doc="cs-sql-injection-prevention",
            version=None,
            answerable=True,
        )
    ]
    failures = preflight.check_golden_docs_resolve(session, 2, items, [])  # type: ignore[arg-type]
    assert len(failures) == 1
    assert "sqli-prevent" in failures[0]


def test_check_golden_docs_resolve_passes_when_any_of_several_expected_docs_resolves() -> None:
    session = _FakeSession(["cs-query-parameterization::0"])
    items = [
        GoldenItem(
            id="sqli-prevent",
            question="q",
            ground_truth="gt",
            expected_doc="cs-sql-injection-prevention",
            version=None,
            answerable=True,
            expected_docs=("cs-sql-injection-prevention", "cs-query-parameterization"),
        )
    ]
    assert preflight.check_golden_docs_resolve(session, 2, items, []) == []  # type: ignore[arg-type]


def test_check_golden_docs_resolve_skips_negative_items() -> None:
    session = _FakeSession([])
    items = [
        GoldenItem(
            id="neg-capital",
            question="q",
            ground_truth="NOT_IN_CORPUS",
            expected_doc=None,
            version=None,
            answerable=False,
        )
    ]
    assert preflight.check_golden_docs_resolve(session, 2, items, []) == []  # type: ignore[arg-type]


def test_check_golden_docs_resolve_respects_version_scoped_turns() -> None:
    """A turn not yet answerable at ``corpus_version`` (``Turn.corpus_min_version``) is
    skipped, not flagged as missing -- it is correctly expected to abstain at that version."""
    session = _FakeSession([])
    dialogue = Dialogue(
        id="abstain-en-k8s",
        turns=(
            Turn(
                message="How do I harden a Kubernetes cluster?",
                expected_intent="security",
                language="en",
                expected_doc="cs-kubernetes-security",
                answerable=True,
                ground_truth="gt",
                corpus_min_version=2,
                pre_version_answerable=False,
                pre_version_expected_abstention_reason="below_threshold",
            ),
        ),
    )
    # At v1 (below corpus_min_version), the turn reverts to not-answerable -> skipped.
    assert preflight.check_golden_docs_resolve(session, 1, [], [dialogue]) == []  # type: ignore[arg-type]
    # At v2, it IS answerable and must resolve -- the fake session has no chunks, so it fails.
    failures = preflight.check_golden_docs_resolve(session, 2, [], [dialogue])  # type: ignore[arg-type]
    assert len(failures) == 1
    assert "abstain-en-k8s" in failures[0]


# --- check_eval_environment -----------------------------------------------------------------


def test_check_eval_environment_fails_on_a_malformed_manifest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _raise(_path: Path) -> None:
        raise ExamEnvError("boom")

    monkeypatch.setattr(preflight, "load_exam_env", _raise)
    failures = preflight.check_eval_environment("http://localhost:11434", require_stack=True)
    assert len(failures) == 1
    assert "boom" in failures[0]


def test_check_eval_environment_skips_an_unreachable_host_when_stack_not_required(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Env:
        model_name = "m"
        model_digest = "d"

    monkeypatch.setattr(preflight, "load_exam_env", lambda _path: _Env())
    monkeypatch.setattr(
        preflight, "check_exam_env", lambda *_a, **_kw: ["exam-env: host unreachable: boom"]
    )
    assert preflight.check_eval_environment("http://nope", require_stack=False) == []


def test_check_eval_environment_fails_on_unreachable_host_when_stack_required(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Env:
        model_name = "m"
        model_digest = "d"

    monkeypatch.setattr(preflight, "load_exam_env", lambda _path: _Env())
    monkeypatch.setattr(
        preflight, "check_exam_env", lambda *_a, **_kw: ["exam-env: host unreachable: boom"]
    )
    failures = preflight.check_eval_environment("http://nope", require_stack=True)
    assert len(failures) == 1
