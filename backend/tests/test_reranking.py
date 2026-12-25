"""Unit tests for rerank ordering (no torch/model required)."""

from __future__ import annotations

import threading

import pytest

from rag_app.reranking import is_framework_document, is_low_value_heading, order_by_scores
from rag_app.retrieval import RetrievedChunk


def _chunk(uid: str, heading: str = "") -> RetrievedChunk:
    return RetrievedChunk(
        chunk_uid=uid,
        heading=heading,
        text=f"text {uid}",
        version="2021",
        effective_date=None,
        score=0.0,
    )


def test_order_by_scores_sorts_desc_and_truncates() -> None:
    candidates = [_chunk("a"), _chunk("b"), _chunk("c")]
    ranked = order_by_scores(candidates, [0.1, 0.9, 0.5], top_n=2)
    assert [c.chunk_uid for c in ranked] == ["b", "c"]
    assert ranked[0].score == 0.9


def test_order_by_scores_length_mismatch_raises() -> None:
    with pytest.raises(ValueError, match="same length"):
        order_by_scores([_chunk("a")], [0.1, 0.2], top_n=1)


def test_order_by_scores_top_n_larger_than_input() -> None:
    ranked = order_by_scores([_chunk("a")], [0.3], top_n=10)
    assert len(ranked) == 1


# --- is_low_value_heading (T14.2.9, block 14-C3, DEC-062) ----------------------------------


def test_is_low_value_heading_matches_reference_and_boilerplate_sections() -> None:
    """Fails on pre-14-C3 code: the function does not exist. Real headings from the live
    corpus (confirmed via ``docker exec ... psql`` against the dev DB) -- see this block's
    report/ADR for the full evidence."""
    assert is_low_value_heading("A03:2021 – Injection > References")
    assert is_low_value_heading("A05:2025 Injection > List of Mapped CWEs")
    assert is_low_value_heading("Agenda")
    assert is_low_value_heading("Agenda > A05:2025 Injection")
    assert is_low_value_heading("FW > Welcome to the OWASP Top 10 - 2017!")


def test_is_low_value_heading_does_not_match_substantive_sections() -> None:
    assert not is_low_value_heading("A03:2021 – Injection > Overview")
    assert not is_low_value_heading("A05:2025 Injection > Background.")
    assert not is_low_value_heading("A03:2021 – Injection > How to Prevent")


# --- is_framework_document (DEC-151 block 3, retrieval-dilution) --------------------------


def test_is_framework_document_matches_the_confirmed_v2_dilution_slugs() -> None:
    """Fails on pre-retrieval-dilution code: the function does not exist. Slugs confirmed
    live against the real (inactive) v2 corpus -- see this block's ADR section."""
    assert is_framework_document("cs-laravel")
    assert is_framework_document("cs-symfony")
    assert is_framework_document("cs-fastapi-security")
    assert is_framework_document("cs-graphql")


def test_is_framework_document_does_not_match_generic_topic_docs() -> None:
    """A document family name alone is not enough -- a topic doc merely scoped to a
    language (``cs-injection-prevention-in-java``) is NOT a framework/usage guide, and must
    keep competing on its own topical merits."""
    assert not is_framework_document("cs-os-command-injection-defense")
    assert not is_framework_document("cs-injection-prevention")
    assert not is_framework_document("cs-injection-prevention-in-java")
    assert not is_framework_document("cs-third-party-javascript-management")


class _FakeFrameworkDilutionModel:
    """Reproduces the live DEC-151 evidence: a framework chunk (``cs-laravel``) outscores
    the dedicated topic doc (``cs-os-command-injection-defense``) on the RAW cross-encoder
    score (0.28 > 0.21, see the ADR's real numbers)."""

    def predict(self, pairs: list[tuple[str, str]]) -> list[float]:
        return [0.28 if "laravel" in text else 0.21 for _, text in pairs]


def test_rerank_prefers_a_topic_document_over_a_framework_one_at_a_close_score(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end through ``CrossEncoderReranker.rerank``: on the raw score the framework
    chunk would win -- the configured penalty must flip the final order. Fails on pre-fix
    code (no framework-aware down-weighting at all, default penalty 1.0 is a no-op)."""
    import rag_app.reranking as reranking

    monkeypatch.setattr(
        reranking, "load_cross_encoder", lambda *_a, **_k: _FakeFrameworkDilutionModel()
    )
    reranker = reranking.CrossEncoderReranker(
        model_name="BAAI/bge-reranker-v2-m3",
        revision="953dc6f6f85a1b2dbfca4c34a2796e7dde08d41e",
        quantize=False,
        framework_score_penalty=0.2,
    )
    framework_chunk = _chunk("cs-laravel::3", heading="Laravel Cheat Sheet > Command Injection")
    framework_chunk.text = "laravel-specific guidance"
    topic_chunk = _chunk(
        "cs-os-command-injection-defense::0",
        heading="OS Command Injection Defense Cheat Sheet > Primary Defenses",
    )
    topic_chunk.text = "the dedicated defense guidance"

    ranked = reranker.rerank("q", [framework_chunk, topic_chunk], top_n=2)
    assert [c.chunk_uid for c in ranked] == ["cs-os-command-injection-defense::0", "cs-laravel::3"]


def test_rerank_framework_penalty_defaults_to_a_no_op(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``framework_score_penalty=None`` (every caller before this block) falls back to
    ``Settings.retrieval_framework_score_penalty`` -- with the setting at its own default
    (0.2) the raw-score winner still flips, proving the constructor's default is live, not
    bypassed."""
    import rag_app.reranking as reranking

    monkeypatch.setattr(
        reranking, "load_cross_encoder", lambda *_a, **_k: _FakeFrameworkDilutionModel()
    )
    reranker = reranking.CrossEncoderReranker(
        model_name="BAAI/bge-reranker-v2-m3",
        revision="953dc6f6f85a1b2dbfca4c34a2796e7dde08d41e",
        quantize=False,
    )
    framework_chunk = _chunk("cs-laravel::3")
    framework_chunk.text = "laravel-specific guidance"
    topic_chunk = _chunk("cs-os-command-injection-defense::0")
    topic_chunk.text = "the dedicated defense guidance"

    ranked = reranker.rerank("q", [framework_chunk, topic_chunk], top_n=2)
    assert ranked[0].chunk_uid == "cs-os-command-injection-defense::0"


class _FakePredictModel:
    """Returns a HIGHER raw score for the low-value candidate than the substantive one --
    reproduces the live cross-encoder behaviour DEC-062 diagnosed (a bare reference list
    outscoring the chunk that actually states the answer)."""

    def predict(self, pairs: list[tuple[str, str]]) -> list[float]:
        return [0.8 if "References" in text else 0.5 for _, text in pairs]


def test_rerank_down_weights_a_low_value_chunk_below_a_substantive_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end through ``CrossEncoderReranker.rerank`` (not just the heading predicate):
    on the RAW cross-encoder score, the References chunk would win (0.8 > 0.5) -- the
    penalty must flip the final order. Fails on pre-14-C3 code (no down-weighting at all)."""
    import rag_app.reranking as reranking

    monkeypatch.setattr(reranking, "load_cross_encoder", lambda *_a, **_k: _FakePredictModel())
    reranker = reranking.CrossEncoderReranker(
        model_name="BAAI/bge-reranker-v2-m3",
        revision="953dc6f6f85a1b2dbfca4c34a2796e7dde08d41e",
        quantize=False,
    )
    reference_chunk = _chunk("ref", heading="A03:2021 – Injection > References")
    reference_chunk.text = "- [OWASP References link list]"
    overview_chunk = _chunk("overview", heading="A03:2021 – Injection > Overview")
    overview_chunk.text = "Injection slides down to the third position."

    ranked = reranker.rerank("q", [reference_chunk, overview_chunk], top_n=2)
    assert [c.chunk_uid for c in ranked] == ["overview", "ref"]


class _FakeCapturingPredictModel:
    """Records every ``(query, text)`` pair it was asked to score, so the test can assert
    exactly what the cross-encoder sees."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def predict(self, pairs: list[tuple[str, str]]) -> list[float]:
        self.calls.extend(pairs)
        return [0.5 for _ in pairs]


def test_rerank_scores_only_the_chunk_text_never_its_heading(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DEC-099/DEBT-090 fix round 1 (block fusion-pool-fix): the fusion-pool block's variant
    1 (prefixing ``candidate.heading`` to the text scored) is reverted -- the real `--full`
    gate found it regresses two live items (the fusion-pool block review, "Fix round 1";
    docs/adr/adr_phase11_stability.md's "fusion-pool fix round 1" section): a generic cheat
    sheet's one-line pointer section, whose heading happens to literally repeat the query's
    own words, out-scored the specific document's substantive chunk; and a same-document
    chunk reorder broke generation's own heading-code rank extraction for a chunk that WAS
    already retrieved. DEBT-090 is now fixed one layer down, in ``retrieval.hybrid_search``'s
    RRF weighting instead. Fails on the fusion-pool code (6c12d3b): ``rerank`` built its
    pairs as ``(query, f"{candidate.heading}\\n{candidate.text}")``, so the captured pair's
    text would contain the heading string below, which this assertion forbids."""
    import rag_app.reranking as reranking

    model = _FakeCapturingPredictModel()
    monkeypatch.setattr(reranking, "load_cross_encoder", lambda *_a, **_k: model)
    reranker = reranking.CrossEncoderReranker(
        model_name="BAAI/bge-reranker-v2-m3",
        revision="953dc6f6f85a1b2dbfca4c34a2796e7dde08d41e",
        quantize=False,
    )
    chunk = _chunk("defense", heading="OS Command Injection Defense Cheat Sheet > Primary Defenses")
    chunk.text = "Avoid calling OS commands directly."

    reranker.rerank("q", [chunk], top_n=1)

    assert model.calls == [("q", "Avoid calling OS commands directly.")]


# --- pinned revision + offline loading (DA-B-7, task list row 37d) ---------------------

PINNED = "953dc6f6f85a1b2dbfca4c34a2796e7dde08d41e"


def test_the_configured_reranker_is_pinned_to_a_commit() -> None:
    """The DEFAULT (Settings-driven) reranker is pinned to a real 40-hex commit -- whatever
    model T11.5.3 currently adopts (not hardcoded here: that would break every time the
    adopted model/revision changes, which is exactly what 11b block F just did)."""
    from rag_app.config import get_settings
    from rag_app.reranking import _COMMIT, CrossEncoderReranker

    settings = get_settings()
    reranker = CrossEncoderReranker()
    assert reranker.model_name == settings.reranker_model
    assert reranker.revision == settings.reranker_revision
    assert _COMMIT.match(reranker.revision)  # a real commit hash, never a branch/tag


@pytest.mark.parametrize("revision", ["main", "v1.0", PINNED[:12], PINNED.upper()])
def test_a_branch_tag_or_short_hash_is_refused(revision: str) -> None:
    from rag_app.reranking import CrossEncoderReranker, RerankerModelError

    with pytest.raises(RerankerModelError, match="40-hex commit"):
        CrossEncoderReranker(revision=revision)


def test_another_model_needs_its_own_revision() -> None:
    from rag_app.reranking import CrossEncoderReranker, RerankerModelError

    with pytest.raises(RerankerModelError):
        CrossEncoderReranker(model_name="someone/other-reranker")
    assert CrossEncoderReranker("someone/other-reranker", "a" * 40).revision == "a" * 40


class _FakeCrossEncoder:
    """Records every load; ``cached`` decides whether a local-only load succeeds."""

    calls: list[dict[str, object]] = []
    cached = True

    def __init__(self, name: str, **kwargs: object) -> None:
        type(self).calls.append({"name": name, **kwargs})
        if kwargs.get("local_files_only") and not type(self).cached:
            raise OSError("not in the local cache")

    def predict(self, pairs: list[tuple[str, str]]) -> list[float]:
        return [0.5 for _ in pairs]


@pytest.fixture()
def fake_st(monkeypatch: pytest.MonkeyPatch) -> type[_FakeCrossEncoder]:
    import sentence_transformers

    _FakeCrossEncoder.calls = []
    monkeypatch.setattr(sentence_transformers, "CrossEncoder", _FakeCrossEncoder)
    monkeypatch.delenv("HF_HUB_OFFLINE", raising=False)
    return _FakeCrossEncoder


def test_a_cached_model_loads_offline_at_the_pinned_revision(fake_st: type) -> None:
    from rag_app.reranking import load_cross_encoder

    fake_st.cached = True
    load_cross_encoder("BAAI/bge-reranker-v2-m3", PINNED)
    assert fake_st.calls == [
        {
            "name": "BAAI/bge-reranker-v2-m3",
            "local_files_only": True,
            "revision": PINNED,
            "trust_remote_code": False,
            "max_length": 512,
        }
    ]


def test_a_missing_model_downloads_the_same_commit_only(fake_st: type) -> None:
    from rag_app.reranking import load_cross_encoder

    fake_st.cached = False
    load_cross_encoder("BAAI/bge-reranker-v2-m3", PINNED)
    assert len(fake_st.calls) == 2
    download = fake_st.calls[1]
    assert download["revision"] == PINNED and download["trust_remote_code"] is False
    assert "local_files_only" not in download


def test_offline_mode_never_downloads(fake_st: type, monkeypatch: pytest.MonkeyPatch) -> None:
    from rag_app.reranking import RerankerModelError, load_cross_encoder

    fake_st.cached = False
    monkeypatch.setenv("HF_HUB_OFFLINE", "1")
    with pytest.raises(RerankerModelError, match="HF_HUB_OFFLINE"):
        load_cross_encoder("BAAI/bge-reranker-v2-m3", PINNED)
    assert len(fake_st.calls) == 1 and fake_st.calls[0]["local_files_only"] is True


# --- T11.4.1: single shared reranker (loaded once, injected everywhere) --------------------


def test_the_cross_encoder_max_length_is_512(fake_st: type[_FakeCrossEncoder]) -> None:
    from rag_app.reranking import RERANKER_MAX_LENGTH, load_cross_encoder

    fake_st.cached = True
    assert RERANKER_MAX_LENGTH == 512
    load_cross_encoder("BAAI/bge-reranker-v2-m3", PINNED)
    assert fake_st.calls[0]["max_length"] == 512


# --- T11.5.1: max_length override + int8-quantized path (11b block F) ----------------------


def test_load_cross_encoder_max_length_is_overridable(fake_st: type[_FakeCrossEncoder]) -> None:
    from rag_app.reranking import load_cross_encoder

    fake_st.cached = True
    load_cross_encoder("BAAI/bge-reranker-v2-m3", PINNED, max_length=256)
    assert fake_st.calls[0]["max_length"] == 256


def test_cross_encoder_reranker_passes_its_max_length_and_quantize_through(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``CrossEncoderReranker(max_length=..., quantize=...)`` overrides the Settings
    defaults for ONE instance -- the experiment matrix builds several in the same process."""
    import rag_app.reranking as reranking

    seen: dict[str, object] = {}

    def fake_load(model_name: str, revision: str, *, max_length: int, quantize: bool) -> object:
        seen.update(
            model_name=model_name, revision=revision, max_length=max_length, quantize=quantize
        )

        class _Fake:
            def predict(self, pairs: list[tuple[str, str]]) -> list[float]:
                return [0.5 for _ in pairs]

        return _Fake()

    monkeypatch.setattr(reranking, "load_cross_encoder", fake_load)
    reranker = reranking.CrossEncoderReranker(
        model_name="BAAI/bge-reranker-v2-m3", revision=PINNED, max_length=256, quantize=True
    )
    reranker.rerank("q", [_chunk("a")], top_n=1)
    assert seen == {
        "model_name": "BAAI/bge-reranker-v2-m3",
        "revision": PINNED,
        "max_length": 256,
        "quantize": True,
    }


def test_quantized_cross_encoder_adapter_applies_sigmoid_and_respects_max_length() -> None:
    """``_QuantizedCrossEncoder`` must report scores on the SAME 0..1 scale as
    ``sentence_transformers.CrossEncoder.predict()`` (``Settings.thin_threshold`` compares
    against it regardless of which path produced the score), and must truncate at its own
    configured ``max_length`` rather than the model's default."""
    from rag_app.reranking import _QuantizedCrossEncoder

    class _FakeTokenizer:
        def __call__(
            self,
            queries: list[str],
            texts: list[str],
            *,
            padding: bool,
            truncation: bool,
            max_length: int,
            return_tensors: str,
        ) -> dict[str, object]:
            assert return_tensors == "pt"
            _FakeTokenizer.last_max_length = max_length
            return {"queries": queries, "texts": texts}

    class _FakeOutput:
        def __init__(self, logits: object) -> None:
            self.logits = logits

    class _FakeModel:
        def __call__(self, **_kwargs: object) -> _FakeOutput:
            import torch

            # Two pairs: a strongly-relevant logit and a strongly-irrelevant one.
            return _FakeOutput(torch.tensor([[8.0], [-8.0]]))

    adapter = _QuantizedCrossEncoder(_FakeTokenizer(), _FakeModel(), max_length=256)
    scores = adapter.predict([("q", "relevant"), ("q", "irrelevant")])

    assert _FakeTokenizer.last_max_length == 256
    assert len(scores) == 2
    assert 0.0 <= scores[1] < 0.5 < scores[0] <= 1.0  # sigmoid-bounded, correctly ordered


def test_warm_up_loads_the_model_and_runs_one_dummy_predict(
    fake_st: type[_FakeCrossEncoder],
) -> None:
    from rag_app.reranking import CrossEncoderReranker

    fake_st.cached = True
    # quantize=False: this test proves the LOAD-ONCE mechanism (T11.4.1), independent of
    # whichever model/precision T11.5.3 currently adopts as the Settings default.
    reranker = CrossEncoderReranker(
        model_name="BAAI/bge-reranker-v2-m3", revision=PINNED, quantize=False
    )
    assert reranker._model is None
    reranker.warm_up()
    assert reranker._model is not None
    assert len(fake_st.calls) == 1  # the model was constructed exactly once

    # A real request afterwards finds the model already loaded (no second construction).
    reranker.rerank("q", [_chunk("a")], top_n=1)
    assert len(fake_st.calls) == 1


def test_get_shared_reranker_is_a_singleton(monkeypatch: pytest.MonkeyPatch) -> None:
    import rag_app.reranking as reranking

    monkeypatch.setattr(reranking, "_shared_reranker", None)
    first = reranking.get_shared_reranker()
    second = reranking.get_shared_reranker()
    assert first is second


def test_get_shared_reranker_constructs_the_model_only_once_across_many_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Done-when (T11.4.1): one load across N requests, proven by the ``load_cross_encoder``
    call count — not just object identity. Patches ``load_cross_encoder`` directly (not
    ``sentence_transformers.CrossEncoder``): ``get_shared_reranker()`` always uses the
    Settings-driven defaults, whatever model/precision T11.5.3 currently adopts."""
    import rag_app.reranking as reranking

    calls: list[tuple[str, str]] = []

    class _Fake:
        def predict(self, pairs: list[tuple[str, str]]) -> list[float]:
            return [0.5 for _ in pairs]

    def fake_load(model_name: str, revision: str, *, max_length: int, quantize: bool) -> object:
        calls.append((model_name, revision))
        return _Fake()

    monkeypatch.setattr(reranking, "load_cross_encoder", fake_load)
    monkeypatch.setattr(reranking, "_shared_reranker", None)
    for _ in range(5):
        shared = reranking.get_shared_reranker()
        shared.rerank("q", [_chunk("a"), _chunk("b")], top_n=1)
    assert len(calls) == 1


# --- L7 fix (bugs-now review 2026-12-23): `_ensure_model` had no lock at all, so two threads
# racing the FIRST call on a cold instance could both load the model. Fails on the pre-fix
# code (no `self._model_lock`/double-checked locking): both threads check the bare
# ``self._model is None`` before either has a chance to set it, and a slow fake load widens
# that window so both get past the check before either finishes -- `load_cross_encoder`
# ends up called twice on the old code, once on the fixed, locked one.


def test_ensure_model_loads_only_once_under_a_concurrent_cold_start_race(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import threading
    import time

    import rag_app.reranking as reranking

    calls: list[int] = []
    started = threading.Event()

    class _Fake:
        def predict(self, pairs: list[tuple[str, str]]) -> list[float]:
            return [0.5 for _ in pairs]

    def fake_load(model_name: str, revision: str, *, max_length: int, quantize: bool) -> object:
        calls.append(1)
        started.set()
        time.sleep(0.2)  # widen the race window well past the other thread's own check
        return _Fake()

    monkeypatch.setattr(reranking, "load_cross_encoder", fake_load)
    reranker = reranking.CrossEncoderReranker()

    errors: list[BaseException] = []

    def ensure() -> None:
        try:
            reranker._ensure_model()
        except BaseException as exc:  # noqa: BLE001 - surfaced to the test thread below
            errors.append(exc)

    threads = [threading.Thread(target=ensure) for _ in range(2)]
    threads[0].start()
    started.wait(timeout=2)  # thread 0 is now inside the slow load, model still None
    threads[1].start()
    for t in threads:
        t.join(timeout=5)

    assert not errors
    assert len(calls) == 1


# --- DA-11bC-2: concurrent predict() on the shared reranker -----------------------------


def test_two_concurrent_rerank_calls_on_the_shared_instance_give_correct_independent_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``get_shared_reranker()``'s double-checked locking only guarantees the model is
    CONSTRUCTED once (T11.4.1) — ``CrossEncoder.predict()`` itself has no lock, and both
    ``/chat`` (FastAPI's threadpool) and ``/chat/stream`` (its own worker thread,
    T11.2.16/DA-G2-2) call it on the exact same instance, so two real requests can enter
    ``predict()`` at once. Two threads call ``.rerank()`` on the SAME shared instance with
    two DIFFERENT queries/candidate pools at the same time: each must get back its own
    correct ranking (no cross-talk), and the fake model's own in-flight counter proves the
    two calls genuinely overlapped — not serialized one after another by some hidden lock
    this test would otherwise not catch."""
    import threading
    import time

    import rag_app.reranking as reranking

    monkeypatch.setattr(reranking, "_shared_reranker", None)

    active = 0
    max_active = 0
    lock = threading.Lock()

    class _SlowFakeCrossEncoder:
        def __init__(self, *_a: object, **_k: object) -> None:
            pass

        def predict(self, pairs: list[tuple[str, str]]) -> list[float]:
            nonlocal active, max_active
            with lock:
                active += 1
                max_active = max(max_active, active)
            try:
                time.sleep(0.1)  # releases the GIL — long enough for the other thread to join
                # Score derived from BOTH the query and the candidate text, so a thread
                # that received the OTHER thread's pairs (cross-talk) would score wrong.
                return [1.0 if query[-1] == candidate[-1] else 0.0 for query, candidate in pairs]
            finally:
                with lock:
                    active -= 1

    monkeypatch.setattr(reranking, "load_cross_encoder", lambda *_a, **_k: _SlowFakeCrossEncoder())

    results: dict[str, list[str]] = {}
    errors: list[BaseException] = []

    def ask(label: str) -> None:
        try:
            shared = reranking.get_shared_reranker()
            candidates = [_chunk(f"{label}-match"), _chunk(f"{label}-other")]
            # tag each candidate's text so predict() can tell a correct pair from a
            # cross-contaminated one (candidate text ends in the SAME label as the query)
            candidates[0].text = f"text ends in {label}"
            candidates[1].text = "text ends in z"
            query = f"question ends in {label}"
            ranked = shared.rerank(query, candidates, top_n=2)
            results[label] = [c.chunk_uid for c in ranked]
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=ask, args=(label,)) for label in ("a", "b")]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)

    assert not errors, errors
    assert max_active >= 2, "the two predict() calls never actually overlapped"
    # each thread's OWN matching candidate must rank first — no cross-talk between threads
    assert results["a"][0] == "a-match"
    assert results["b"][0] == "b-match"


# --- T11.5.1b: rerank concurrency cap (DA-11bE-3) -------------------------------------------


class _SlowCountingFake:
    """A fake cross-encoder whose ``predict()`` sleeps (releases the GIL) and tracks the
    high-water mark of simultaneously-active calls across ALL instances of one test's run,
    for proving a concurrency bound. Reset ``max_active``/``active`` per test."""

    sleep_s: float = 0.08
    active = 0
    max_active = 0
    lock = threading.Lock()

    def __init__(self, *_a: object, **_k: object) -> None:
        pass

    def predict(self, pairs: list[tuple[str, str]]) -> list[float]:
        import time

        cls = type(self)
        with cls.lock:
            cls.active += 1
            cls.max_active = max(cls.max_active, cls.active)
        try:
            time.sleep(cls.sleep_s)
            return [0.5 for _ in pairs]
        finally:
            with cls.lock:
                cls.active -= 1


def test_concurrency_cap_bounds_simultaneous_predict_calls_but_still_allows_overlap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """5 callers, default cap (2, Settings.rerank_concurrency): at most 2 ``predict()``
    calls run at once, but more than 1 — proven bounded, not accidentally serialized to 1."""
    import threading

    import rag_app.reranking as reranking

    monkeypatch.delenv("RERANK_CONCURRENCY", raising=False)
    monkeypatch.setattr(reranking, "_predict_semaphore", None)
    _SlowCountingFake.active = 0
    _SlowCountingFake.max_active = 0
    monkeypatch.setattr(reranking, "load_cross_encoder", lambda *_a, **_k: _SlowCountingFake())

    errors: list[BaseException] = []

    def ask() -> None:
        try:
            r = reranking.CrossEncoderReranker()
            r.rerank("q", [_chunk("a"), _chunk("b")], top_n=1)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=ask) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
        assert not t.is_alive(), "a caller never returned -- deadlock"

    assert not errors, errors
    assert _SlowCountingFake.max_active >= 2, "predict() calls never overlapped at all"
    assert _SlowCountingFake.max_active <= 2, "more callers ran at once than the configured cap"


def test_concurrency_cap_is_configurable_and_actually_enforced(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``RERANK_CONCURRENCY=1`` fully serializes ``predict()`` — proves the bound comes
    from the setting, not a hardcoded 2."""
    import threading

    import rag_app.reranking as reranking

    monkeypatch.setenv("RERANK_CONCURRENCY", "1")
    monkeypatch.setattr(reranking, "_predict_semaphore", None)
    _SlowCountingFake.active = 0
    _SlowCountingFake.max_active = 0
    monkeypatch.setattr(reranking, "load_cross_encoder", lambda *_a, **_k: _SlowCountingFake())

    errors: list[BaseException] = []

    def ask() -> None:
        try:
            r = reranking.CrossEncoderReranker()
            r.rerank("q", [_chunk("a")], top_n=1)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=ask) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
        assert not t.is_alive(), "a caller never returned -- deadlock"

    assert not errors, errors
    assert (
        _SlowCountingFake.max_active == 1
    ), "RERANK_CONCURRENCY=1 did not fully serialize predict()"


def _step_counts() -> dict[tuple[str, str], float]:
    """Mirrors ``test_generation.py::_step_counts()`` -- current observation counts per
    (stage, step), read from the REAL process-wide ``metrics.REGISTRY``."""
    from rag_app import metrics as real_metrics

    out: dict[tuple[str, str], float] = {}
    for metric in real_metrics.REGISTRY.collect():
        if metric.name != "secrag_chat_step_seconds":
            continue
        for sample in metric.samples:
            if sample.name.endswith("_count"):
                out[(sample.labels["stage"], sample.labels["step"])] = sample.value
    return out


def test_rerank_emits_exactly_its_allow_listed_steps(monkeypatch: pytest.MonkeyPatch) -> None:
    """DA-13-G1-2: unlike ``test_generation.py``'s atomic-step tests (which monkeypatch
    ``CrossEncoderReranker.rerank`` away entirely), this calls the REAL ``rerank()`` -- only
    the model load/predict is faked -- so a typo in one of its 3 literal (stage, step) pairs
    (``metrics.observe_step`` raises on an unlisted pair) would fail THIS test directly,
    instead of only the slow, Ollama+DB-backed e2e chat turn.

    T13.8.9 (DA-13-G1-fix-1): ALSO wraps the real call's own ``timing.stage("rerank_inference")``
    via ``on_stage`` and asserts the real step-sum is within a tight tolerance of the real
    stage total -- catches a regression of the 13-G1-fix (``order_by_scores`` moved back
    OUTSIDE ``with timing.stage("rerank_inference")``) that the synthetic
    ``test_metrics.py`` sum test cannot, since it never calls this real code."""
    import time

    import rag_app.reranking as reranking
    from rag_app import metrics as real_metrics
    from rag_app import timing

    class _FakePredict:
        def predict(self, pairs: list[tuple[str, str]]) -> list[float]:
            return [0.5 for _ in pairs]

    monkeypatch.setattr(reranking, "load_cross_encoder", lambda *_a, **_k: _FakePredict())
    reranker = reranking.CrossEncoderReranker(
        model_name="BAAI/bge-reranker-v2-m3", revision=PINNED, quantize=False
    )

    # A deliberate, measurable delay on the REAL order_by_scores (module-level name,
    # monkeypatched so the unqualified call inside rerank() picks it up) -- with trivial fake
    # data every step is otherwise sub-millisecond, so a genuine "this step fell outside the
    # stage span" regression would be invisible against timer noise without this.
    real_order_by_scores = reranking.order_by_scores

    def _slow_order_by_scores(*args: object, **kwargs: object) -> object:
        time.sleep(0.05)
        return real_order_by_scores(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(reranking, "order_by_scores", _slow_order_by_scores)

    step_durations: dict[tuple[str, str], float] = {}

    def _capturing_on_step(stage: str, step: str, elapsed_s: float) -> None:
        step_durations[(stage, step)] = step_durations.get((stage, step), 0.0) + elapsed_s
        real_metrics.observe_step(stage, step, elapsed_s)

    stage_totals: dict[str, float] = {}

    def _capturing_on_stage(stage: str, elapsed_s: float) -> None:
        stage_totals[stage] = stage_totals.get(stage, 0.0) + elapsed_s

    before = _step_counts()
    with timing.recorder(streaming=False, on_step=_capturing_on_step, on_stage=_capturing_on_stage):
        ranked = reranker.rerank("q", [_chunk("a"), _chunk("b")], top_n=2)
    after = _step_counts()

    assert len(ranked) == 2
    reranking_pairs = (
        ("reranking", "wait_slot"),
        ("reranking", "cross_encoder"),
        ("reranking", "order_by_scores"),
    )
    for pair in reranking_pairs:
        assert after.get(pair, 0.0) > before.get(pair, 0.0), pair

    # DA-13-G1-1/13-G1-fix: "reranking"'s own step-sum must equal rerank_inference's real
    # stage total (NOT rerank_load, the separate one-time model-load stage). The injected
    # 0.05s delay on order_by_scores makes this assertion actually discriminate: if that step
    # ever moves back outside `with timing.stage("rerank_inference")`, real_stage_total stays
    # ~0.05s smaller than real_step_sum and this fails well outside the 0.02s tolerance.
    real_step_sum = sum(step_durations.get(pair, 0.0) for pair in reranking_pairs)
    real_stage_total = stage_totals.get("rerank_inference", 0.0)
    assert step_durations.get(("reranking", "order_by_scores"), 0.0) >= 0.04  # the delay landed
    assert real_step_sum == pytest.approx(real_stage_total, abs=0.02)


def test_concurrency_cap_does_not_corrupt_per_caller_timing_records(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A caller forced to wait behind the cap still gets its OWN correct
    ``rerank_inference`` duration (includes its queueing wait, same as a real request would
    experience it) — the shared semaphore must not pollute another thread's timing."""
    import threading
    import time

    import rag_app.reranking as reranking
    from rag_app import timing

    monkeypatch.setenv("RERANK_CONCURRENCY", "1")  # forces full serialization => real waits
    monkeypatch.setattr(reranking, "_predict_semaphore", None)
    _SlowCountingFake.sleep_s = 0.1
    _SlowCountingFake.active = 0
    _SlowCountingFake.max_active = 0
    monkeypatch.setattr(reranking, "load_cross_encoder", lambda *_a, **_k: _SlowCountingFake())

    recorded: dict[str, float] = {}
    lock = threading.Lock()
    errors: list[BaseException] = []

    def ask(label: str) -> None:
        try:
            r = reranking.CrossEncoderReranker()

            def on_stage(name: str, elapsed_s: float) -> None:
                if name == "rerank_inference":
                    with lock:
                        recorded[label] = elapsed_s

            with timing.recorder(streaming=False, on_stage=on_stage):
                r.rerank("q", [_chunk("a")], top_n=1)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=ask, args=(label,)) for label in ("first", "second")]
    # start "first" slightly before "second" so "second" is the one forced to queue
    threads[0].start()
    time.sleep(0.02)
    threads[1].start()
    for t in threads:
        t.join(timeout=10)

    assert not errors, errors
    # the queued caller's own recorded duration includes its wait: with cap=1 and both
    # predict() calls sleeping 0.1s, "second" cannot finish before ~0.1s (its own wait) +
    # 0.1s (its own predict) have both elapsed.
    assert recorded["second"] >= 0.15, recorded
