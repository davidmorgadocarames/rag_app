"""Unit tests for retrieval fusion (no database required)."""

from __future__ import annotations

import pytest

from rag_app.retrieval import (
    RetrievedChunk,
    diversify_candidates,
    doc_slug,
    reciprocal_rank_fusion,
)


def test_rrf_rewards_agreement_across_lists() -> None:
    vector = ["a", "b", "c"]
    bm25 = ["b", "a", "d"]
    fused = reciprocal_rank_fusion([vector, bm25])
    order = [uid for uid, _ in fused]
    # "a" and "b" appear high in both lists → they rank above single-list "c"/"d"
    assert set(order[:2]) == {"a", "b"}
    assert order[-1] in {"c", "d"}


def test_rrf_top_rank_beats_lower_rank() -> None:
    fused = dict(reciprocal_rank_fusion([["x", "y"]]))
    assert fused["x"] > fused["y"]


def test_rrf_empty_input() -> None:
    assert reciprocal_rank_fusion([]) == []


def test_rrf_k0_damping_is_monotonic() -> None:
    small_k0 = dict(reciprocal_rank_fusion([["x", "y"]], k0=1))
    large_k0 = dict(reciprocal_rank_fusion([["x", "y"]], k0=1000))
    # a larger k0 flattens the gap between rank 1 and rank 2
    assert (small_k0["x"] - small_k0["y"]) > (large_k0["x"] - large_k0["y"])


# --- weighted fusion (DEC-099/DEBT-090 fix round 1, block fusion-pool-fix, variant 2a) -----


def test_rrf_no_weights_matches_the_original_unweighted_behaviour() -> None:
    """``weights=None`` (every caller before this block) must keep scoring exactly as
    before -- same numeric result as calling with no ``weights`` kwarg at all."""
    unweighted = reciprocal_rank_fusion([["a", "b"], ["b", "a"]])
    explicit_equal = reciprocal_rank_fusion([["a", "b"], ["b", "a"]], weights=[1.0, 1.0])
    assert unweighted == explicit_equal


def test_rrf_weights_let_one_list_dominate_a_disagreement() -> None:
    """Fails on pre-fix-round-1 code: ``reciprocal_rank_fusion`` has no ``weights``
    parameter at all. With list 0 trusted much more than list 1, the uid list 0 ranks
    first must win even though list 1 ranks it last."""
    list0 = ["a", "b"]
    list1 = ["b", "a"]
    fused = dict(reciprocal_rank_fusion([list0, list1], weights=[0.9, 0.1]))
    assert fused["a"] > fused["b"]


def test_rrf_weights_length_must_match_the_lists() -> None:
    with pytest.raises(ValueError):
        reciprocal_rank_fusion([["a"], ["b"]], weights=[1.0])


def test_hybrid_search_fuses_with_the_070_030_vector_bm25_weighting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DEC-099/DEBT-090 fix round 1 (variant 2a): ``hybrid_search`` must call
    ``reciprocal_rank_fusion`` with ``weights=[0.7, 0.3]`` ([vector_uids, bm25_uids] order)
    instead of the unweighted default. Fails on pre-fix-round-1 code (no ``weights`` kwarg
    passed at all, equivalent to ``[1.0, 1.0]``)."""
    import rag_app.retrieval as retrieval

    monkeypatch.setattr(retrieval, "_vector_uids", lambda *_a, **_k: ["a", "b"])
    monkeypatch.setattr(retrieval, "_bm25_uids", lambda *_a, **_k: ["b", "c"])
    monkeypatch.setattr(
        retrieval,
        "_load_chunks",
        lambda _session, uids, *_a, **_k: {
            uid: RetrievedChunk(
                chunk_uid=uid, heading="h", text="t", version="2021", effective_date=None, score=0.0
            )
            for uid in uids
        },
    )

    captured: dict[str, object] = {}
    real_rrf = retrieval.reciprocal_rank_fusion

    def _capturing_rrf(result_lists: list[list[str]], **kwargs: object) -> list[tuple[str, float]]:
        captured["result_lists"] = result_lists
        captured["weights"] = kwargs.get("weights")
        return real_rrf(result_lists, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(retrieval, "reciprocal_rank_fusion", _capturing_rrf)

    class _FakeEmbedder:
        def embed_one(self, _query: str) -> list[float]:
            return [0.1, 0.2]

    retrieval.hybrid_search(object(), "q", embedder=_FakeEmbedder())  # type: ignore[arg-type]

    assert captured["result_lists"] == [["a", "b"], ["b", "c"]]
    assert captured["weights"] == [0.7, 0.3]


# --- doc_slug / diversify_candidates (T14.2.9, block 14-C3, DEC-062) -----------------------


def test_doc_slug_strips_the_trailing_ordinal() -> None:
    """Fails on pre-14-C3 code: the function does not exist."""
    assert doc_slug("top10-2025-presentation-pdf::19") == "top10-2025-presentation-pdf"
    assert doc_slug("cs-sql-injection-prevention::0") == "cs-sql-injection-prevention"


def _fused(*uids: str) -> list[tuple[str, float]]:
    """Descending scores matching list order, so re-sorting bugs would be visible."""
    return [(uid, 1.0 - i * 0.01) for i, uid in enumerate(uids)]


def test_diversify_candidates_caps_one_dominant_document() -> None:
    """DEC-062's own failure: a single document (6 near-duplicate chunks) occupied the WHOLE
    raw candidate pool, crowding out the one relevant chunk from a different document."""
    fused = _fused(
        "deck::0", "deck::1", "deck::2", "deck::3", "deck::4", "deck::5", "correct-doc::0"
    )
    # top_k == the non-dominant candidate count the cap should make room for (3): without
    # capping, the first 4 entries (all "deck") would fill the whole pool and
    # "correct-doc::0" would never be reached at all.
    result = diversify_candidates(fused, top_k=3, max_per_document=2)
    docs = [doc_slug(uid) for uid, _ in result]
    assert docs.count("deck") == 2  # capped, not 3
    assert "correct-doc::0" in [uid for uid, _ in result]  # room was made for it


def test_diversify_candidates_preserves_score_order_within_the_cap() -> None:
    fused = _fused("a::0", "b::0", "a::1", "c::0")
    result = diversify_candidates(fused, top_k=4, max_per_document=2)
    assert [uid for uid, _ in result] == ["a::0", "b::0", "a::1", "c::0"]


def test_diversify_candidates_never_shrinks_the_pool_below_top_k() -> None:
    """A single-document corpus (or every other document already capped/exhausted) must
    still fill ``top_k`` by backfilling from the capped-out overflow, in its own order --
    diversity must never cost RECALL by returning fewer candidates than fusion found."""
    fused = _fused("only::0", "only::1", "only::2", "only::3", "only::4")
    result = diversify_candidates(fused, top_k=4, max_per_document=2)
    assert len(result) == 4
    assert [uid for uid, _ in result] == ["only::0", "only::1", "only::2", "only::3"]


def test_diversify_candidates_is_a_no_op_when_already_diverse() -> None:
    fused = _fused("a::0", "b::0", "c::0", "d::0")
    assert diversify_candidates(fused, top_k=4, max_per_document=2) == fused


# --- known limitation re-investigated, no safe general fix found (block retrieval-rank-fix,
# DEBT-090; full diagnosis + attempted fixes + their measured regressions in the ADR's
# "chunk dominance re-investigated" section, docs/adr/adr_phase11_stability.md) -------------


def test_rrf_can_bury_a_chunk_found_strongly_by_only_one_list() -> None:
    """Pins the exact mechanism diagnosed live for ``dlg-followup-es-1-back`` turn 1
    (DEBT-090): a chunk found by BOTH lists, even at moderate ranks, out-scores a DIFFERENT
    chunk found at a STRONG rank by only one list -- RRF rewards cross-list agreement over
    single-list strength. Live evidence: the correct answer chunk
    (``cs-os-command-injection-defense::2``) was found only by vector search (rank 3 of 30)
    because its own prose never repeats the query's words, while two "Introduction" chunks of
    the SAME document were found by both vector AND BM25 (weaker individual ranks) and so
    out-scored it after fusion, landing it at RRF rank 16 -- outside the diversified top-10
    candidate pool the cross-encoder ever sees. This is not itself a bug in
    ``reciprocal_rank_fusion``/``diversify_candidates`` (both behave exactly as designed); it
    documents why no change tried to EITHER function, nor to the cross-encoder's own scoring,
    was found safe (see the ADR): fixing this exact pattern general-purpose measurably
    regressed other already-correct golden-set turns in every variant tried.
    """
    vector_only_strong = ["correct::2", "decoy-a::0"]  # correct::2 found strongly, rank 1
    both_lists_moderate_vector = ["other::0", "other::1", "correct::2"]
    both_lists_moderate_bm25 = ["other::1", "other::0", "decoy-b::0"]
    fused = dict(
        reciprocal_rank_fusion(
            [vector_only_strong, both_lists_moderate_vector, both_lists_moderate_bm25]
        )
    )
    # "correct::2" is rank 1 in ONE list and rank 3 in another; "other::0"/"other::1" are only
    # ever moderate (ranks 1-2) but appear in TWO of the three lists each -- they still win.
    assert fused["other::0"] > fused["correct::2"]
    assert fused["other::1"] > fused["correct::2"]


# --- DA-13-G1-2: direct unit test for hybrid_search's own atomic-step wiring --------------


def _step_counts() -> dict[tuple[str, str], float]:
    """Mirrors ``test_generation.py::_step_counts()`` -- current observation counts per
    (stage, step), read from the REAL process-wide ``metrics.REGISTRY``; tests only ever
    assert a before/after DELTA, so sharing the registry with the rest of the pytest
    session is harmless."""
    from rag_app import metrics as real_metrics

    out: dict[tuple[str, str], float] = {}
    for metric in real_metrics.REGISTRY.collect():
        if metric.name != "secrag_chat_step_seconds":
            continue
        for sample in metric.samples:
            if sample.name.endswith("_count"):
                out[(sample.labels["stage"], sample.labels["step"])] = sample.value
    return out


def test_hybrid_search_emits_exactly_its_allow_listed_steps(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DA-13-G1-2: unlike ``test_generation.py``'s atomic-step tests (which monkeypatch
    ``hybrid_search`` away entirely), this calls the REAL ``retrieval.hybrid_search`` --
    only its DB-touching helpers and the embedder are faked -- so a typo in one of its 5
    literal (stage, step) pairs (``metrics.observe_step`` raises on an unlisted pair) would
    fail THIS test directly, instead of only the slow, Ollama+DB-backed e2e chat turn.

    T13.8.9 (DA-13-G1-fix-1): ALSO wraps the real call's own ``timing.stage("embed")``/
    ``timing.stage("hybrid_search")`` (the two internal stages ``hybrid_search`` already
    opens -- UI pipeline stage "retrieving" spans both) via ``on_stage`` and asserts the real
    step-sum is within a tight tolerance of the real stage total -- the synthetic
    ``test_metrics.py`` sum test can't catch a regression of the 13-G1-fix (e.g.
    ``load_chunks`` moved back outside ``hybrid_search``'s own ``with`` block) because it
    never calls this real code path; this test now would."""
    import time

    import rag_app.retrieval as retrieval
    from rag_app import metrics as real_metrics
    from rag_app import timing

    monkeypatch.setattr(retrieval, "_vector_uids", lambda *_a, **_k: ["a", "b"])
    monkeypatch.setattr(retrieval, "_bm25_uids", lambda *_a, **_k: ["b", "c"])

    def _fake_load_chunks(
        _session: object, uids: list[str], *_a: object, **_k: object
    ) -> dict[str, RetrievedChunk]:
        # A deliberate, measurable delay: with trivial fake data every step is otherwise
        # sub-millisecond, so a genuine "this step fell outside the stage span" regression
        # (DA-13-G1-1's own load_chunks case) would be invisible against timer noise without
        # it.
        time.sleep(0.05)
        return {
            uid: RetrievedChunk(
                chunk_uid=uid, heading="h", text="t", version="2021", effective_date=None, score=0.0
            )
            for uid in uids
        }

    monkeypatch.setattr(retrieval, "_load_chunks", _fake_load_chunks)

    class _FakeEmbedder:
        def embed_one(self, _query: str) -> list[float]:
            return [0.1, 0.2]

    step_durations: dict[tuple[str, str], float] = {}

    def _capturing_on_step(stage: str, step: str, elapsed_s: float) -> None:
        step_durations[(stage, step)] = step_durations.get((stage, step), 0.0) + elapsed_s
        real_metrics.observe_step(stage, step, elapsed_s)

    stage_totals: dict[str, float] = {}

    def _capturing_on_stage(stage: str, elapsed_s: float) -> None:
        stage_totals[stage] = stage_totals.get(stage, 0.0) + elapsed_s

    before = _step_counts()
    with timing.recorder(streaming=False, on_step=_capturing_on_step, on_stage=_capturing_on_stage):
        chunks = retrieval.hybrid_search(None, "q", embedder=_FakeEmbedder())  # type: ignore[arg-type]
    after = _step_counts()

    assert [c.chunk_uid for c in chunks]  # the fakes above produced at least one chunk
    retrieving_pairs = (
        ("retrieving", "embed_query"),
        ("retrieving", "vector_search"),
        ("retrieving", "bm25_search"),
        ("retrieving", "rrf_fusion"),
        ("retrieving", "load_chunks"),
    )
    for pair in retrieving_pairs:
        assert after.get(pair, 0.0) > before.get(pair, 0.0), pair

    # DA-13-G1-1/13-G1-fix: the "retrieving" UI stage's step-sum must equal the sum of the
    # TWO real internal stages hybrid_search opens (embed + hybrid_search) -- never diverge by
    # more than context-manager overhead (a few ms on a loaded CI box, nowhere near a real
    # untracked-gap regression, which would be the whole load_chunks step's own duration). The
    # injected 0.05s delay on load_chunks makes this assertion actually discriminate.
    real_step_sum = sum(step_durations.get(pair, 0.0) for pair in retrieving_pairs)
    real_stage_total = stage_totals.get("embed", 0.0) + stage_totals.get("hybrid_search", 0.0)
    assert step_durations.get(("retrieving", "load_chunks"), 0.0) >= 0.04  # the delay landed
    assert real_step_sum == pytest.approx(real_stage_total, abs=0.02)
