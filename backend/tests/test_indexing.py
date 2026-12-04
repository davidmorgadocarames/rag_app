"""T15.4.5 (block 15-D): the hash-manifest check in ``rag_app.indexing.index_chunks``, and
``load_corpus_manifest``'s missing-file tolerance. No live database -- the DB round-trip
itself is unchanged/untested here (see ``tests/test_startup_db.py`` family for that).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rag_app.guardrails import CorpusIntegrityError, content_hash
from rag_app.indexing import index_chunks, load_corpus_manifest


def test_load_corpus_manifest_returns_none_when_the_file_does_not_exist(tmp_path: Path) -> None:
    """A pre-existing corpus generated before this control shipped has no manifest file --
    this must be ``None`` (treated as "nothing to verify"), never an exception."""
    assert load_corpus_manifest(tmp_path / "missing.manifest.json") is None


def test_load_corpus_manifest_loads_a_real_file(tmp_path: Path) -> None:
    path = tmp_path / "chunks.manifest.json"
    path.write_text(json.dumps({"doc::0": "abc123"}), encoding="utf-8")
    assert load_corpus_manifest(path) == {"doc::0": "abc123"}


class _ExplodingSession:
    """Any attribute access raises -- proves ``index_chunks`` never touched the session."""

    def __getattr__(self, name: str) -> object:
        raise RuntimeError(f"session touched ({name}) -- should have refused first")


def test_index_chunks_refuses_on_a_manifest_violation_before_touching_the_session() -> None:
    """Fails on pre-15-D code: there was no manifest parameter/check at all -- a tampered
    chunk would be indexed (and the session WOULD be touched)."""
    records = [{"id": "doc::0", "doc_slug": "doc", "text": "tampered content", "ordinal": 0}]
    manifest = {"doc::0": content_hash("original content")}  # does not match `records`

    with pytest.raises(CorpusIntegrityError):
        index_chunks(_ExplodingSession(), records, None, manifest=manifest)  # type: ignore[arg-type]


def test_index_chunks_skips_verification_when_manifest_is_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``manifest=None`` (the default) must never call the verification function at all --
    backward compatible with a pre-existing corpus that has no manifest file."""
    import rag_app.indexing as indexing_module

    def _exploding_verify(*_a: object, **_kw: object) -> object:
        raise AssertionError("verify_corpus_manifest must not be called when manifest is None")

    monkeypatch.setattr(indexing_module, "verify_corpus_manifest", _exploding_verify)

    records = [{"id": "doc::0", "doc_slug": "doc", "text": "anything", "ordinal": 0}]
    with pytest.raises(RuntimeError, match="session touched"):
        index_chunks(_ExplodingSession(), records, None, manifest=None)  # type: ignore[arg-type]


def test_index_chunks_invalidates_the_answer_cache_unconditionally_after_indexing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T15.7.3/cache-A follow-up (block 15-D): "corpus re-index" is one of the three
    UNCONDITIONAL answer-cache flush triggers. Fails on pre-15-D code: nothing called
    invalidate_all() here at all. No real database -- a MagicMock session stands in (this
    function's own DB round-trip is covered elsewhere, by the db-marked tests)."""
    from unittest.mock import MagicMock

    from rag_app import cache as cache_module

    cache_module.reset_answer_cache_for_tests()
    real_cache = cache_module.get_answer_cache()
    calls: list[bool] = []
    monkeypatch.setattr(real_cache, "invalidate_all", lambda: calls.append(True))

    session = MagicMock()
    embedder = MagicMock()
    embedder.embed.return_value = [[0.0]]
    records = [{"id": "doc::0", "doc_slug": "doc", "text": "hello", "ordinal": 0, "version": "v1"}]

    index_chunks(session, records, embedder)

    assert calls == [True]
    session.commit.assert_called_once()
