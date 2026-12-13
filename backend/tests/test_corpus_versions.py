"""DB-level checks for migration 0018 (``corpus_versions``, T17.pre.0/0a/0b/0c, block 17-A).

Marker ``db`` -- run in gate ``--full`` and CI, same convention as ``test_db_schema.py``. No
Ollama needed: embeddings are a constant stub vector, real only against pgvector/Postgres.
"""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from rag_app.db.models import EMBEDDING_DIM
from rag_app.indexing import activate_corpus_version, index_chunks, register_corpus_version
from rag_app.retrieval import _bm25_uids, _vector_uids

pytestmark = pytest.mark.db


_CONST_VECTOR = [1.0] + [0.0] * (EMBEDDING_DIM - 1)  # non-zero: pgvector's `<=>` cosine
# distance is undefined for an all-zero vector -- any fixed unit vector keeps every test
# chunk at distance 0 from every other, which is fine (these tests check corpus_version
# SCOPING, never ranking).


class _ConstEmbedder:
    """Deterministic, Ollama-free embedder: every text gets the SAME vector, so these
    tests only need Postgres/pgvector, never a running Ollama."""

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [list(_CONST_VECTOR) for _ in texts]


def _record(uid: str, slug: str, text_: str) -> dict[str, Any]:
    return {"id": uid, "doc_slug": slug, "text": text_, "ordinal": 0, "version": "2021"}


def test_corpus_versions_table_backfilled_as_version_1_active(db_engine: Engine) -> None:
    """Fails on pre-0018 code: the table does not exist at all."""
    with db_engine.connect() as conn:
        row = conn.execute(text("SELECT version, active FROM corpus_versions")).one()
    assert row.version == 1
    assert row.active is True


def test_existing_chunks_backfilled_to_corpus_version_1(db_engine: Engine) -> None:
    """Fails on pre-0018 code: ``chunks`` has no ``corpus_version`` column at all."""
    with Session(db_engine) as session:
        index_chunks(session, [_record("t17a::0", "t17a-doc", "x")], _ConstEmbedder())
        value = session.execute(
            text("SELECT corpus_version FROM chunks WHERE chunk_uid = 't17a::0'")
        ).scalar_one()
    assert value == 1


def test_composite_unique_constraint_is_additive_chunk_uid_still_globally_unique(
    db_engine: Engine,
) -> None:
    """Fails on pre-17-A code: neither constraint exists at all. Also pins the
    expand-only design decision (migration 0018's own docstring, ``migration_guard.py``):
    ``chunk_uid``'s PRE-EXISTING global unique constraint is kept, not dropped, so reusing
    the same ``chunk_uid`` under a DIFFERENT ``corpus_version`` still raises -- the new
    ``(chunk_uid, corpus_version)`` constraint is additive, never a replacement."""
    with Session(db_engine) as session:
        constraint_names = set(
            session.execute(
                text(
                    "SELECT conname FROM pg_constraint con "
                    "JOIN pg_class rel ON rel.oid = con.conrelid "
                    "WHERE rel.relname = 'chunks' AND con.contype = 'u'"
                )
            ).scalars()
        )
        assert "chunks_chunk_uid_key" in constraint_names  # pre-existing, kept
        assert "chunks_chunk_uid_corpus_version_key" in constraint_names  # new, additive

        register_corpus_version(session, 2)
        record = _record("dup::0", "dup-doc", "x")
        index_chunks(session, [record], _ConstEmbedder(), corpus_version=1)
        with pytest.raises(IntegrityError):
            index_chunks(session, [record], _ConstEmbedder(), corpus_version=2)
        session.rollback()


def test_reindexing_one_corpus_version_leaves_another_untouched(db_engine: Engine) -> None:
    """Fails on pre-17-A code: the old full wipe (``session.query(Chunk).delete()`` +
    ``session.query(Document).delete()``) deleted EVERY corpus version on every run."""
    embedder = _ConstEmbedder()
    with Session(db_engine) as session:
        register_corpus_version(session, 2)
        index_chunks(session, [_record("v1::0", "v1-doc", "old")], embedder, corpus_version=1)
        index_chunks(session, [_record("v2::0", "v2-doc", "kept")], embedder, corpus_version=2)

        # Re-index version 1 with DIFFERENT content -- must not touch version 2 at all.
        index_chunks(session, [_record("v1::0", "v1-doc", "new")], embedder, corpus_version=1)

        v2_count = session.execute(
            text("SELECT count(*) FROM chunks WHERE corpus_version = 2")
        ).scalar_one()
        v1_text = session.execute(
            text("SELECT text FROM chunks WHERE chunk_uid = 'v1::0'")
        ).scalar_one()
    assert v2_count == 1
    assert v1_text == "new"


def test_register_corpus_version_is_idempotent(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        register_corpus_version(session, 5)
        register_corpus_version(session, 5)  # must not raise (ON CONFLICT DO NOTHING)
        count = session.execute(
            text("SELECT count(*) FROM corpus_versions WHERE version = 5")
        ).scalar_one()
    assert count == 1


def test_activate_corpus_version_switches_the_active_flag_and_rebuilds_the_partial_index(
    db_engine: Engine,
) -> None:
    """Fails on pre-17-A code: the function does not exist.

    ``db_url`` is session-scoped (one shared database for the whole test session, per
    ``conftest.py``'s own docstring) -- this test MUST restore ``active`` to 1 before
    returning, or every OTHER test in the session that resolves the default/active
    corpus version afterwards would silently see version 2 instead."""
    with Session(db_engine) as session:
        register_corpus_version(session, 2)
        record = _record("act::0", "act-doc", "x")
        index_chunks(session, [record], _ConstEmbedder(), corpus_version=2)

        activate_corpus_version(session, 2)
        try:
            active_rows = (
                session.execute(text("SELECT version FROM corpus_versions WHERE active"))
                .scalars()
                .all()
            )
            index_def = session.execute(
                text(
                    "SELECT indexdef FROM pg_indexes WHERE indexname = 'ix_chunks_embedding_active'"
                )
            ).scalar_one()
        finally:
            activate_corpus_version(session, 1)  # restore for every later db test
    assert active_rows == [2]
    assert "corpus_version = 2" in index_def


def test_vector_and_bm25_uids_default_to_the_active_corpus_version_only(db_engine: Engine) -> None:
    """Fails on pre-17-A code: ``_vector_uids``/``_bm25_uids`` had no ``corpus_version``
    parameter and no such filter at all -- a chunk from an inactive corpus version would
    have been just as reachable as the active one."""
    embedder = _ConstEmbedder()
    with Session(db_engine) as session:
        register_corpus_version(session, 2)
        rec1 = _record("vec1::0", "vec1-doc", "unique needle term one")
        rec2 = _record("vec2::0", "vec2-doc", "unique needle term two")
        index_chunks(session, [rec1], embedder, corpus_version=1)
        index_chunks(session, [rec2], embedder, corpus_version=2)

        default_vector_uids = _vector_uids(session, _CONST_VECTOR, 10, None)
        v2_vector_uids = _vector_uids(session, _CONST_VECTOR, 10, None, corpus_version=2)
        default_bm25_uids = _bm25_uids(session, "needle", 10, None)
        v2_bm25_uids = _bm25_uids(session, "needle", 10, None, corpus_version=2)

    assert "vec1::0" in default_vector_uids and "vec2::0" not in default_vector_uids
    assert "vec2::0" in v2_vector_uids
    assert "vec1::0" in default_bm25_uids and "vec2::0" not in default_bm25_uids
    assert "vec2::0" in v2_bm25_uids
