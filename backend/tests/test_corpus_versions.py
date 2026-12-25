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
from rag_app.indexing import (
    CorpusVersionSlugCollisionError,
    activate_corpus_version,
    index_chunks,
    register_corpus_version,
)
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


def _record(uid: str, slug: str, text_: str, **extra: Any) -> dict[str, Any]:
    return {"id": uid, "doc_slug": slug, "text": text_, "ordinal": 0, "version": "2021", **extra}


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
    ``(chunk_uid, corpus_version)`` constraint is additive, never a replacement.

    DA-17-B-1 (block 17-B fix round 1): the SAME ``doc_slug`` for both calls would now be
    refused earlier by ``_upsert_document``'s own cross-version guard
    (``CorpusVersionSlugCollisionError``, see
    ``test_upsert_document_refuses_a_slug_that_already_belongs_to_a_different_corpus_version``
    below) before the chunk-level INSERT is ever reached -- this test now uses two
    DIFFERENT slugs (same ``chunk_uid``) to isolate the ``chunk_uid`` constraint check from
    that new, independent guard.
    """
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
        index_chunks(
            session, [_record("dup::0", "v1-dup-doc", "x")], _ConstEmbedder(), corpus_version=1
        )
        with pytest.raises(IntegrityError):
            index_chunks(
                session,
                [_record("dup::0", "v2-dup-doc", "x")],
                _ConstEmbedder(),
                corpus_version=2,
            )
        session.rollback()


def test_upsert_document_refuses_a_slug_that_already_belongs_to_a_different_corpus_version(
    db_engine: Engine,
) -> None:
    """DA-17-B-1 (block 17-B fix round 1): fails on pre-fix code, which had no such guard
    at all -- indexing version 2 with a slug version 1 already owns would have silently
    overwritten version 1's live document metadata (``_upsert_document`` upserts by slug
    across every corpus version) instead of refusing loudly, before any write."""
    with Session(db_engine) as session:
        register_corpus_version(session, 2)
        index_chunks(
            session,
            [_record("shared::0", "shared-doc", "v1 text")],
            _ConstEmbedder(),
            corpus_version=1,
        )
        with pytest.raises(CorpusVersionSlugCollisionError, match="shared-doc"):
            index_chunks(
                session,
                [_record("shared::1", "shared-doc", "v2 text")],
                _ConstEmbedder(),
                corpus_version=2,
            )
        session.rollback()

        # The guard fired BEFORE any write for version 2 -- no version-2 chunk exists,
        # and version 1's own chunk (the only evidence of a real write) is untouched.
        v2_chunk_count = session.execute(
            text("SELECT count(*) FROM chunks WHERE corpus_version = 2 AND chunk_uid = 'shared::1'")
        ).scalar_one()
        v1_text = session.execute(
            text("SELECT text FROM chunks WHERE chunk_uid = 'shared::0'")
        ).scalar_one()
    assert v2_chunk_count == 0
    assert v1_text == "v1 text"


def test_upsert_document_allows_the_same_slug_across_versions_when_opted_in_and_identical(
    db_engine: Engine,
) -> None:
    """T-corpus-v2-superset (DEC-149 = A): fails on pre-fix code --
    ``allow_cross_version_slug_reuse`` does not exist, so a deliberate v2-superset reuse of
    a v1 slug (same title/source: the SAME document, kept under v1's slug on purpose) was
    refused exactly like an accidental collision."""
    with Session(db_engine) as session:
        register_corpus_version(session, 2)
        index_chunks(
            session,
            [
                _record(
                    "shared2::0",
                    "shared-doc-2",
                    "v1 text",
                    title="Shared Doc",
                    source="https://example.com/shared",
                )
            ],
            _ConstEmbedder(),
            corpus_version=1,
        )

        index_chunks(  # must not raise
            session,
            [
                _record(
                    "shared2::v2::0",
                    "shared-doc-2",
                    "v2 text",
                    title="Shared Doc",
                    source="https://example.com/shared",
                )
            ],
            _ConstEmbedder(),
            corpus_version=2,
            allow_cross_version_slug_reuse=True,
        )

        v2_text = session.execute(
            text("SELECT text FROM chunks WHERE chunk_uid = 'shared2::v2::0'")
        ).scalar_one()
        v1_text = session.execute(
            text("SELECT text FROM chunks WHERE chunk_uid = 'shared2::0'")
        ).scalar_one()
    assert v2_text == "v2 text"
    assert v1_text == "v1 text"  # v1's own chunk untouched by v2's refresh


def test_upsert_document_still_refuses_a_slug_reuse_with_different_metadata_even_when_opted_in(
    db_engine: Engine,
) -> None:
    """T-corpus-v2-superset (DEC-149 = A): the opt-in only ever lets through a
    PROVEN-identical document -- a colliding slug with a DIFFERENT title/source is still
    refused, same as DA-17-B-1's original intent."""
    with Session(db_engine) as session:
        register_corpus_version(session, 2)
        index_chunks(
            session,
            [
                _record(
                    "shared3::0",
                    "shared-doc-3",
                    "v1 text",
                    title="Shared Doc",
                    source="https://example.com/shared",
                )
            ],
            _ConstEmbedder(),
            corpus_version=1,
        )

        with pytest.raises(CorpusVersionSlugCollisionError, match="shared-doc-3"):
            index_chunks(
                session,
                [
                    _record(
                        "shared3::v2::0",
                        "shared-doc-3",
                        "v2 text",
                        title="A DIFFERENT title",
                        source="https://example.com/shared",
                    )
                ],
                _ConstEmbedder(),
                corpus_version=2,
                allow_cross_version_slug_reuse=True,
            )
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


def test_activate_marks_a_live_version_retired_but_never_a_rejected_candidate(
    db_engine: Engine,
) -> None:
    """L7 + DA-SAB-1 against real Postgres: a promoted-then-superseded version gets
    ``retired_at``; a candidate rolled back with ``rejected=`` (eval FAIL) keeps it NULL, so
    ``compare_corpus_versions``' ``active OR retired_at IS NOT NULL`` never admits it.
    Restores v1-active and NULL ``retired_at`` on both rows (session-scoped database)."""

    def _retired(session: Session) -> dict[int, bool]:
        rows = session.execute(
            text(
                "SELECT version, retired_at IS NOT NULL FROM corpus_versions"
                " WHERE version IN (1, 2)"
            )
        ).all()
        return {int(v): bool(r) for v, r in rows}

    with Session(db_engine) as session:
        register_corpus_version(session, 2)
        session.execute(
            text("UPDATE corpus_versions SET retired_at = NULL WHERE version IN (1, 2)")
        )
        session.commit()
        try:
            activate_corpus_version(session, 2)  # candidate goes live for its eval gate
            activate_corpus_version(session, 1, rejected=2)  # eval FAIL -> rollback
            after_fail = _retired(session)
            activate_corpus_version(session, 2)  # a later attempt PASSES ...
            activate_corpus_version(session, 1)  # ... and is superseded normally
            after_pass = _retired(session)
            readable = (
                session.execute(
                    text(
                        "SELECT version FROM corpus_versions WHERE (active OR retired_at IS NOT"
                        " NULL) AND version IN (1, 2) ORDER BY version"
                    )
                )
                .scalars()
                .all()
            )
        finally:
            activate_corpus_version(session, 1)
            session.execute(
                text("UPDATE corpus_versions SET retired_at = NULL WHERE version IN (1, 2)")
            )
            session.commit()
    assert after_fail == {1: True, 2: False}  # v1 was live before; v2 failed -> unreadable
    assert after_pass == {1: True, 2: True}
    assert readable == [1, 2]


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
