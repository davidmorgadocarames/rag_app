"""T15.4.5 (block 15-D): ``run_ingestion`` writes a hash manifest alongside ``chunks.jsonl``.

No live LLM/database -- a tiny real markdown source on a temp ``data_dir``.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rag_app.guardrails import content_hash
from rag_app.ingestion.pipeline import MANIFEST_FILENAME, SlugCollisionError, run_ingestion


def _make_data_dir(tmp_path: Path) -> Path:
    data_dir = tmp_path / "data"
    (data_dir / "raw_md").mkdir(parents=True)
    (data_dir / "raw_md" / "doc-a.md").write_text(
        "# Heading\n\nSome genuine security content about SQL injection.\n",
        encoding="utf-8",
    )
    manifest = {
        "items": [
            {
                "slug": "doc-a",
                "kind": "md",
                "filename": "doc-a.md",
                "title": "Doc A",
                "version": "2021",
                "url": "https://example.com/doc-a",
                "effective_date": None,
                "category_rank": 1,
            }
        ]
    }
    (data_dir / "corpus_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return data_dir


def test_run_ingestion_writes_a_hash_manifest_next_to_chunks_jsonl(tmp_path: Path) -> None:
    """Fails on pre-15-D code: no ``chunks.manifest.json`` was ever written."""
    data_dir = _make_data_dir(tmp_path)

    run_ingestion(data_dir, chunk_size=500, chunk_overlap=0)

    manifest_path = data_dir / "chunks" / MANIFEST_FILENAME
    assert manifest_path.exists()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest  # at least one chunk id
    for chunk_id, digest in manifest.items():
        assert chunk_id.startswith("doc-a::")
        assert len(digest) == 64  # sha256 hex


def test_run_ingestion_manifest_hash_matches_the_actual_chunk_text(tmp_path: Path) -> None:
    data_dir = _make_data_dir(tmp_path)

    run_ingestion(data_dir, chunk_size=500, chunk_overlap=0)

    manifest = json.loads((data_dir / "chunks" / MANIFEST_FILENAME).read_text(encoding="utf-8"))
    records = [
        json.loads(line)
        for line in (data_dir / "chunks" / "chunks.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    for record in records:
        assert manifest[record["id"]] == content_hash(record["text"])


# --- T17.pre.3 (block 17-B): a second corpus manifest, into its own output dirs -------------


def test_run_ingestion_accepts_a_separate_manifest_and_output_dirs_without_touching_the_default(
    tmp_path: Path,
) -> None:
    """Fails on pre-17-B code: ``run_ingestion`` only ever read ``corpus_manifest.json``
    and wrote to ``markdown``/``chunks`` -- there was no way to ingest a SECOND corpus
    (e.g. the extended fetch) without first overwriting the default corpus's
    ``chunks/chunks.jsonl``, the file ``rag_app.indexing``'s own default/the gate's
    ``--make-seed`` step reads for corpus version 1."""
    data_dir = _make_data_dir(tmp_path)  # default corpus_manifest.json / raw_md / doc-a
    (data_dir / "raw_md_extended").mkdir(parents=True)
    (data_dir / "raw_md_extended" / "doc-b.md").write_text(
        "# Heading\n\nSome genuine security content about XSS.\n", encoding="utf-8"
    )
    extended_manifest = {
        "items": [
            {
                "slug": "doc-b",
                "kind": "md",
                "filename": "doc-b.md",
                "title": "Doc B",
                "version": "current",
                "url": "https://example.com/doc-b",
                "effective_date": None,
                "category_rank": None,
            }
        ]
    }
    (data_dir / "corpus_manifest_extended.json").write_text(
        json.dumps(extended_manifest), encoding="utf-8"
    )

    run_ingestion(
        data_dir,
        chunk_size=500,
        chunk_overlap=0,
        manifest_path=data_dir / "corpus_manifest_extended.json",
        raw_md_dir=data_dir / "raw_md_extended",
        markdown_dir=data_dir / "markdown_extended",
        chunks_dir=data_dir / "chunks_extended",
    )

    # The default corpus's own chunks.jsonl/markdown are untouched (never created by this
    # call at all -- proves the two runs are fully independent).
    assert not (data_dir / "chunks").exists()
    assert not (data_dir / "markdown").exists()

    extended_chunks = (data_dir / "chunks_extended" / "chunks.jsonl").read_text(encoding="utf-8")
    assert "doc-b::0" in extended_chunks
    assert (data_dir / "markdown_extended" / "doc-b.md").exists()
    assert (data_dir / "chunks_extended" / MANIFEST_FILENAME).exists()


# --- DA-17-B-1 (block 17-B fix round 1): slug disjointness, default vs. non-default -------


def test_run_ingestion_refuses_a_non_default_manifest_that_shares_a_slug_with_the_default(
    tmp_path: Path,
) -> None:
    """Fails on pre-fix code: a manifest sharing a slug with the default corpus was
    ingested without any check, and would later silently overwrite the default corpus's
    document metadata (``indexing._upsert_document`` upserts by slug across every
    version)."""
    data_dir = _make_data_dir(tmp_path)  # default corpus_manifest.json has slug "doc-a"
    (data_dir / "raw_md_extended").mkdir(parents=True)
    (data_dir / "raw_md_extended" / "doc-a.md").write_text(
        "# Heading\n\nColliding slug, different content.\n", encoding="utf-8"
    )
    colliding_manifest = {
        "items": [
            {
                "slug": "doc-a",  # same slug as the default manifest's own item
                "kind": "md",
                "filename": "doc-a.md",
                "title": "Doc A (extended)",
                "version": "current",
                "url": "https://example.com/doc-a-extended",
                "effective_date": None,
                "category_rank": None,
            }
        ]
    }
    (data_dir / "corpus_manifest_extended.json").write_text(
        json.dumps(colliding_manifest), encoding="utf-8"
    )

    with pytest.raises(SlugCollisionError, match="doc-a"):
        run_ingestion(
            data_dir,
            chunk_size=500,
            chunk_overlap=0,
            manifest_path=data_dir / "corpus_manifest_extended.json",
            raw_md_dir=data_dir / "raw_md_extended",
            markdown_dir=data_dir / "markdown_extended",
            chunks_dir=data_dir / "chunks_extended",
        )

    # Refused BEFORE any chunk/markdown was written for the colliding manifest.
    assert not (data_dir / "chunks_extended").exists()
    assert not (data_dir / "markdown_extended").exists()


def test_run_ingestion_allows_a_non_default_manifest_with_no_slug_overlap(
    tmp_path: Path,
) -> None:
    """The happy path (no collision, e.g. the existing
    ``test_run_ingestion_accepts_a_separate_manifest_and_output_dirs...`` test above) still
    works after the DA-17-B-1 guard was added -- this asserts the guard itself raises
    nothing when disjoint, the exact code path the guard's own early-return must take."""
    data_dir = _make_data_dir(tmp_path)  # default manifest has slug "doc-a" only
    (data_dir / "raw_md_extended").mkdir(parents=True)
    (data_dir / "raw_md_extended" / "doc-c.md").write_text(
        "# Heading\n\nNo collision here.\n", encoding="utf-8"
    )
    disjoint_manifest = {
        "items": [
            {
                "slug": "doc-c",
                "kind": "md",
                "filename": "doc-c.md",
                "title": "Doc C",
                "version": "current",
                "url": "https://example.com/doc-c",
                "effective_date": None,
                "category_rank": None,
            }
        ]
    }
    (data_dir / "corpus_manifest_extended.json").write_text(
        json.dumps(disjoint_manifest), encoding="utf-8"
    )

    run_ingestion(  # must not raise
        data_dir,
        chunk_size=500,
        chunk_overlap=0,
        manifest_path=data_dir / "corpus_manifest_extended.json",
        raw_md_dir=data_dir / "raw_md_extended",
        markdown_dir=data_dir / "markdown_extended",
        chunks_dir=data_dir / "chunks_extended",
    )

    assert (data_dir / "chunks_extended" / "chunks.jsonl").exists()


def test_run_ingestion_on_the_default_manifest_itself_never_checks_for_collisions(
    tmp_path: Path,
) -> None:
    """Ingesting the default manifest (``manifest_path`` omitted/equal to the default) must
    never compare it against itself -- every slug in a manifest trivially collides with
    itself, which would make the documented default command
    (``python -m rag_app.ingestion --data-dir ../data``, README.md Sec 4) always raise."""
    data_dir = _make_data_dir(tmp_path)

    run_ingestion(data_dir, chunk_size=500, chunk_overlap=0)  # must not raise

    assert (data_dir / "chunks" / "chunks.jsonl").exists()


# --- T-corpus-v2-superset (DEC-149 = A): allow_default_slug_overlap -------------------


def test_run_ingestion_allows_an_identical_slug_overlap_when_opted_in(tmp_path: Path) -> None:
    """DEC-149 = A: fails on pre-fix code -- ``allow_default_slug_overlap`` does not
    exist, so a deliberate v1-superset manifest (same slug, same title/url -- the SAME
    document kept under v1's slug on purpose) was refused exactly like a genuine
    accidental collision."""
    data_dir = _make_data_dir(tmp_path)  # default manifest has slug "doc-a"
    (data_dir / "raw_md_extended").mkdir(parents=True)
    (data_dir / "raw_md_extended" / "doc-a.md").write_text(
        "# Heading\n\nSome genuine security content about SQL injection.\n",
        encoding="utf-8",
    )
    superset_manifest = {
        "items": [
            {
                "slug": "doc-a",  # same slug, same title/url: the SAME document as v1's
                "kind": "md",
                "filename": "doc-a.md",
                "title": "Doc A",
                "version": "2021",
                "url": "https://example.com/doc-a",
                "effective_date": None,
                "category_rank": 1,
            }
        ]
    }
    (data_dir / "corpus_manifest_extended.json").write_text(
        json.dumps(superset_manifest), encoding="utf-8"
    )

    run_ingestion(  # must not raise
        data_dir,
        chunk_size=500,
        chunk_overlap=0,
        manifest_path=data_dir / "corpus_manifest_extended.json",
        raw_md_dir=data_dir / "raw_md_extended",
        markdown_dir=data_dir / "markdown_extended",
        chunks_dir=data_dir / "chunks_extended",
        allow_default_slug_overlap=True,
    )

    extended_chunks = (data_dir / "chunks_extended" / "chunks.jsonl").read_text(encoding="utf-8")
    # Namespaced id (never "doc-a::0", which is the GLOBALLY-unique chunk_uid the default
    # corpus's own re-indexed chunk for "doc-a" would use in the database). EXACTLY ONE
    # "::" (DA-corpus-v2-superset-1 fix round 2) -- see the round-trip test below.
    assert '"id": "doc-a::corpus_manifest_extended-0"' in extended_chunks
    assert '"doc_slug": "doc-a"' in extended_chunks  # document identity still shared


def test_namespaced_chunk_id_still_recovers_the_real_slug_through_every_consumer(
    tmp_path: Path,
) -> None:
    """DA-corpus-v2-superset-1 (BLOCKER, fix round 2): every consumer that recovers a
    chunk's document slug from ``chunk_uid`` assumes EXACTLY one "::" separator
    (``rsplit("::", 1)[0]``) -- the fix-round-1 namespaced id
    (``f"{slug}::{stem}::{ordinal}"``) broke this for every v1-overlap document,
    reproducing DEC-149's own motivating eval failure. Proven here against the REAL
    helpers (not a reimplementation), both in ``retrieval`` (used by
    ``diversify_candidates``/the admin probes) and ``eval.runner`` (feeds
    ``retrieval_recall``/``noisy_recall``/``follow_up_resolution``)."""
    from rag_app.eval.runner import _doc_slug as eval_doc_slug
    from rag_app.retrieval import doc_slug as retrieval_doc_slug

    data_dir = _make_data_dir(tmp_path)  # default manifest has slug "doc-a"
    (data_dir / "raw_md_extended").mkdir(parents=True)
    (data_dir / "raw_md_extended" / "doc-a.md").write_text(
        "# Heading\n\nSome genuine security content about SQL injection.\n",
        encoding="utf-8",
    )
    superset_manifest = {
        "items": [
            {
                "slug": "doc-a",
                "kind": "md",
                "filename": "doc-a.md",
                "title": "Doc A",
                "version": "2021",
                "url": "https://example.com/doc-a",
                "effective_date": None,
                "category_rank": 1,
            }
        ]
    }
    (data_dir / "corpus_manifest_extended.json").write_text(
        json.dumps(superset_manifest), encoding="utf-8"
    )

    run_ingestion(
        data_dir,
        chunk_size=500,
        chunk_overlap=0,
        manifest_path=data_dir / "corpus_manifest_extended.json",
        raw_md_dir=data_dir / "raw_md_extended",
        markdown_dir=data_dir / "markdown_extended",
        chunks_dir=data_dir / "chunks_extended",
        allow_default_slug_overlap=True,
    )

    records = [
        json.loads(line)
        for line in (data_dir / "chunks_extended" / "chunks.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    assert records, "expected at least one namespaced chunk record"
    for record in records:
        chunk_uid = record["id"]
        assert "::" in chunk_uid
        assert retrieval_doc_slug(chunk_uid) == record["doc_slug"] == "doc-a"
        assert eval_doc_slug(chunk_uid) == record["doc_slug"] == "doc-a"

    # The old, pre-fix-round-1 shape (a plain "slug::ordinal") must keep resolving too.
    assert retrieval_doc_slug("doc-c::0") == "doc-c"
    assert eval_doc_slug("doc-c::0") == "doc-c"


def test_run_ingestion_still_refuses_a_slug_overlap_with_different_metadata_even_when_opted_in(
    tmp_path: Path,
) -> None:
    """DEC-149 = A: the opt-in only ever lets through a PROVEN-identical document -- a
    colliding slug with a DIFFERENT title/url is still refused, same as DA-17-B-1's
    original intent (never silently overwrite a different document's metadata)."""
    data_dir = _make_data_dir(tmp_path)  # default manifest's doc-a has title "Doc A"
    (data_dir / "raw_md_extended").mkdir(parents=True)
    (data_dir / "raw_md_extended" / "doc-a.md").write_text(
        "# Heading\n\nColliding slug, genuinely different content.\n", encoding="utf-8"
    )
    colliding_manifest = {
        "items": [
            {
                "slug": "doc-a",
                "kind": "md",
                "filename": "doc-a.md",
                "title": "Doc A (extended, DIFFERENT)",
                "version": "current",
                "url": "https://example.com/doc-a-extended",
                "effective_date": None,
                "category_rank": None,
            }
        ]
    }
    (data_dir / "corpus_manifest_extended.json").write_text(
        json.dumps(colliding_manifest), encoding="utf-8"
    )

    with pytest.raises(SlugCollisionError, match="doc-a"):
        run_ingestion(
            data_dir,
            chunk_size=500,
            chunk_overlap=0,
            manifest_path=data_dir / "corpus_manifest_extended.json",
            raw_md_dir=data_dir / "raw_md_extended",
            markdown_dir=data_dir / "markdown_extended",
            chunks_dir=data_dir / "chunks_extended",
            allow_default_slug_overlap=True,
        )
    assert not (data_dir / "chunks_extended").exists()


def test_run_ingestion_does_not_namespace_non_colliding_slugs_even_when_opted_in(
    tmp_path: Path,
) -> None:
    """DEC-149 = A: ``allow_default_slug_overlap=True`` must not change the id of a chunk
    whose slug never collided with the default manifest in the first place -- today's
    already-shipped plain ``--extended`` (no v1 overlap) ingestion keeps its exact id
    shape."""
    data_dir = _make_data_dir(tmp_path)  # default manifest has slug "doc-a" only
    (data_dir / "raw_md_extended").mkdir(parents=True)
    (data_dir / "raw_md_extended" / "doc-c.md").write_text(
        "# Heading\n\nNo collision here.\n", encoding="utf-8"
    )
    disjoint_manifest = {
        "items": [
            {
                "slug": "doc-c",
                "kind": "md",
                "filename": "doc-c.md",
                "title": "Doc C",
                "version": "current",
                "url": "https://example.com/doc-c",
                "effective_date": None,
                "category_rank": None,
            }
        ]
    }
    (data_dir / "corpus_manifest_extended.json").write_text(
        json.dumps(disjoint_manifest), encoding="utf-8"
    )

    run_ingestion(
        data_dir,
        chunk_size=500,
        chunk_overlap=0,
        manifest_path=data_dir / "corpus_manifest_extended.json",
        raw_md_dir=data_dir / "raw_md_extended",
        markdown_dir=data_dir / "markdown_extended",
        chunks_dir=data_dir / "chunks_extended",
        allow_default_slug_overlap=True,
    )

    extended_chunks = (data_dir / "chunks_extended" / "chunks.jsonl").read_text(encoding="utf-8")
    assert '"id": "doc-c::0"' in extended_chunks


# --- F113 (corpus-eval-process, DEC-151): missing default manifest must fail loud --------


def test_run_ingestion_fails_loud_when_allow_overlap_is_set_but_default_manifest_is_missing(
    tmp_path: Path,
) -> None:
    """Fails on pre-F113 code: with no ``data/corpus_manifest.json`` at all (a fresh
    worktree that never fetched the default corpus), ``_manifest_slugs`` on the missing
    file returned ``set()``, so ``this_slugs & set()`` was always empty and the overlap
    check passed vacuously -- v1-slug chunks were ingested completely UN-namespaced
    (``namespace`` is only ever non-empty for a slug actually in ``collision_slugs``),
    later colliding with the real default corpus's ``chunk_uid`` values at indexing time
    (2026-12-18 corpus v2 rebuild, status/failures.md F113). Must raise here instead,
    before a single chunk is written."""
    data_dir = tmp_path / "data"
    # No corpus_manifest.json at all -- the exact F113 scenario.
    (data_dir / "raw_md_extended").mkdir(parents=True)
    (data_dir / "raw_md_extended" / "doc-a.md").write_text(
        "# Heading\n\nSame slug as v1 would use, different manifest.\n", encoding="utf-8"
    )
    extended_manifest = {
        "items": [
            {
                "slug": "doc-a",
                "kind": "md",
                "filename": "doc-a.md",
                "title": "Doc A",
                "version": "current",
                "url": "https://example.com/doc-a",
                "effective_date": None,
                "category_rank": None,
            }
        ]
    }
    (data_dir / "corpus_manifest_extended.json").write_text(
        json.dumps(extended_manifest), encoding="utf-8"
    )

    with pytest.raises(SlugCollisionError, match="F113"):
        run_ingestion(
            data_dir,
            chunk_size=500,
            chunk_overlap=0,
            manifest_path=data_dir / "corpus_manifest_extended.json",
            raw_md_dir=data_dir / "raw_md_extended",
            markdown_dir=data_dir / "markdown_extended",
            chunks_dir=data_dir / "chunks_extended",
            allow_default_slug_overlap=True,
        )
    assert not (data_dir / "chunks_extended").exists()
