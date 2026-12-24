"""Ingestion pipeline: manifest -> normalized Markdown + chunks.jsonl.

Reads ``data/corpus_manifest.json`` (produced by ``scripts/fetch_corpus.py``),
converts each source to Markdown, writes the normalized Markdown to
``data/markdown/`` (human-inspectable), chunks it, and writes every chunk with its
metadata to ``data/chunks/chunks.jsonl``.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rag_app.guardrails import build_corpus_manifest
from rag_app.hidden_text import reason_codes, scan_document
from rag_app.ingestion.chunking import chunk_markdown, normalize_markdown
from rag_app.ingestion.convert import pdf_to_markdown, read_markdown

REPO_ROOT = Path(__file__).resolve().parents[4]
DEFAULT_DATA_DIR = REPO_ROOT / "data"

# T15.4.5 (block 15-D): written alongside `chunks.jsonl`, verified again right before
# indexing (`rag_app.indexing.index_chunks`) -- see that module's own docstring for how a
# PRE-EXISTING `chunks.jsonl` without a sibling manifest (any corpus generated before this
# control shipped) is handled.
MANIFEST_FILENAME = "chunks.manifest.json"


class SlugCollisionError(ValueError):
    """Raised by :func:`run_ingestion` (DA-17-B-1, block 17-B fix round 1) when a
    NON-default manifest shares a ``slug`` with the default corpus manifest
    (``data_dir/corpus_manifest.json``). ``rag_app.indexing._upsert_document`` upserts
    documents by ``slug`` ACROSS every corpus version (``docs/corpus/CORPUS_VERSIONS.md``'s
    "different corpora produce different slugs" is a relied-on convention, not previously
    an enforced check) -- an overlapping slug would silently overwrite the other version's
    live document metadata instead of failing loudly, early, before any chunk is written."""


def _manifest_slugs(path: Path) -> set[str]:
    """Every ``slug`` in a corpus manifest file (DA-17-B-1); ``set()`` for a missing file
    (nothing to collide with yet -- e.g. a fresh checkout with no default corpus fetched)."""
    if not path.exists():
        return set()
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return {item["slug"] for item in data.get("items", []) if item.get("slug")}


def _manifest_items_by_slug(path: Path) -> dict[str, dict[str, Any]]:
    """Like :func:`_manifest_slugs` but keyed to the full item (T-corpus-v2-superset,
    DEC-149) -- needed to prove an ``allow_default_slug_overlap`` collision is the SAME
    document (identical ``title``/``url``), not an accidental rename."""
    if not path.exists():
        return {}
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return {item["slug"]: item for item in data.get("items", []) if item.get("slug")}


@dataclass
class IngestStats:
    """Summary of an ingestion run."""

    documents: int = 0
    chunks: int = 0
    skipped: int = 0
    chars: int = 0
    chunks_by_version: Counter[str] = field(default_factory=Counter)

    @property
    def avg_chunk_chars(self) -> int:
        return self.chars // self.chunks if self.chunks else 0


def _source_path(item: dict[str, Any], *, raw_md_dir: Path, raw_pdf_dir: Path) -> Path:
    base = raw_pdf_dir if item["kind"] == "pdf" else raw_md_dir
    return base / str(item["filename"])


def run_ingestion(
    data_dir: Path = DEFAULT_DATA_DIR,
    *,
    chunk_size: int,
    chunk_overlap: int,
    manifest_path: Path | None = None,
    raw_md_dir: Path | None = None,
    raw_pdf_dir: Path | None = None,
    markdown_dir: Path | None = None,
    chunks_dir: Path | None = None,
    allow_default_slug_overlap: bool = False,
) -> IngestStats:
    """Run the full ingestion over a corpus manifest.

    T17.pre.3 (block 17-B): every path below defaults to the same default-corpus layout
    this function always used (``data_dir/corpus_manifest.json``, ``data_dir/raw_md``,
    ``data_dir/markdown``, ``data_dir/chunks``) -- an existing caller that passes none of
    these keyword-only arguments sees IDENTICAL behaviour. Passing them explicitly lets a
    SECOND corpus (e.g. the extended fetch's ``corpus_manifest_extended.json`` /
    ``raw_md_extended/``) be ingested into its OWN output directories
    (``markdown_extended/``, ``chunks_extended/``), so it never overwrites the default
    corpus's ``chunks/chunks.jsonl`` that ``rag_app.indexing``'s own default/the gate's
    ``--make-seed`` step reads for corpus version 1.

    ``allow_default_slug_overlap`` (T-corpus-v2-superset, DEC-149 = A, default ``False``
    -- EVERY existing caller is unaffected): the extended fetch is now a SUPERSET of the
    default corpus (``scripts/fetch_corpus.py``'s ``superset_sources``), so its manifest
    intentionally shares some slugs with the default one (the same document, kept under
    v1's slug). Passing ``True`` lets those SPECIFIC collisions through -- but only when
    the colliding item's ``title``/``url`` are IDENTICAL to the default manifest's own
    entry (proof it is the same document, not an accidental rename); any OTHER mismatch
    still raises exactly as before. For every chunk of a colliding slug, the id is
    namespaced with this manifest's own file stem (``f"{slug}::{manifest_path.stem}-
    {ordinal}"`` instead of ``f"{slug}::{ordinal}"``) so it can never collide with the
    GLOBALLY-unique ``chunk_uid`` the default manifest's own chunks already use in the
    database (migration 0001's constraint is kept, not dropped -- see
    docs/corpus/CORPUS_VERSIONS.md). **EXACTLY ONE ``::`` overall, by design**
    (DA-corpus-v2-superset-1 fix round 2): every consumer that recovers a chunk's
    document slug from ``chunk_uid`` (``retrieval.doc_slug``, ``agentic._doc_slug``,
    ``features.py``, ``eval.benchmark._doc_slug``, ``eval.runner._doc_slug``) assumes a
    SINGLE ``"<doc_slug>::<ordinal>"`` shape via ``rsplit("::", 1)[0]`` -- a second
    ``::`` would make that return ``"<slug>::<stem>"`` instead of the real slug.
    """
    manifest_path = manifest_path or (data_dir / "corpus_manifest.json")
    raw_md_dir = raw_md_dir or (data_dir / "raw_md")
    raw_pdf_dir = raw_pdf_dir or (data_dir / "raw_pdfs")
    markdown_dir = markdown_dir or (data_dir / "markdown")
    chunks_dir = chunks_dir or (data_dir / "chunks")
    if not manifest_path.exists():
        raise FileNotFoundError(f"{manifest_path} not found. Run scripts/fetch_corpus.py first.")

    manifest: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))

    # DA-17-B-1 (fix round 1): a non-default manifest (e.g. the extended fetch's
    # corpus_manifest_extended.json) must never share a slug with the default corpus
    # manifest -- fail loudly here, before a single chunk is written, rather than letting
    # indexing silently overwrite the default corpus's document metadata later.
    default_manifest_path = data_dir / "corpus_manifest.json"
    collision_slugs: set[str] = set()
    if manifest_path != default_manifest_path:
        # F113 (corpus-eval-process, DEC-151): ``allow_default_slug_overlap=True`` means the
        # caller is DECLARING an intentional overlap with the default corpus (DEC-149) -- if
        # the default manifest does not exist, ``_manifest_slugs`` below silently returns
        # ``set()`` and every overlap check that follows passes vacuously, even though the
        # overlap is real. That is exactly what happened on 2026-12-18: a worktree missing
        # ``data/corpus_manifest.json`` ingested v1-slug chunks un-namespaced (the
        # ``namespace`` computed below is only ever non-empty for a slug IN
        # ``collision_slugs``), later hitting a ``chunks_chunk_uid_key`` UniqueViolation at
        # indexing time instead of failing loudly, here, before a single chunk is written.
        # Fails loud now instead of silently finding no overlap.
        if allow_default_slug_overlap and not default_manifest_path.exists():
            raise SlugCollisionError(
                f"allow_default_slug_overlap=True but the default corpus manifest "
                f"{default_manifest_path} does not exist (F113): without it, no overlap "
                "can ever be detected, so colliding slugs would be ingested un-namespaced "
                "and collide with the default corpus's chunk_uid values at indexing time. "
                "Fetch/copy the default corpus_manifest.json first (e.g. "
                "`python scripts/fetch_corpus.py` or copy it from another checkout), or "
                "pass allow_default_slug_overlap=False if no overlap is actually intended."
            )
        this_slugs = {item["slug"] for item in manifest.get("items", []) if item.get("slug")}
        collision_slugs = this_slugs & _manifest_slugs(default_manifest_path)
        if collision_slugs and not allow_default_slug_overlap:
            raise SlugCollisionError(
                f"{manifest_path} shares {len(collision_slugs)} slug(s) with the default "
                f"corpus manifest {default_manifest_path} (DA-17-B-1): "
                f"{sorted(collision_slugs)} -- rename the colliding slug(s) before"
                " ingesting, or pass allow_default_slug_overlap=True if this is an"
                " intentional superset (DEC-149)."
            )
        if collision_slugs:
            # DEC-149: the opt-in is only for a PROVEN-identical document -- a colliding
            # slug whose title/url differ from the default manifest's own entry is still
            # refused, exactly as DA-17-B-1 intended.
            # DA-corpus-v2-superset-3 (low, fix round 2): compares `title`/`url` (the
            # manifest item's own field names); `indexing._upsert_document`'s identical
            # opt-in check compares `title`/`source` (the `documents` table's column
            # names) for the SAME underlying value (this function writes
            # `record["source"] = item.get("url")` below). Cross-referenced in both
            # files on purpose; keep them in sync.
            this_items = {item["slug"]: item for item in manifest.get("items", [])}
            default_items = _manifest_items_by_slug(default_manifest_path)
            mismatched = sorted(
                slug
                for slug in collision_slugs
                if this_items[slug].get("title") != default_items[slug].get("title")
                or this_items[slug].get("url") != default_items[slug].get("url")
            )
            if mismatched:
                raise SlugCollisionError(
                    f"{manifest_path} shares {len(mismatched)} slug(s) with the default "
                    f"corpus manifest {default_manifest_path}, but with DIFFERENT "
                    f"title/url (not the same document, DA-17-B-1): {mismatched}"
                )

    markdown_dir.mkdir(parents=True, exist_ok=True)
    chunks_dir.mkdir(parents=True, exist_ok=True)

    stats = IngestStats()
    records: list[dict[str, Any]] = []

    for item in manifest.get("items", []):
        source_path = _source_path(item, raw_md_dir=raw_md_dir, raw_pdf_dir=raw_pdf_dir)
        if item.get("status") == "failed" or not source_path.exists():
            stats.skipped += 1
            continue

        if item["kind"] == "pdf":
            raw_markdown = pdf_to_markdown(source_path)
        else:
            raw_markdown = read_markdown(source_path)

        markdown = normalize_markdown(raw_markdown)
        slug = item["slug"]
        (markdown_dir / f"{slug}.md").write_text(markdown, encoding="utf-8")

        # T21.4.6 (DEC-212 P39, DEC-213 layered model): the detector runs PER DOCUMENT, not
        # per chunk -- a PDF's colour/size/bbox/OCG information only exists on the raw file
        # (`ingestion/convert.py`'s own docstring: `pdf_to_markdown` already discarded all of
        # that by the time `markdown` above exists), so this must see `source_path` directly.
        # A hit flags EVERY chunk of this document (document-level granularity, exactly as
        # the brief's own wording says: "marks affected chunks" of a flagged document) --
        # correlating a specific span to a specific downstream chunk is not attempted (no
        # text copy, DEC-213: a flag only adds visibility on top of the existing untrusted-
        # wrapper control, it never refuses ingestion -- FLAG never REFUSE, same convention
        # as `rag_app.indexing.scan_for_embedded_instructions`).
        doc_findings = scan_document(
            raw_markdown, pdf_path=source_path if item["kind"] == "pdf" else None
        )
        doc_hidden_text = bool(doc_findings)
        doc_reasons = reason_codes(doc_findings)

        # DEC-149 (fix round 2, DA-corpus-v2-superset-1 BLOCKER): only a slug that
        # actually collides with the default manifest gets a namespaced id -- every other
        # id (the overwhelming majority, including every default-manifest ingestion
        # ever) is completely unchanged. EXACTLY ONE "::" separator overall: every
        # consumer that recovers a chunk's document slug from `chunk_uid` assumes a
        # SINGLE "<doc_slug>::<ordinal>" shape via `rsplit("::", 1)[0]`
        # (`retrieval.doc_slug`, `agentic._doc_slug`, `features.py`'s 2 inline uses,
        # `eval.benchmark._doc_slug`, `eval.runner._doc_slug`) -- an id with TWO "::"
        # (the fix-round-1 shape, `f"{slug}::{stem}::{ordinal}"`) made `rsplit` return
        # `"<slug>::<stem>"`, never the real slug, breaking retrieval_recall for exactly
        # the v1-overlap documents DEC-149 exists to fix. The ordinal is never parsed
        # back out of `chunk_uid` anywhere in this codebase (it is always read from its
        # own `ordinal` column/record field instead), so folding it into a non-numeric,
        # hyphenated suffix alongside the namespace is safe for every consumer above --
        # see `test_ingestion_pipeline.py`'s round-trip test against the REAL
        # `retrieval.doc_slug`/`eval.runner._doc_slug` helpers.
        namespace = f"{manifest_path.stem}-" if slug in collision_slugs else ""

        chunks = chunk_markdown(markdown, chunk_size=chunk_size, overlap=chunk_overlap)
        for chunk in chunks:
            records.append(
                {
                    "id": f"{slug}::{namespace}{chunk.ordinal}",
                    "doc_slug": slug,
                    "source": item.get("url"),
                    "title": item.get("title"),
                    "version": item.get("version"),
                    "effective_date": item.get("effective_date"),
                    "category_rank": item.get("category_rank"),
                    "heading": chunk.heading,
                    "ordinal": chunk.ordinal,
                    "text": chunk.text,
                    "char_len": chunk.char_len,
                    # T21.4.6: document-level hidden-text flag (DEC-212 P39) -- NOT hashed by
                    # `build_corpus_manifest` (it only reads "id"/"text", confirmed by reading
                    # that function), so this addition does not change the hash manifest.
                    "hidden_text": doc_hidden_text,
                    "hidden_text_reasons": doc_reasons,
                }
            )
            stats.chars += chunk.char_len
            stats.chunks_by_version[str(item.get("version"))] += 1

        stats.documents += 1
        stats.chunks += len(chunks)

    chunks_path = chunks_dir / "chunks.jsonl"
    with chunks_path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    # T15.4.5: a hash manifest written in the SAME run, next to `chunks.jsonl` -- verified
    # again right before indexing (`rag_app.indexing.index_chunks`) so a chunk file modified
    # on disk between ingestion and indexing (tampering, corruption, or a stale partial
    # write) is detected rather than silently loaded.
    manifest_path = chunks_dir / MANIFEST_FILENAME
    manifest_path.write_text(
        json.dumps(build_corpus_manifest(records), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    return stats
