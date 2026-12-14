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
    if manifest_path != default_manifest_path:
        this_slugs = {item["slug"] for item in manifest.get("items", []) if item.get("slug")}
        collisions = this_slugs & _manifest_slugs(default_manifest_path)
        if collisions:
            raise SlugCollisionError(
                f"{manifest_path} shares {len(collisions)} slug(s) with the default "
                f"corpus manifest {default_manifest_path} (DA-17-B-1): "
                f"{sorted(collisions)} -- rename the colliding slug(s) before ingesting."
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

        chunks = chunk_markdown(markdown, chunk_size=chunk_size, overlap=chunk_overlap)
        for chunk in chunks:
            records.append(
                {
                    "id": f"{slug}::{chunk.ordinal}",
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
