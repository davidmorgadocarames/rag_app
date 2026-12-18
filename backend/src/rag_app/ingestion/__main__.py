"""CLI for the ingestion pipeline: ``python -m rag_app.ingestion``."""

from __future__ import annotations

import argparse
from pathlib import Path

from rag_app.config import get_settings
from rag_app.ingestion.pipeline import DEFAULT_DATA_DIR, run_ingestion


def main(argv: list[str] | None = None) -> int:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="Ingest the OWASP corpus into chunks.")
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument("--chunk-size", type=int, default=settings.chunk_size)
    parser.add_argument("--chunk-overlap", type=int, default=settings.chunk_overlap)
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help=(
            "T17.pre.3 (block 17-B): corpus manifest to ingest (default: <data-dir>/"
            "corpus_manifest.json, the curated default corpus). Pass <data-dir>/"
            "corpus_manifest_extended.json to ingest the --extended fetch instead."
        ),
    )
    parser.add_argument(
        "--raw-md-dir",
        type=Path,
        default=None,
        help="raw Markdown source dir (default: <data-dir>/raw_md)",
    )
    parser.add_argument(
        "--raw-pdf-dir",
        type=Path,
        default=None,
        help=(
            "T-corpus-v2-superset (DEC-149): raw PDF source dir (default: <data-dir>/"
            "raw_pdfs). Use a SEPARATE directory (e.g. <data-dir>/raw_pdfs_extended) when"
            " a non-default manifest's own PDF items (the superset's 2 curated PDFs,"
            " rebased by scripts/fetch_corpus.py) were fetched there."
        ),
    )
    parser.add_argument(
        "--allow-default-slug-overlap",
        action="store_true",
        help=(
            "T-corpus-v2-superset (DEC-149): allow this manifest to share slugs with the"
            " default corpus manifest, PROVIDED the colliding item's title/url are"
            " identical (the same document, e.g. corpus_manifest_extended.json's"
            " deliberate v1-superset items) -- any other collision still refuses."
        ),
    )
    parser.add_argument(
        "--markdown-out",
        type=Path,
        default=None,
        help="normalized Markdown output dir (default: <data-dir>/markdown)",
    )
    parser.add_argument(
        "--chunks-out",
        type=Path,
        default=None,
        help=(
            "chunks.jsonl output dir (default: <data-dir>/chunks). Use a SEPARATE"
            " directory (e.g. <data-dir>/chunks_extended) for a second corpus version so"
            " this never overwrites the chunks the default corpus (version 1) indexes."
        ),
    )
    args = parser.parse_args(argv)

    stats = run_ingestion(
        args.data_dir,
        chunk_size=args.chunk_size,
        chunk_overlap=args.chunk_overlap,
        manifest_path=args.manifest,
        raw_md_dir=args.raw_md_dir,
        raw_pdf_dir=args.raw_pdf_dir,
        markdown_dir=args.markdown_out,
        chunks_dir=args.chunks_out,
        allow_default_slug_overlap=args.allow_default_slug_overlap,
    )

    print(f"\nIngestion complete -> {args.data_dir}\n")
    print(f"  documents:      {stats.documents}")
    print(f"  chunks:         {stats.chunks}")
    print(f"  skipped:        {stats.skipped}")
    print(f"  avg chunk size: {stats.avg_chunk_chars} chars")
    print("  chunks by version:")
    for version, count in sorted(stats.chunks_by_version.items()):
        print(f"    {version:10} {count}")
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
