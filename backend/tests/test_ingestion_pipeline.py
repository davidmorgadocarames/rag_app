"""T15.4.5 (block 15-D): ``run_ingestion`` writes a hash manifest alongside ``chunks.jsonl``.

No live LLM/database -- a tiny real markdown source on a temp ``data_dir``.
"""

from __future__ import annotations

import json
from pathlib import Path

from rag_app.guardrails import content_hash
from rag_app.ingestion.pipeline import MANIFEST_FILENAME, run_ingestion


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
