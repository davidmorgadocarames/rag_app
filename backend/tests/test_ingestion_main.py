"""T17.pre.3 (block 17-B): the ``python -m rag_app.ingestion`` CLI's new ``--manifest``/
``--raw-md-dir``/``--markdown-out``/``--chunks-out`` flags, which let a second corpus
manifest be ingested into its own output directories. No real ingestion -- ``run_ingestion``
is mocked, only the CLI wiring is under test.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest

import rag_app.ingestion.__main__ as ingestion_main


def test_cli_passes_the_new_flags_through_to_run_ingestion(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Fails on pre-17-B code: none of these flags existed, so ``run_ingestion`` was always
    called with the default manifest/dirs -- there was no way to point the CLI at a second
    corpus manifest at all."""
    stats = MagicMock()
    stats.chunks_by_version.items.return_value = []
    run_ingestion = MagicMock(return_value=stats)
    monkeypatch.setattr(ingestion_main, "run_ingestion", run_ingestion)

    manifest = tmp_path / "corpus_manifest_extended.json"
    raw_md = tmp_path / "raw_md_extended"
    markdown_out = tmp_path / "markdown_extended"
    chunks_out = tmp_path / "chunks_extended"

    exit_code = ingestion_main.main(
        [
            "--data-dir",
            str(tmp_path),
            "--manifest",
            str(manifest),
            "--raw-md-dir",
            str(raw_md),
            "--markdown-out",
            str(markdown_out),
            "--chunks-out",
            str(chunks_out),
        ]
    )

    assert exit_code == 0
    _, kwargs = run_ingestion.call_args
    assert kwargs["manifest_path"] == manifest
    assert kwargs["raw_md_dir"] == raw_md
    assert kwargs["markdown_dir"] == markdown_out
    assert kwargs["chunks_dir"] == chunks_out


def test_cli_defaults_the_new_flags_to_none_preserving_old_behaviour(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Without the new flags, every new keyword argument stays ``None`` -- ``run_ingestion``
    itself defaults those to the pre-17-B default-corpus layout."""
    stats = MagicMock()
    stats.chunks_by_version.items.return_value = []
    run_ingestion = MagicMock(return_value=stats)
    monkeypatch.setattr(ingestion_main, "run_ingestion", run_ingestion)

    exit_code = ingestion_main.main(["--data-dir", str(tmp_path)])

    assert exit_code == 0
    _, kwargs = run_ingestion.call_args
    assert kwargs["manifest_path"] is None
    assert kwargs["raw_md_dir"] is None
    assert kwargs["markdown_dir"] is None
    assert kwargs["chunks_dir"] is None
