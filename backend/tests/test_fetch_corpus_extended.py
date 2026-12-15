"""T17.pre.2 (block 17-A): fetching the full OWASP Cheat Sheet Series + ASVS (not the
curated default ``SOURCES`` list) and wiring the corpus-profile metadata validator
(T17.pre.6) into the manifest writer. No real network: every ``urllib`` call is mocked,
same convention ``test_corpus_profile.py`` already uses for loading this script.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
FETCH_CORPUS_PATH = REPO_ROOT / "scripts" / "fetch_corpus.py"


def _load_fetch_corpus() -> ModuleType:
    spec = importlib.util.spec_from_file_location("fetch_corpus_ext", FETCH_CORPUS_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        del sys.modules[spec.name]
    return module


@pytest.fixture
def module() -> ModuleType:
    return _load_fetch_corpus()


class _FakeResponse:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload
        self._pos = 0

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def read(self, size: int = -1) -> bytes:
        """Mimics ``http.client.HTTPResponse.read`` -- ``size < 0`` (the default) reads
        everything remaining in one call (every pre-existing caller here does that);
        ``_download``'s streaming loop (DA-17-A-5 secondary note) calls this repeatedly
        with a fixed chunk size instead, so this fake must honour ``size`` to exercise
        that loop at all."""
        if size is None or size < 0:
            chunk = self._payload[self._pos :]
            self._pos = len(self._payload)
            return chunk
        chunk = self._payload[self._pos : self._pos + size]
        self._pos += len(chunk)
        return chunk


GITHUB_LISTING = [
    {"name": "SQL_Injection_Prevention_Cheat_Sheet.md", "type": "file"},
    {"name": "assets", "type": "dir"},  # directories must be skipped
    {"name": "README.html", "type": "file"},  # non-markdown files must be skipped
]

RESOLVED_SHA = "deadbeefcafe0123456789abcdef0123456789ab"  # fake, fixed test pin (40 hex
# chars -- DA-17-A-5 added validation in _resolve_ref, see block 17-B bugs-now item)


def _fake_urlopen_factory(
    listing: list[dict[str, Any]], file_body: bytes, *, resolved_sha: str = RESOLVED_SHA
):
    """DA-17-A-3: ``cheatsheet_series_sources``/``asvs_sources`` now resolve a commit SHA
    first (``GET .../commits/<ref>``) before listing (``GET .../contents/...?ref=<sha>``) --
    this fake distinguishes the three real GitHub endpoints hit here by URL shape."""

    def _fake_urlopen(request: Any, timeout: float = 0) -> _FakeResponse:  # noqa: ARG001
        url = request.full_url if hasattr(request, "full_url") else request
        if "/commits/" in url:
            return _FakeResponse(json.dumps({"sha": resolved_sha}).encode("utf-8"))
        if "api.github.com" in url:
            return _FakeResponse(json.dumps(listing).encode("utf-8"))
        return _FakeResponse(file_body)

    return _fake_urlopen


def test_cheatsheet_series_sources_parses_the_github_listing_and_skips_non_markdown(
    module: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fails on pre-17-A code: ``cheatsheet_series_sources`` does not exist at all."""
    monkeypatch.setattr(
        module.urllib.request, "urlopen", _fake_urlopen_factory(GITHUB_LISTING, b"# x")
    )

    sources = module.cheatsheet_series_sources()

    assert len(sources) == 1  # the dir entry and the .html entry were skipped
    source = sources[0]
    assert source.slug == "cs-sql-injection-prevention-cheat-sheet"
    expected_url = (
        f"{module.RAW}/CheatSheetSeries/{RESOLVED_SHA}/cheatsheets/"
        "SQL_Injection_Prevention_Cheat_Sheet.md"
    )
    assert source.url == expected_url
    assert source.kind == "markdown"
    assert source.base_dir == module.EXTENDED_MD_DIR
    assert source.pinned_ref == RESOLVED_SHA  # DA-17-A-3: resolved SHA recorded


def test_asvs_sources_parses_the_github_listing(
    module: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fails on pre-17-A code: ``asvs_sources`` does not exist at all."""
    listing = [{"name": "0x10-V1-Architecture.md", "type": "file"}]
    monkeypatch.setattr(module.urllib.request, "urlopen", _fake_urlopen_factory(listing, b"# asvs"))

    sources = module.asvs_sources()

    assert len(sources) == 1
    assert sources[0].slug == "asvs-0x10-v1-architecture"
    assert sources[0].version == "4.0"
    assert sources[0].url == f"{module.RAW}/ASVS/{RESOLVED_SHA}/4.0/en/0x10-V1-Architecture.md"
    assert sources[0].pinned_ref == RESOLVED_SHA


def test_cheatsheet_series_sources_skips_an_unsafe_listing_name(
    module: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DA-17-A-3: a traversal-shaped name in the GitHub listing must never reach a
    filesystem path under ``EXTENDED_MD_DIR`` -- fails on pre-fix code, which built
    ``filename``/``url`` from any ``name`` the listing returned."""
    listing = [
        {"name": "../../etc/passwd.md", "type": "file"},
        {"name": "Normal_Cheat_Sheet.md", "type": "file"},
    ]
    monkeypatch.setattr(module.urllib.request, "urlopen", _fake_urlopen_factory(listing, b"# x"))

    sources = module.cheatsheet_series_sources()

    assert len(sources) == 1
    assert sources[0].slug == "cs-normal-cheat-sheet"


def test_asvs_sources_reuses_a_provided_ref_without_resolving(
    module: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Passing ``ref`` explicitly skips the resolve call -- only the listing/file calls
    happen (no ``/commits/`` hit; a fake that only understands those two would fail if
    resolve were still attempted)."""
    listing = [{"name": "0x11-V2-Authentication.md", "type": "file"}]

    def _fake_urlopen(request: Any, timeout: float = 0) -> _FakeResponse:  # noqa: ARG001
        url = request.full_url if hasattr(request, "full_url") else request
        assert "/commits/" not in url
        if "api.github.com" in url:
            assert url.endswith("?ref=pinned-ref-123")
            return _FakeResponse(json.dumps(listing).encode("utf-8"))
        return _FakeResponse(b"# asvs")

    monkeypatch.setattr(module.urllib.request, "urlopen", _fake_urlopen)

    sources = module.asvs_sources(ref="pinned-ref-123")

    assert len(sources) == 1
    assert sources[0].pinned_ref == "pinned-ref-123"
    assert "pinned-ref-123" in sources[0].url


def test_extended_fetch_writes_its_own_manifest_with_attribution(
    module: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Fails on pre-17-A code: there is no ``--extended`` flag, no extended manifest, and
    the manifest it writes today has no ``attribution``/``profile`` key at all."""
    extended_dir = tmp_path / "raw_md_extended"
    extended_manifest = tmp_path / "corpus_manifest_extended.json"
    monkeypatch.setattr(module, "EXTENDED_MD_DIR", extended_dir)
    monkeypatch.setattr(module, "EXTENDED_MANIFEST_PATH", extended_manifest)
    monkeypatch.setattr(
        module.urllib.request,
        "urlopen",
        _fake_urlopen_factory([{"name": "A_Cheat_Sheet.md", "type": "file"}], b"# content"),
    )
    # ASVS listing call reuses the SAME fake (also returns the one-file listing above) --
    # both collections end up with exactly one item each, two items total.

    exit_code = module.main(["--extended"])

    assert exit_code == 0
    manifest = json.loads(extended_manifest.read_text(encoding="utf-8"))
    assert manifest["profile"] == "owasp"
    assert manifest["attribution"] == module.DEFAULT_PROFILE.attribution
    assert len(manifest["items"]) == 2  # one cheat sheet + one ASVS chapter
    for item in manifest["items"]:
        assert item["status"] == "downloaded"
        assert (extended_dir / item["filename"]).exists()
        assert item["pinned_ref"] == RESOLVED_SHA  # DA-17-A-3


def test_default_fetch_is_unaffected_by_the_extended_flag(
    module: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The documented default command (README.md) must still fetch the curated
    ``SOURCES`` list, not the extended one, when ``--extended`` is absent."""
    md_dir = tmp_path / "raw_md"
    pdf_dir = tmp_path / "raw_pdfs"
    manifest_path = tmp_path / "corpus_manifest.json"
    monkeypatch.setattr(module, "MD_DIR", md_dir)
    monkeypatch.setattr(module, "PDF_DIR", pdf_dir)
    monkeypatch.setattr(module, "MANIFEST_PATH", manifest_path)
    monkeypatch.setattr(module.urllib.request, "urlopen", _fake_urlopen_factory([], b"%PDF-x"))

    exit_code = module.main(["--only", "pdf", "--force"])

    assert exit_code == 0
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    pdf_slugs = {s.slug for s in module.SOURCES if s.kind == "pdf"}
    assert {item["slug"] for item in manifest["items"]} == pdf_slugs


def test_write_manifest_drops_a_rejected_url_field_but_keeps_the_item(
    module: ModuleType, tmp_path: Path
) -> None:
    """Fails on pre-17-A code: ``write_manifest`` never called the validator at all, so a
    ``file://`` URL would have been written into the manifest verbatim."""
    hostile = module.Source(
        slug="hostile",
        url="file:///etc/passwd",
        filename="hostile.md",
        kind="markdown",
        title="Evil‮ Title",  # RLO override character
        version="current",
        effective_date=None,
    )
    manifest_path = tmp_path / "manifest.json"

    module.write_manifest([hostile], [], manifest_path=manifest_path)

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    item = manifest["items"][0]
    assert "url" not in item  # rejected: unsafe scheme
    assert set(item["rejected_fields"]) == {"url"}
    assert "‮" not in item["title"]  # cleaned, not rejected


def test_fetch_rejects_a_file_over_the_per_file_cap(
    module: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """DA-17-A-3: fails on pre-fix code, which had no per-file size check at all."""
    oversized = b"x" * (module.MAX_FILE_BYTES + 1)
    monkeypatch.setattr(module.urllib.request, "urlopen", _fake_urlopen_factory([], oversized))
    source = module.Source(
        slug="too-big",
        url="https://example.invalid/big.md",
        filename="big.md",
        kind="markdown",
        title="Too big",
        version="current",
        effective_date=None,
        base_dir=tmp_path,
    )

    result = module.fetch(source, force=True)

    assert result.status == "failed"
    assert "per-file cap" in result.error
    assert not (tmp_path / "big.md").exists()


def test_resolve_ref_rejects_a_non_hex40_sha_from_the_api(
    module: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DA-17-A-5 (block 17-B bugs-now item): fails on pre-fix code, which accepted ANY
    truthy ``sha`` field from the GitHub API response without checking its shape at all."""

    def _fake_urlopen(request: Any, timeout: float = 0) -> _FakeResponse:  # noqa: ARG001
        return _FakeResponse(json.dumps({"sha": "not-a-real-sha"}).encode("utf-8"))

    monkeypatch.setattr(module.urllib.request, "urlopen", _fake_urlopen)

    with pytest.raises(ValueError, match="invalid sha"):
        module._resolve_ref("OWASP/CheatSheetSeries")


def test_resolve_ref_accepts_a_real_looking_hex40_sha(
    module: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The happy path still works after the DA-17-A-5 validation was added."""

    def _fake_urlopen(request: Any, timeout: float = 0) -> _FakeResponse:  # noqa: ARG001
        return _FakeResponse(json.dumps({"sha": RESOLVED_SHA}).encode("utf-8"))

    monkeypatch.setattr(module.urllib.request, "urlopen", _fake_urlopen)

    assert module._resolve_ref("OWASP/CheatSheetSeries") == RESOLVED_SHA


def test_download_aborts_mid_stream_once_the_cap_is_exceeded_without_buffering_fully(
    module: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DA-17-A-5 secondary note (block 17-B bugs-now item): fails on pre-fix code, which
    called ``response.read()`` once (no ``size`` argument) -- this fake's ``read`` only
    ever returns up to ``_DOWNLOAD_CHUNK_BYTES`` bytes per call, so a caller that still
    does a single unbounded ``read()`` would get back far fewer bytes than the oversized
    payload and never raise at all."""
    oversized = b"x" * (module._DOWNLOAD_CHUNK_BYTES * 3)
    monkeypatch.setattr(
        module.urllib.request,
        "urlopen",
        lambda *a, **k: _FakeResponse(oversized),  # noqa: ARG005
    )

    with pytest.raises(module.DownloadTooLargeError, match="per-file cap"):
        module._download("https://example.invalid/big.md", max_bytes=module._DOWNLOAD_CHUNK_BYTES)


def test_extended_run_stops_early_once_the_total_cap_is_reached(
    module: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """DA-17-A-3: fails on pre-fix code, which had no total-bytes cap -- every source
    would be ``downloaded`` regardless of how many there were."""
    monkeypatch.setattr(module, "MAX_EXTENDED_TOTAL_BYTES", 10)
    extended_dir = tmp_path / "raw_md_extended"
    extended_manifest = tmp_path / "corpus_manifest_extended.json"
    monkeypatch.setattr(module, "EXTENDED_MD_DIR", extended_dir)
    monkeypatch.setattr(module, "EXTENDED_MANIFEST_PATH", extended_manifest)
    listing = [
        {"name": "One_Cheat_Sheet.md", "type": "file"},
        {"name": "Two_Cheat_Sheet.md", "type": "file"},
    ]
    monkeypatch.setattr(module.urllib.request, "urlopen", _fake_urlopen_factory(listing, b"x" * 20))

    exit_code = module.main(["--extended"])

    manifest = json.loads(extended_manifest.read_text(encoding="utf-8"))
    statuses = [item["status"] for item in manifest["items"]]
    assert statuses.count("downloaded") == 1  # the first source alone exceeds the cap
    assert "skipped" in statuses  # every later source stopped early, not downloaded
    assert exit_code == 0  # "skipped" is not a failure
