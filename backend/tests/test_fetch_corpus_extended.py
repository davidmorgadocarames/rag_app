"""T17.pre.2 (block 17-A): fetching the full OWASP Cheat Sheet Series + ASVS (not the
curated default ``SOURCES`` list) and wiring the corpus-profile metadata validator
(T17.pre.6) into the manifest writer. No real network: every ``urllib`` call is mocked,
same convention ``test_corpus_profile.py`` already uses for loading this script.

DEC-149 = A (block ``corpus-v2-superset``): ``--extended`` is now a SUPERSET of the
curated default corpus (every v1 document, v1's slug scheme, no duplicate documents) --
see ``superset_sources``/``_cheat_sheet_slug``/``_dedupe_by_slug`` and the tests near the
bottom of this file.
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
    # DEC-149 = A (corpus-v2-superset): normalised slug drops the redundant
    # "-cheat-sheet" suffix so it matches v1's own "cs-sql-injection-prevention"
    # (docs/corpus/CORPUS_VERSIONS.md) -- this is the exact bug the evidence log
    # (~/secrag-agent-logs/corpus-promote-v2-20261218.log) names.
    assert source.slug == "cs-sql-injection-prevention"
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
    assert sources[0].slug == "cs-normal"  # DEC-149: "-cheat-sheet" suffix stripped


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
    # DEC-149 (corpus-v2-superset): --extended is now a SUPERSET of SOURCES too -- empty
    # it out here to isolate this test to the Cheat Sheet Series/ASVS listing behaviour
    # alone (the merge itself has its own dedicated tests below).
    monkeypatch.setattr(module, "SOURCES", [])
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
    monkeypatch.setattr(module, "SOURCES", [])  # DEC-149: isolate from the v1 merge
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


# --- DEC-149 = A (block corpus-v2-superset): v2 is a SUPERSET of v1 --------------------

EVAL_DIR = REPO_ROOT / "eval"


def _all_golden_expected_docs() -> set[str]:
    """Every ``expected_doc``/``expected_docs`` (top-level or nested in a dialogue's
    ``turns``) across every ``eval/golden_set*.jsonl`` file -- the exact glob DEC-149's
    Done-when names. ``expected_docs`` (T-corpus-eval-process, DEC-151 Q4) is a list of
    SEVERAL valid supporting documents for one item -- every one of them must resolve too."""
    docs: set[str] = set()
    for path in sorted(EVAL_DIR.glob("golden_set*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            if row.get("expected_doc"):
                docs.add(row["expected_doc"])
            docs.update(row.get("expected_docs", ()))
            for turn in row.get("turns", []):
                if turn.get("expected_doc"):
                    docs.add(turn["expected_doc"])
                docs.update(turn.get("expected_docs", ()))
    return docs


def _fake_urlopen_for_superset(
    cheatsheet_listing: list[dict[str, Any]],
    asvs_listing: list[dict[str, Any]],
    file_body: bytes,
    *,
    resolved_sha: str = RESOLVED_SHA,
):
    """Like ``_fake_urlopen_factory`` but routes the Cheat Sheet Series and ASVS listing
    calls to DIFFERENT fixtures (needed to prove the merge covers both collections with
    realistic, distinct filenames, not just whichever one a single shared listing
    happens to be)."""

    def _fake_urlopen(request: Any, timeout: float = 0) -> _FakeResponse:  # noqa: ARG001
        url = request.full_url if hasattr(request, "full_url") else request
        if "/commits/" in url:
            return _FakeResponse(json.dumps({"sha": resolved_sha}).encode("utf-8"))
        if "CheatSheetSeries" in url and "api.github.com" in url:
            return _FakeResponse(json.dumps(cheatsheet_listing).encode("utf-8"))
        if "ASVS" in url and "api.github.com" in url:
            return _FakeResponse(json.dumps(asvs_listing).encode("utf-8"))
        return _FakeResponse(file_body)

    return _fake_urlopen


# A realistic-shaped extended listing: every filename the project's own draft golden set
# (``eval/golden_set_extended_draft.jsonl``) expects, PLUS 2 cheat sheets that collide
# with v1's curated set by slug (same real OWASP filenames) -- proves both the "every
# golden expected_doc resolves" and the "no duplicate documents" halves of DEC-149 at once.
_SUPERSET_CHEATSHEET_LISTING = [
    {"name": "Cross_Site_Scripting_Prevention_Cheat_Sheet.md", "type": "file"},
    {"name": "Cross_Site_Request_Forgery_Prevention_Cheat_Sheet.md", "type": "file"},
    {"name": "Authentication_Cheat_Sheet.md", "type": "file"},
    {"name": "Session_Management_Cheat_Sheet.md", "type": "file"},
    {"name": "Password_Storage_Cheat_Sheet.md", "type": "file"},
    {"name": "Input_Validation_Cheat_Sheet.md", "type": "file"},
    {"name": "Secrets_Management_Cheat_Sheet.md", "type": "file"},
    {"name": "File_Upload_Cheat_Sheet.md", "type": "file"},
    {"name": "Server_Side_Request_Forgery_Prevention_Cheat_Sheet.md", "type": "file"},
    # T-corpus-eval-process (DEC-151 Q2): the k8s golden item's relabel (answerable from
    # corpus_min_version=2) names this real document as its expected_doc.
    {"name": "Kubernetes_Security_Cheat_Sheet.md", "type": "file"},
    # T-corpus-eval-process (DEC-151 Q4): sqli-prevent's second valid expected_docs entry.
    {"name": "Query_Parameterization_Cheat_Sheet.md", "type": "file"},
    # Collide with v1's curated SOURCES by (normalised) slug -- must be deduped, v1 wins.
    {"name": "SQL_Injection_Prevention_Cheat_Sheet.md", "type": "file"},
    {"name": "OS_Command_Injection_Defense_Cheat_Sheet.md", "type": "file"},
]
_SUPERSET_ASVS_LISTING = [
    {"name": "0x10-V1-Architecture.md", "type": "file"},
    {"name": "0x11-V2-Authentication.md", "type": "file"},
    {"name": "0x12-V4-Access-Control.md", "type": "file"},
]


def test_every_v1_document_slug_is_a_subset_of_the_superset(
    module: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DEC-149 = A: fails on pre-fix code (``superset_sources`` does not exist; the plain
    ``--extended`` fetch never included v1's documents at all, e.g. the OWASP Top 10
    editions -- see docs/corpus/CORPUS_VERSIONS.md)."""
    monkeypatch.setattr(
        module.urllib.request,
        "urlopen",
        _fake_urlopen_for_superset([], [], b"# x"),
    )

    sources = module.superset_sources()

    v1_slugs = {s.slug for s in module.SOURCES}
    superset_slugs = {s.slug for s in sources}
    assert v1_slugs <= superset_slugs


def test_superset_sources_has_no_duplicate_slugs_and_v1_wins_collisions(
    module: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DEC-149 = A: a cheat sheet present in BOTH v1's curated set and the full Cheat
    Sheet Series listing (e.g. SQL Injection Prevention) must appear exactly ONCE in the
    superset, keeping v1's own (curated, ``master``-pinned) ``Source`` -- never the
    extended listing's duplicate. Fails on pre-fix code: there was no dedup at all, or the
    slugs never matched in the first place (the suffix bug), so this never had a chance to
    be tested."""
    monkeypatch.setattr(
        module.urllib.request,
        "urlopen",
        _fake_urlopen_for_superset(_SUPERSET_CHEATSHEET_LISTING, _SUPERSET_ASVS_LISTING, b"# x"),
    )

    sources = module.superset_sources()

    slugs = [s.slug for s in sources]
    assert len(slugs) == len(set(slugs))  # no duplicate slugs anywhere in the superset

    v1_sql_injection = next(s for s in module.SOURCES if s.slug == "cs-sql-injection-prevention")
    superset_sql_injection = next(s for s in sources if s.slug == "cs-sql-injection-prevention")
    # v1's Source metadata won the collision, unchanged except for its rebased dest dir.
    assert superset_sql_injection.url == v1_sql_injection.url
    assert superset_sql_injection.title == v1_sql_injection.title
    assert superset_sql_injection.base_dir == module.EXTENDED_MD_DIR


def test_every_golden_expected_doc_is_a_subset_of_the_superset(
    module: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DEC-149 = A: fails on pre-fix code -- evidence
    ~/secrag-agent-logs/corpus-promote-v2-20261218.log recorded 0 of the golden set's 6
    expected_doc slugs resolving in corpus version 2."""
    monkeypatch.setattr(
        module.urllib.request,
        "urlopen",
        _fake_urlopen_for_superset(_SUPERSET_CHEATSHEET_LISTING, _SUPERSET_ASVS_LISTING, b"# x"),
    )

    sources = module.superset_sources()

    slugs = {s.slug for s in sources}
    golden_docs = _all_golden_expected_docs()
    assert golden_docs, "expected at least one golden expected_doc to check against"
    missing = golden_docs - slugs
    assert (
        not missing
    ), f"golden expected_doc slug(s) missing from the v2 superset: {sorted(missing)}"


def test_cheat_sheet_slug_strips_only_a_trailing_cheat_sheet_suffix(module: ModuleType) -> None:
    """Direct unit test of the normalisation DEC-149 relies on -- a filename that does NOT
    end in "Cheat_Sheet" is left alone (no over-eager stripping)."""
    assert module._cheat_sheet_slug("SQL_Injection_Prevention_Cheat_Sheet") == (
        "cs-sql-injection-prevention"
    )
    assert module._cheat_sheet_slug("Some_Other_Document") == "cs-some-other-document"
