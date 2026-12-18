#!/usr/bin/env python3
"""Download the SecRAG OWASP corpus from official OWASP sources.

The default (curated) corpus is deliberately *mini* and injection-focused, and it
contains the same topic across OWASP editions so the system can be tested on
version/date drift:

    Injection ranking:  A1 (2017)  ->  A03 (2021)  ->  A05 (2025)

PDFs are downloaded to ``data/raw_pdfs/`` (they exercise the PDF -> Markdown
ingestion pipeline). Source Markdown is downloaded to ``data/raw_md/``. A
``data/corpus_manifest.json`` file records every item with its metadata
(version, effective_date, source URL) for later ingestion.

Usage:
    python scripts/fetch_corpus.py              # download everything (skip existing)
    python scripts/fetch_corpus.py --force      # re-download even if present
    python scripts/fetch_corpus.py --only md    # only markdown  (or: --only pdf)
    python scripts/fetch_corpus.py --extended   # T17.pre.2 / DEC-149: the curated set
                                                 # above PLUS the full Cheat Sheet Series +
                                                 # ASVS (a SUPERSET, no duplicate
                                                 # documents, v1's slug scheme), written to
                                                 # a SEPARATE manifest/raw dir (does not
                                                 # touch the default corpus)
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

from rag_app.corpus.metadata_validate import validate_item
from rag_app.corpus.profile import DEFAULT_PROFILE, CorpusProfile

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = REPO_ROOT / "data"
PDF_DIR = DATA_DIR / "raw_pdfs"
MD_DIR = DATA_DIR / "raw_md"
MANIFEST_PATH = DATA_DIR / "corpus_manifest.json"

# T17.pre.2 (block 17-A): the extended fetch (full Cheat Sheet Series + ASVS) is a
# SEPARATE, opt-in run (``--extended``) -- its own raw dir and manifest, so the default
# `python scripts/fetch_corpus.py` command (README.md, the curated corpus_version-1
# demo corpus) is completely unaffected.
EXTENDED_MD_DIR = DATA_DIR / "raw_md_extended"
# T-corpus-v2-superset (DEC-149 = A): the --extended fetch is now a SUPERSET of the
# curated default corpus (every SOURCES item, rebased here, PLUS the full Cheat Sheet
# Series/ASVS) -- the curated set's own 2 PDFs need an extended-side destination too, see
# `superset_sources`.
EXTENDED_PDF_DIR = DATA_DIR / "raw_pdfs_extended"
EXTENDED_MANIFEST_PATH = DATA_DIR / "corpus_manifest_extended.json"

USER_AGENT = "SecRAG-corpus-fetcher/0.1 (+https://github.com/davidmorgadocarames/rag_app)"
TIMEOUT_SECONDS = 90

RAW = "https://raw.githubusercontent.com/OWASP"
TOP10 = f"{RAW}/Top10/master"
# Curated default SOURCES below only: N hand-picked, known-good files on `master` -- the
# --extended fetch (full Cheat Sheet Series + ASVS) resolves and pins its own commit SHA
# per run instead (DA-17-A-3; see `cheatsheet_series_sources`/`asvs_sources`).
CHEATSHEETS = f"{RAW}/CheatSheetSeries/master/cheatsheets"

GITHUB_API = "https://api.github.com"
CHEATSHEET_SERIES_REPO = "OWASP/CheatSheetSeries"
ASVS_REPO = "OWASP/ASVS"
CHEATSHEETS_SERIES_LISTING = f"{GITHUB_API}/repos/{CHEATSHEET_SERIES_REPO}/contents/cheatsheets"
ASVS_LISTING = f"{GITHUB_API}/repos/{ASVS_REPO}/contents/4.0/en"
GITHUB_ACCEPT = "application/vnd.github+json"

# T17.pre.2 (block 17-A, DA-17-A-3): the --extended fetch (full Cheat Sheet Series + ASVS)
# pins every file in a single run to ONE resolved commit SHA per repo, rather than the
# moving `master` branch -- resolved once via `_resolve_ref` and recorded on each `Source`
# (`pinned_ref`, flows straight into the manifest), so a later diff can tell exactly which
# upstream snapshot was ingested and a re-run does not silently pick up upstream edits
# mid-run (a listing-then-fetch TOCTOU otherwise). The curated default `SOURCES` below keep
# their hand-picked `master` URLs unchanged -- N known-good files, not "whatever `master`
# currently contains" the way `--extended` is.
DEFAULT_REF = "master"

# Per-file and total caps for the --extended fetch (DA-17-A-3): generous for a markdown
# cheat sheet or ASVS chapter, but bounded -- "fetch whatever `master` currently contains"
# must not turn into an unbounded download.
MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_EXTENDED_TOTAL_BYTES = 100 * 1024 * 1024  # 100 MB

# DA-17-A-5 (block 17-B bugs-now item): a resolved GitHub commit SHA must look like one --
# ``_resolve_ref`` raises rather than trusting an unexpected API response shape blindly.
_SHA_RE = re.compile(r"[0-9a-f]{40}")

# DA-17-A-5 secondary note (block 17-B bugs-now item): ``_download`` reads in chunks of
# this size and aborts as soon as the running total exceeds its caller's cap, instead of
# buffering an entire (possibly huge) response body in memory before any size check runs.
_DOWNLOAD_CHUNK_BYTES = 64 * 1024


class DownloadTooLargeError(Exception):
    """Raised by :func:`_download` when the response body exceeds ``max_bytes`` while
    still streaming -- the caller never sees the (possibly huge) partial body."""


@dataclass(frozen=True)
class Source:
    """One corpus document and the metadata ingestion will need later."""

    slug: str
    url: str
    filename: str
    kind: str  # "pdf" | "markdown"
    title: str
    version: str
    effective_date: str | None  # ISO date if reliably known, else None
    category_rank: str | None = None  # e.g. "A03" for OWASP Top 10 categories
    notes: str = ""
    # T17.pre.2: the extended fetch (full Cheat Sheet Series + ASVS) writes into its own
    # directory so it never collides with or overwrites the curated default corpus above.
    base_dir: Path | None = None
    # T17.pre.2 (DA-17-A-3): the commit SHA this item was actually fetched from, when
    # pinned (only set for the --extended fetch); flows into the manifest as-is.
    pinned_ref: str | None = None

    @property
    def dest(self) -> Path:
        base = self.base_dir or (PDF_DIR if self.kind == "pdf" else MD_DIR)
        return base / self.filename


# Every URL below was verified to return HTTP 200 from the official OWASP repos.
SOURCES: list[Source] = [
    # --- OWASP Top 10: Injection across editions (the version-drift showcase) ---
    Source(
        slug="top10-2021-a03-injection",
        url=f"{TOP10}/2021/docs/en/A03_2021-Injection.md",
        filename="owasp_top10_2021_A03_injection.md",
        kind="markdown",
        title="OWASP Top 10 2021 - A03: Injection",
        version="2021",
        effective_date="2021-09-24",
        category_rank="A03",
    ),
    Source(
        slug="top10-2025-a05-injection",
        url=f"{TOP10}/2025/docs/en/A05_2025-Injection.md",
        filename="owasp_top10_2025_A05_injection.md",
        kind="markdown",
        title="OWASP Top 10 2025 - A05: Injection",
        version="2025",
        effective_date=None,  # 2025 edition release date not pinned here
        category_rank="A05",
        notes="Injection dropped from A03 (2021) to A05 (2025).",
    ),
    # --- Broken Access Control across editions (breadth; #1 in both) ---
    Source(
        slug="top10-2021-a01-broken-access-control",
        url=f"{TOP10}/2021/docs/en/A01_2021-Broken_Access_Control.md",
        filename="owasp_top10_2021_A01_broken_access_control.md",
        kind="markdown",
        title="OWASP Top 10 2021 - A01: Broken Access Control",
        version="2021",
        effective_date="2021-09-24",
        category_rank="A01",
    ),
    Source(
        slug="top10-2025-a01-broken-access-control",
        url=f"{TOP10}/2025/docs/en/A01_2025-Broken_Access_Control.md",
        filename="owasp_top10_2025_A01_broken_access_control.md",
        kind="markdown",
        title="OWASP Top 10 2025 - A01: Broken Access Control",
        version="2025",
        effective_date=None,
        category_rank="A01",
    ),
    # --- Injection Cheat Sheets (defensive depth; continuously maintained) ---
    Source(
        slug="cs-sql-injection-prevention",
        url=f"{CHEATSHEETS}/SQL_Injection_Prevention_Cheat_Sheet.md",
        filename="cheatsheet_sql_injection_prevention.md",
        kind="markdown",
        title="OWASP Cheat Sheet - SQL Injection Prevention",
        version="current",
        effective_date=None,
    ),
    Source(
        slug="cs-os-command-injection-defense",
        url=f"{CHEATSHEETS}/OS_Command_Injection_Defense_Cheat_Sheet.md",
        filename="cheatsheet_os_command_injection_defense.md",
        kind="markdown",
        title="OWASP Cheat Sheet - OS Command Injection Defense",
        version="current",
        effective_date=None,
    ),
    Source(
        slug="cs-injection-prevention",
        url=f"{CHEATSHEETS}/Injection_Prevention_Cheat_Sheet.md",
        filename="cheatsheet_injection_prevention.md",
        kind="markdown",
        title="OWASP Cheat Sheet - Injection Prevention",
        version="current",
        effective_date=None,
    ),
    # --- Real PDFs (exercise the PDF -> Markdown ingestion pipeline) ---
    Source(
        slug="top10-2017-full-pdf",
        url=f"{TOP10}/2017/OWASP Top 10-2017 (en).pdf",
        filename="owasp_top10_2017_en.pdf",
        kind="pdf",
        title="OWASP Top 10 - 2017 (full)",
        version="2017",
        effective_date="2017-11-20",
        notes="Injection was A1 (#1) in 2017.",
    ),
    Source(
        slug="top10-2025-presentation-pdf",
        url=f"{TOP10}/2025/Presentations/OWASP Top Ten 2025.pdf",
        filename="owasp_top10_2025_presentation.pdf",
        kind="pdf",
        title="OWASP Top Ten 2025 (presentation)",
        version="2025",
        effective_date=None,
    ),
]


@dataclass
class Result:
    slug: str
    status: str  # "downloaded" | "skipped" | "failed"
    path: str
    bytes: int = 0
    error: str = ""


def _list_github_dir(api_url: str) -> list[dict[str, Any]]:
    """One GitHub Contents API call listing a directory (T17.pre.2) -- the FULL Cheat
    Sheet Series and ASVS chapter lists are fetched this way instead of being hand-typed
    here one by one, so this script never drifts out of date against either repo's real
    contents. Raw file bytes themselves are still downloaded from ``raw.githubusercontent
    .com`` via :func:`_download` (not rate-limited the way the authenticated-free
    `api.github.com` listing call is)."""
    request = urllib.request.Request(
        api_url, headers={"User-Agent": USER_AGENT, "Accept": GITHUB_ACCEPT}
    )
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310
        data = json.loads(response.read().decode("utf-8"))
    if not isinstance(data, list):
        raise ValueError(f"unexpected GitHub API response for {api_url}: not a directory listing")
    return data


def _title_from_filename(name: str) -> str:
    return name[:-3].replace("_", " ").replace("-", " ").strip()


# T-corpus-v2-superset (DEC-149 = A): every real OWASP Cheat Sheet Series filename ends in
# "..._Cheat_Sheet.md", so the naive slug built from the filename alone duplicated that
# suffix (e.g. "cs-sql-injection-prevention-cheat-sheet") -- it never matched the curated
# default corpus's OWN, shorter slug for the SAME document ("cs-sql-injection-prevention",
# SOURCES above). 0 of the golden set's 6 expected cheat-sheet slugs resolved in corpus
# version 2 because of exactly this mismatch (evidence:
# ~/secrag-agent-logs/corpus-promote-v2-20261218.log). The "cs-" prefix already says "this
# is a cheat sheet" -- stripping the redundant suffix makes every extended cheat sheet use
# v1's own naming scheme, not just the ones DEC-149 happened to name.
_CHEAT_SHEET_SLUG_SUFFIX = "-cheat-sheet"


def _cheat_sheet_slug(stem: str) -> str:
    slug = f"cs-{stem.lower().replace('_', '-')}"
    if slug.endswith(_CHEAT_SHEET_SLUG_SUFFIX):
        slug = slug[: -len(_CHEAT_SHEET_SLUG_SUFFIX)]
    return slug


def _is_safe_listing_name(name: str) -> bool:
    """Defence in depth against a traversal/separator smuggled into a GitHub directory
    listing entry's ``name`` (T17.pre.2, DA-17-A-3) before it is used to build a
    filesystem path under ``EXTENDED_MD_DIR``. GitHub's own API should never return one of
    these for a real repo, but the listing is still third-party input this script writes
    straight into a destination path -- never trusted blindly."""
    if not name or name in {".", ".."}:
        return False
    return "/" not in name and "\\" not in name


def _resolve_ref(repo: str, ref: str = DEFAULT_REF) -> str:
    """Resolve a branch name to the commit SHA it currently points at (T17.pre.2,
    DA-17-A-3): every file fetched in one ``--extended`` run then comes from that ONE
    pinned SHA (listing + raw bytes), not the moving branch -- no mid-run TOCTOU, and a
    reproducible, auditable pin recorded on each ``Source`` (``pinned_ref``) in the
    manifest."""
    api_url = f"{GITHUB_API}/repos/{repo}/commits/{ref}"
    request = urllib.request.Request(
        api_url, headers={"User-Agent": USER_AGENT, "Accept": GITHUB_ACCEPT}
    )
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310
        data = json.loads(response.read().decode("utf-8"))
    sha = data.get("sha") if isinstance(data, dict) else None
    if not sha or not _SHA_RE.fullmatch(sha):
        # DA-17-A-5: an unexpected GitHub API response shape (future API change, a proxy/
        # cache anomaly) must never be trusted blindly -- it would otherwise be embedded
        # verbatim in every listing/raw-file URL for the run and recorded as the
        # manifest's ``pinned_ref``.
        raise ValueError(f"could not resolve ref {ref!r} for {repo}: invalid sha {sha!r}")
    return sha


def cheatsheet_series_sources(ref: str | None = None) -> list[Source]:
    """Every markdown cheat sheet in the OWASP Cheat Sheet Series repo (T17.pre.2: "full
    Cheat Sheet Series", not the hand-picked subset in ``SOURCES`` above), pinned to one
    resolved commit SHA (DA-17-A-3; pass ``ref`` explicitly to reuse an already-resolved
    SHA, e.g. shared with :func:`asvs_sources` in the same run -- it does not share a
    repo, so in practice each resolves its own)."""
    resolved = ref or _resolve_ref(CHEATSHEET_SERIES_REPO)
    listing_url = f"{CHEATSHEETS_SERIES_LISTING}?ref={resolved}"
    sources = []
    for entry in _list_github_dir(listing_url):
        name = entry.get("name", "")
        if entry.get("type") != "file" or not name.endswith(".md"):
            continue
        if not _is_safe_listing_name(name):
            continue
        stem = name[:-3]
        sources.append(
            Source(
                slug=_cheat_sheet_slug(stem),
                url=f"{RAW}/CheatSheetSeries/{resolved}/cheatsheets/{name}",
                filename=f"cheatsheet_{stem.lower()}.md",
                kind="markdown",
                title=f"OWASP Cheat Sheet - {_title_from_filename(name)}",
                version="current",
                effective_date=None,
                notes="OWASP Cheat Sheet Series.",
                base_dir=EXTENDED_MD_DIR,
                pinned_ref=resolved,
            )
        )
    return sources


def asvs_sources(ref: str | None = None) -> list[Source]:
    """Every ASVS 4.0 chapter in the OWASP ASVS repo (T17.pre.2), pinned to one resolved
    commit SHA (DA-17-A-3; see :func:`cheatsheet_series_sources`)."""
    resolved = ref or _resolve_ref(ASVS_REPO)
    listing_url = f"{ASVS_LISTING}?ref={resolved}"
    sources = []
    for entry in _list_github_dir(listing_url):
        name = entry.get("name", "")
        if entry.get("type") != "file" or not name.endswith(".md"):
            continue
        if not _is_safe_listing_name(name):
            continue
        stem = name[:-3]
        sources.append(
            Source(
                slug=f"asvs-{stem.lower().replace('_', '-')}",
                url=f"{RAW}/ASVS/{resolved}/4.0/en/{name}",
                filename=f"asvs_{stem.lower()}.md",
                kind="markdown",
                title=f"OWASP ASVS 4.0 - {_title_from_filename(name)}",
                version="4.0",
                effective_date=None,
                notes="OWASP Application Security Verification Standard.",
                base_dir=EXTENDED_MD_DIR,
                pinned_ref=resolved,
            )
        )
    return sources


def _rebase_to_extended(source: Source, base_dir: Path) -> Source:
    """Clone ``source`` pointing its download destination at ``base_dir`` instead of the
    curated default corpus's own ``MD_DIR``/``PDF_DIR`` (T-corpus-v2-superset, DEC-149) --
    used only to fold ``SOURCES`` into the ``--extended`` superset fetch below, so
    ``run_ingestion`` can read every superset item from ONE pair of raw dirs."""
    return replace(source, base_dir=base_dir)


def _dedupe_by_slug(primary: list[Source], secondary: list[Source]) -> list[Source]:
    """``primary`` wins any slug collision (T-corpus-v2-superset, DEC-149): every item in
    ``secondary`` whose slug already appears in ``primary`` is DROPPED, never duplicated --
    the curated default corpus's own metadata/URL is authoritative for a document both
    lists happen to cover, so the merged result has no duplicate documents."""
    primary_slugs = {s.slug for s in primary}
    return primary + [s for s in secondary if s.slug not in primary_slugs]


def superset_sources(
    cheatsheet_ref: str | None = None, asvs_ref: str | None = None
) -> list[Source]:
    """T-corpus-v2-superset (DEC-149 = A): the full ``--extended`` fetch is now a SUPERSET
    of the curated default corpus -- every ``SOURCES`` item (rebased into the extended
    dirs) PLUS every Cheat Sheet Series/ASVS chapter not already covered by it (by slug,
    after :func:`_cheat_sheet_slug`'s normalisation) -- so corpus version 2 can be indexed
    as a fully self-contained corpus whose golden-set slugs (OWASP Top 10 editions
    included) resolve exactly like version 1's do. See docs/corpus/CORPUS_VERSIONS.md."""
    rebased_default = [
        _rebase_to_extended(source, EXTENDED_PDF_DIR if source.kind == "pdf" else EXTENDED_MD_DIR)
        for source in SOURCES
    ]
    extended = cheatsheet_series_sources(cheatsheet_ref) + asvs_sources(asvs_ref)
    return _dedupe_by_slug(rebased_default, extended)


def _encode_url(url: str) -> str:
    """Percent-encode the path (handles spaces/parentheses in OWASP filenames)."""
    parts = urllib.parse.urlsplit(url)
    safe_path = urllib.parse.quote(parts.path)
    return urllib.parse.urlunsplit(
        (parts.scheme, parts.netloc, safe_path, parts.query, parts.fragment)
    )


def _download(url: str, *, max_bytes: int | None = None) -> bytes:
    """Download ``url``'s body, streaming in ``_DOWNLOAD_CHUNK_BYTES`` chunks (DA-17-A-5
    secondary note): when ``max_bytes`` is given, the download is aborted (raises
    :class:`DownloadTooLargeError`) the moment the running total exceeds it, rather than
    reading the whole -- possibly huge -- body into memory first and checking only
    afterwards."""
    request = urllib.request.Request(_encode_url(url), headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = response.read(_DOWNLOAD_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise DownloadTooLargeError(
                    f"exceeds per-file cap of {max_bytes} bytes while streaming"
                )
            chunks.append(chunk)
        return b"".join(chunks)


def _looks_like_pdf(data: bytes) -> bool:
    return data[:5] == b"%PDF-"


def fetch(source: Source, *, force: bool) -> Result:
    dest = source.dest
    if dest.exists() and not force:
        return Result(source.slug, "skipped", str(dest), dest.stat().st_size)

    try:
        data = _download(source.url, max_bytes=MAX_FILE_BYTES)
    except DownloadTooLargeError as exc:
        # DA-17-A-3 / DA-17-A-5: a per-file cap -- an upstream file of unexpected size is
        # rejected (now aborted mid-stream, never fully buffered) rather than written.
        return Result(source.slug, "failed", str(dest), error=str(exc))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError) as exc:
        return Result(source.slug, "failed", str(dest), error=str(exc))

    if not data:
        return Result(source.slug, "failed", str(dest), error="empty response")
    if source.kind == "pdf" and not _looks_like_pdf(data):
        return Result(source.slug, "failed", str(dest), error="not a valid PDF")

    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return Result(source.slug, "downloaded", str(dest), len(data))


def write_manifest(
    sources: list[Source],
    results: list[Result],
    *,
    manifest_path: Path = MANIFEST_PATH,
    profile: CorpusProfile = DEFAULT_PROFILE,
) -> None:
    """Write the manifest, validating each item's free-text fields (``title``, ``notes``,
    ``url``) through ``rag_app.corpus.metadata_validate`` first (T17.pre.2: wires the
    corpus-profile primitive -- ``docs/corpus/CORPUS_PROFILE.md``'s own "self-reported
    boundaries" named this exact wiring as NOT done yet before this block). A rejected
    field (e.g. an unsafe URL scheme smuggled in via a renamed/compromised upstream file)
    is dropped from the item, never from the manifest as a whole -- same per-field
    behaviour as the validator's own contract. The corpus's CC BY-SA attribution line is
    recorded once, at the top level, from ``profile.attribution``."""
    by_key = {r.slug: r for r in results}
    items = []
    for source in sources:
        result = by_key.get(source.slug)
        entry = asdict(source)
        entry.pop("base_dir", None)  # internal routing only, not corpus metadata
        validated = validate_item(entry, profile)
        for field_name in profile.validated_fields():
            entry.pop(field_name, None)  # rejected fields end up absent, not stale
        entry.update(validated.fields)
        entry["rejected_fields"] = validated.rejected_fields
        entry["downloaded_bytes"] = result.bytes if result else 0
        entry["status"] = result.status if result else "unknown"
        items.append(entry)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_data = {
        "profile": profile.name,
        "attribution": profile.attribution,
        "items": items,
    }
    manifest_path.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Download the SecRAG OWASP corpus.")
    parser.add_argument("--force", action="store_true", help="re-download even if present")
    parser.add_argument(
        "--only",
        choices=["pdf", "md"],
        default=None,
        help="restrict to one kind (pdf or md)",
    )
    parser.add_argument(
        "--extended",
        action="store_true",
        help=(
            "T17.pre.2 / DEC-149: fetch the curated default set PLUS the full Cheat Sheet"
            " Series + ASVS (a SUPERSET, v1's slug scheme, no duplicate documents -- see"
            f" superset_sources()), into {EXTENDED_MD_DIR} / {EXTENDED_MANIFEST_PATH}"
            " (never touches the default corpus's own manifest)."
        ),
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    kind_filter = {"pdf": "pdf", "md": "markdown"}.get(args.only or "")

    if args.extended:
        sources = superset_sources()
        manifest_path = EXTENDED_MANIFEST_PATH
    else:
        sources = SOURCES
        manifest_path = MANIFEST_PATH
    sources = [s for s in sources if not kind_filter or s.kind == kind_filter]

    # DA-17-A-3: a total cap on the --extended run -- "fetch whatever the pinned SHA
    # contains" must still stop at a bound, not download an unbounded number of files.
    # The curated default run is small by construction and never approaches this cap.
    results: list[Result] = []
    total_bytes = 0
    cap_hit = False
    for s in sources:
        if cap_hit:
            results.append(
                Result(
                    s.slug,
                    "skipped",
                    str(s.dest),
                    error="total size cap reached, run stopped early",
                )
            )
            continue
        result = fetch(s, force=args.force)
        results.append(result)
        total_bytes += result.bytes
        if args.extended and total_bytes > MAX_EXTENDED_TOTAL_BYTES:
            cap_hit = True
    write_manifest(sources, results, manifest_path=manifest_path)

    print(f"\nSecRAG corpus fetch -> {DATA_DIR}\n")
    for result in results:
        icon = {"downloaded": "OK ", "skipped": "-- ", "failed": "!! "}[result.status]
        size = f"{result.bytes / 1024:6.1f} KB" if result.bytes else "        "
        line = f"  {icon} {result.status:11} {size}  {Path(result.path).name}"
        if result.error:
            line += f"  ({result.error})"
        print(line)

    failed = [r for r in results if r.status == "failed"]
    downloaded = sum(1 for r in results if r.status == "downloaded")
    skipped = sum(1 for r in results if r.status == "skipped")
    print(f"\n{downloaded} downloaded, {skipped} skipped, {len(failed)} failed.")
    print(f"Manifest: {manifest_path}\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
