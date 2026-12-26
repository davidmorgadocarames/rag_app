"""Phase 19 source catalogue -- the allow-list fetchers (a later block) read.

Scope rule: only public, non-personal corpus sources enter the lakehouse. Every
`Source.personal_data` value in `CATALOGUE` MUST be the literal string ``"none"``;
`load_catalogue()` rejects anything else at load time, so a future edit that adds a source with
personal data (CVs, e-mail drafts, uploads, conversations, traces, images) fails loudly instead
of silently shipping.

`already_in_v2()` is a pure function, not a hand-typed table column: it diffs a source's declared
corpus-v2 slug prefixes against the ACTUAL slugs in `data/corpus_manifest.json` +
`data/corpus_manifest_extended.json` (see `manifest_slugs()`), so `docs/corpus/SOURCES.md`'s
"already in v2?" column can be verified against reality instead of trusted blindly
(`lakehouse/tests/test_catalogue_vs_manifest.py`).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

# Both manifests are git-ignored (fetched by scripts/fetch_corpus.py, not committed -- see
# .gitignore). Absent in a fresh checkout/worktree until that script has been run there at
# least once.
REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_MANIFEST_PATHS: tuple[Path, ...] = (
    REPO_ROOT / "data" / "corpus_manifest.json",
    REPO_ROOT / "data" / "corpus_manifest_extended.json",
)


class PersonalDataRejected(ValueError):
    """A catalogue row claims personal data -- the scope rule forbids it entering the lakehouse."""


class UnknownSourceId(KeyError):
    """A fetcher asked for a `source_id` that is not in the catalogue allow-list."""


@dataclass(frozen=True)
class Source:
    source_id: str
    url: str
    format: str
    licence: str
    attribution: str
    update_frequency: str
    expected_size: str
    personal_data: str  # must be the literal string "none"
    # Slug prefixes (as used by data/corpus_manifest*.json's "slug" field) that count as "this
    # source is already represented in corpus v2" -- empty tuple means "never, it is a new
    # source type with no document slug in the OWASP manifests" (CWE/CAPEC/KEV/NVD).
    v2_slug_prefixes: tuple[str, ...] = ()


# One row per source. OWASP document families are catalogued at the family level (the
# individual files are already enumerated by data/corpus_manifest*.json); CWE/CAPEC/KEV/NVD are
# new structured sources with no prior corpus-v2 presence. Every row: personal data = none --
# the five rejected categories (CVs/e-mail drafts/uploads/conversations/traces/images) never
# apply to any of these public security-standards sources.
CATALOGUE: tuple[Source, ...] = (
    Source(
        source_id="owasp-top10",
        url="https://github.com/OWASP/Top10",
        format="markdown + pdf",
        licence="CC BY-SA 4.0",
        attribution="OWASP Top 10 Project, (c) OWASP Foundation, CC BY-SA 4.0",
        update_frequency="per edition (multi-year, e.g. 2017/2021/2025)",
        expected_size="~50 KB markdown + ~5 MB PDF per edition already fetched",
        personal_data="none",
        v2_slug_prefixes=("top10",),
    ),
    Source(
        source_id="owasp-cheatsheets",
        url="https://github.com/OWASP/CheatSheetSeries",
        format="markdown",
        licence="CC BY-SA 4.0",
        attribution="OWASP Cheat Sheet Series, (c) OWASP Foundation, CC BY-SA 4.0",
        update_frequency="rolling (community PRs, no fixed schedule)",
        expected_size="~10-15 KB markdown per cheat sheet, ~145 sheets already fetched",
        personal_data="none",
        v2_slug_prefixes=("cs",),
    ),
    Source(
        source_id="owasp-asvs",
        url="https://github.com/OWASP/ASVS",
        format="markdown",
        licence="CC BY-SA 4.0",
        attribution=(
            "OWASP Application Security Verification Standard (ASVS), "
            "(c) OWASP Foundation, CC BY-SA 4.0"
        ),
        update_frequency="per major version (years)",
        expected_size="~5-10 KB markdown per chapter, 22 chapters already fetched",
        personal_data="none",
        v2_slug_prefixes=("asvs",),
    ),
    Source(
        source_id="cwe",
        url="https://cwe.mitre.org/data/xml/cwec_latest.xml.zip",
        format="xml (structured)",
        licence="MITRE CWE Terms of Use (free use with attribution, no endorsement implied)",
        attribution="This product uses the Common Weakness Enumeration (CWE) (c) MITRE Corporation",
        update_frequency="per CWE release (a few times a year)",
        expected_size="~1,400 weakness entries, ~15 MB XML",
        personal_data="none",
        v2_slug_prefixes=(),
    ),
    Source(
        source_id="capec",
        url="https://capec.mitre.org/data/xml/capec_latest.xml",
        format="xml (structured)",
        licence="MITRE CAPEC Terms of Use (free use with attribution, no endorsement implied)",
        attribution=(
            "This product uses the Common Attack Pattern Enumeration and Classification "
            "(CAPEC) (c) MITRE Corporation"
        ),
        update_frequency="per CAPEC release (a few times a year)",
        expected_size="~600 attack pattern entries, ~5 MB XML",
        personal_data="none",
        v2_slug_prefixes=(),
    ),
    Source(
        source_id="cisa-kev",
        url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        format="json (structured)",
        licence="U.S. Government work (public domain in the US, CISA KEV catalog terms)",
        attribution="Source: CISA Known Exploited Vulnerabilities (KEV) Catalog",
        update_frequency="daily (CISA adds entries as they are confirmed)",
        expected_size="a few thousand rows, ~2-3 MB JSON",
        personal_data="none",
        v2_slug_prefixes=(),
    ),
    Source(
        source_id="nvd",
        url="https://services.nvd.nist.gov/rest/json/cves/2.0",
        format="json (structured, paginated REST API)",
        licence="NIST/NVD public domain notice (US Government work, no copyright restriction)",
        attribution=(
            "This product uses data from the NVD API but is not endorsed or certified by " "the NVD"
        ),
        update_frequency="daily (NVD publishes new/updated CVEs continuously)",
        expected_size="scope: CVEs for corpus CWEs, last 3 years, <= 100k records",
        personal_data="none",
        v2_slug_prefixes=(),
    ),
)


def _validate(catalogue: tuple[Source, ...]) -> tuple[Source, ...]:
    for s in catalogue:
        if s.personal_data != "none":
            raise PersonalDataRejected(
                f"source '{s.source_id}' declares personal_data={s.personal_data!r} "
                "(only 'none' may enter the lakehouse)"
            )
    return catalogue


def load_catalogue(catalogue: tuple[Source, ...] = CATALOGUE) -> dict[str, Source]:
    """Validate and index the catalogue by `source_id`. Raises `PersonalDataRejected` on any
    non-compliant row."""
    _validate(catalogue)
    return {s.source_id: s for s in catalogue}


def get_source(source_id: str, catalogue: tuple[Source, ...] = CATALOGUE) -> Source:
    """What a fetcher calls (a later block) to resolve a `source_id`. Raises `UnknownSourceId`
    for anything not in the allow-list -- the enforcement the scope rule asks for."""
    sources = load_catalogue(catalogue)
    try:
        return sources[source_id]
    except KeyError:
        raise UnknownSourceId(
            f"'{source_id}' is not in the Phase 19 source catalogue allow-list "
            "(docs/corpus/SOURCES.md) -- fetchers may only read cataloged source_ids"
        ) from None


def manifest_slugs(paths: tuple[Path, ...] = DEFAULT_MANIFEST_PATHS) -> set[str]:
    """Union of every `items[].slug` across the given corpus manifest files. Raises
    `FileNotFoundError` if a path is missing -- a missing manifest means "zero compared items",
    which must FAIL loudly, never be silently treated as an empty diff."""
    slugs: set[str] = set()
    for path in paths:
        if not path.exists():
            raise FileNotFoundError(
                f"{path} not found -- run `python scripts/fetch_corpus.py` and "
                "`python scripts/fetch_corpus.py --extended` first"
            )
        data = json.loads(path.read_text(encoding="utf-8"))
        slugs.update(item["slug"] for item in data["items"])
    return slugs


def already_in_v2(source: Source, slugs: set[str]) -> bool:
    """True iff some slug in `slugs` belongs to this source's family (prefix before the first
    `-`). A source with no declared prefix (CWE/CAPEC/KEV/NVD) is never "already in v2"."""
    if not source.v2_slug_prefixes:
        return False
    return any(slug.split("-", 1)[0] in source.v2_slug_prefixes for slug in slugs)
