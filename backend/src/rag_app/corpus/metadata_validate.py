"""Render-safety metadata validation at corpus load time (T17.pre.6, DEC-093).

A corpus item's free-text metadata (title, attribution/licence credit, the source
URL) ends up rendered back to the user verbatim -- citations, and later the document
generator (17-doc-gen) -- so it is sanitised here before anything downstream trusts
it: Unicode NFC normalisation, C0/C1 control characters removed, bidi-override,
bidi-isolate and zero-width characters removed (the Trojan Source family,
CVE-2021-42574 -- they can disguise what a field visibly says), tabs/newlines/line
separators collapsed to a single space (metadata fields are single-line), and a max
length per field. A field that is still unsafe after cleaning (today, only an
unsafe source-URL scheme -- ``file://``, ``javascript:``, etc.) is REJECTED: logged by
**field name only, never its content** (so a crafted value is never copied into a
log), and the item loads without that one field rather than failing outright.

**No licence allow-list** (DEC-093 owner item 5, 2026-12-05 23:55: "generated
documents belong to the user" -- licence table/warning/``license_mode``/SPDX
allow-list removed from the whole generator feature). This module never rejects a
field for its *licence value* -- only for render-safety.
"""

from __future__ import annotations

import logging
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from rag_app.corpus.profile import CorpusProfile

logger = logging.getLogger(__name__)

# Generous for a title/attribution line; long enough for real OWASP metadata, short
# enough to stop a field becoming an unbounded render/storage cost.
MAX_FIELD_LENGTH = 500

_SAFE_URL_SCHEMES = frozenset({"http", "https"})

# C0 (0x00-0x1F) + DEL (0x7F) + C1 (0x80-0x9F) control characters, minus tab/LF/CR
# (those three are not stripped here -- they are collapsed to a single space by
# ``_clean_text``'s whitespace pass instead, since metadata fields are single-line).
_CONTROL_CHARS = "".join(
    chr(c) for c in (*range(0x00, 0x20), 0x7F, *range(0x80, 0xA0)) if c not in (0x09, 0x0A, 0x0D)
)

# Zero-width characters (invisible, can hide extra content inside a field).
_ZERO_WIDTH_CODEPOINTS = (
    0x200B,  # zero-width space
    0x200C,  # zero-width non-joiner
    0x200D,  # zero-width joiner
    0x200E,  # left-to-right mark
    0x200F,  # right-to-left mark
    0x2060,  # word joiner
    0xFEFF,  # zero-width no-break space / BOM
)
# Bidi override/embedding characters: can make a field RENDER in an order different
# from its logical byte order (e.g. disguising a file extension or a URL).
_BIDI_OVERRIDE_CODEPOINTS = (0x202A, 0x202B, 0x202C, 0x202D, 0x202E)  # LRE RLE PDF LRO RLO
# Bidi isolate characters: same visual-reordering attack family as the overrides
# above (Trojan Source, CVE-2021-42574) -- DA-corpus-profile-1: these were missing
# from the strip set even though the overrides were already covered.
_BIDI_ISOLATE_CODEPOINTS = (0x2066, 0x2067, 0x2068, 0x2069)  # LRI RLI FSI PDI
_ARABIC_LETTER_MARK = 0x061C  # ALM -- same bidi-disguise family, Unicode 6.3+

_BIDI_AND_ZERO_WIDTH = "".join(
    chr(c)
    for c in (
        *_ZERO_WIDTH_CODEPOINTS,
        *_BIDI_OVERRIDE_CODEPOINTS,
        *_BIDI_ISOLATE_CODEPOINTS,
        _ARABIC_LETTER_MARK,
    )
)

_STRIP_TABLE = {ord(c): None for c in (_CONTROL_CHARS + _BIDI_AND_ZERO_WIDTH)}


@dataclass
class ValidatedItem:
    """A corpus manifest item after validation: the fields that survived, and the
    names (never the values) of the fields that were rejected outright."""

    fields: dict[str, str]
    rejected_fields: list[str] = field(default_factory=list)


def _clean_text(value: str) -> str:
    """NFC-normalise, strip control/bidi/isolate/zero-width characters, collapse any
    run of whitespace (incl. tab/CR/LF and the Unicode line/paragraph separators
    U+2028/U+2029/U+0085 -- ``str.split()`` already treats all of these, and any
    other Unicode whitespace, as separators) to a single space -- metadata fields
    are single-line, so an embedded CR/LF can never smuggle a second logical line
    (e.g. a header-injection-shaped value) through this validator -- and cap the
    length."""
    value = unicodedata.normalize("NFC", value)
    value = value.translate(_STRIP_TABLE)
    value = " ".join(value.split())
    return value[:MAX_FIELD_LENGTH]


def _is_safe_url(value: str) -> bool:
    if not value:
        return True  # defensive: validate_item already drops an empty URL before this call
    try:
        scheme = urlsplit(value).scheme.lower()
    except ValueError:
        return False
    return scheme in _SAFE_URL_SCHEMES


def validate_item(item: dict[str, object], profile: CorpusProfile) -> ValidatedItem:
    """Validate the subset of ``item``'s fields ``profile`` cares about
    (``profile.validated_fields()``). Every other key in ``item`` is left untouched
    by this function -- it only vouches for render safety of the fields it is told
    about."""
    cleaned: dict[str, str] = {}
    rejected: list[str] = []

    for field_name in profile.validated_fields():
        raw = item.get(field_name)
        if raw is None:
            continue
        if not isinstance(raw, str):
            rejected.append(field_name)
            logger.warning("corpus metadata field rejected (not text): %s", field_name)
            continue

        value = _clean_text(raw)
        if field_name == profile.source_url_field:
            if not value:
                # DA-corpus-profile-4: an explicit empty-string URL is dropped, like
                # a missing field, not kept as a present-but-empty source URL.
                continue
            if not _is_safe_url(value):
                rejected.append(field_name)
                logger.warning("corpus metadata field rejected (unsafe URL scheme): %s", field_name)
                continue

        cleaned[field_name] = value

    return ValidatedItem(fields=cleaned, rejected_fields=rejected)


def validate_manifest_items(
    items: list[dict[str, object]], profile: CorpusProfile
) -> list[ValidatedItem]:
    """Validate every item of a corpus manifest under ``profile``. A hostile or
    malformed item never raises -- it is cleaned/rejected field by field and the
    document still loads with whatever fields survived."""
    return [validate_item(item, profile) for item in items]
