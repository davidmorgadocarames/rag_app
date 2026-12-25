"""T17.pre.6 (corpus-profile, DEC-093): configurable corpus profile + render-safety
metadata validation. Fails on pre-corpus-profile code: ``rag_app.corpus`` does not
exist yet, so every test here would fail on import alone.
"""

from __future__ import annotations

import importlib.util
import logging
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest

from rag_app.corpus.metadata_validate import MAX_FIELD_LENGTH, validate_manifest_items
from rag_app.corpus.profile import (
    DEFAULT_PROFILE,
    CorpusProfile,
    get_profile,
    register_profile,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
FETCH_CORPUS_PATH = REPO_ROOT / "scripts" / "fetch_corpus.py"


def _load_real_owasp_sources() -> list[dict[str, Any]]:
    """Load the real, shipped OWASP ``SOURCES`` list from ``scripts/fetch_corpus.py``
    (today's only corpus) as manifest-item dicts -- no network, no fixture copy, so
    this proves the validator behaves on the SAME data ingestion uses today."""
    spec = importlib.util.spec_from_file_location("fetch_corpus", FETCH_CORPUS_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # dataclasses' string-annotation resolution looks the defining module up in
    # sys.modules (`from __future__ import annotations` is in effect in
    # fetch_corpus.py) -- register it before exec_module runs the class body.
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        del sys.modules[spec.name]
    return [asdict(source) for source in module.SOURCES]


def test_default_profile_is_owasp_and_known() -> None:
    assert DEFAULT_PROFILE.name == "owasp"
    assert get_profile("owasp") is DEFAULT_PROFILE


def test_default_profile_language_is_english() -> None:
    assert DEFAULT_PROFILE.language == "en"


def test_a_second_profile_with_another_language_and_vocabulary_is_looked_up_by_name() -> None:
    other_profile = CorpusProfile(
        name="other-language-test",
        collections=("docs",),
        versions=("1.0",),
        attribution="Example project, CC BY-SA 4.0.",
        language="fr",
        domain_description="exemple",
        version_labels=("1.0", "2.0"),
        reference_stopwords=("le", "la", "quel"),
        domain_terms=(r"exemple\w*", "sécurité"),
    )
    register_profile(other_profile)
    assert get_profile("other-language-test") is other_profile
    assert other_profile.language == "fr"
    assert other_profile.domain_terms == (r"exemple\w*", "sécurité")


def test_unknown_profile_name_raises() -> None:
    with pytest.raises(KeyError):
        get_profile("does-not-exist")


def test_default_profile_reproduces_todays_owasp_metadata_unchanged() -> None:
    """Eval/retrieval must not change for the existing OWASP corpus: every real
    SOURCES item's validated fields come back byte-identical, nothing rejected,
    because today's real metadata is already clean."""
    items = _load_real_owasp_sources()
    assert items, "scripts/fetch_corpus.py SOURCES must not be empty"

    validated = validate_manifest_items(items, DEFAULT_PROFILE)

    assert len(validated) == len(items)
    for raw_item, result in zip(items, validated, strict=True):
        assert result.rejected_fields == []
        for field_name in DEFAULT_PROFILE.validated_fields():
            raw_value = raw_item.get(field_name)
            if raw_value is None:
                assert field_name not in result.fields
            else:
                assert result.fields[field_name] == raw_value


def test_a_second_corpus_loads_by_profile_alone_no_code_change() -> None:
    """A corpus with different collections/versions/field names from OWASP is
    validated by the exact same ``validate_manifest_items`` function -- only a new
    ``CorpusProfile`` is needed, no change to profile.py or metadata_validate.py."""
    asvs_profile = CorpusProfile(
        name="asvs-test",
        collections=("asvs",),
        versions=("5.0",),
        attribution="OWASP ASVS, CC BY-SA 4.0.",
        attribution_fields=("credit",),
        source_url_field="source_url",
        text_fields=("heading", "summary"),
    )
    register_profile(asvs_profile)
    assert get_profile("asvs-test") is asvs_profile

    items: list[dict[str, Any]] = [
        {
            "heading": "V5 Validation, Sanitization and Encoding",
            "summary": "Input validation requirements.",
            "credit": "OWASP ASVS Project",
            "source_url": "https://owasp.org/ASVS/",
        }
    ]

    validated = validate_manifest_items(items, asvs_profile)

    assert validated[0].rejected_fields == []
    assert validated[0].fields["heading"] == items[0]["heading"]
    assert validated[0].fields["source_url"] == "https://owasp.org/ASVS/"


def test_hostile_metadata_fixture_is_cleaned_or_rejected_field_by_field() -> None:
    """Controls, bidi override, zero-width characters, a ``file://`` URL, and an
    over-long field -- the document still loads (``fields`` non-empty), each hostile
    field is either cleaned (characters stripped) or rejected (excluded), never
    propagated as-is."""
    hostile_title = "Evil\u0007Title‮attack​"  # BEL control + RLO + ZWSP
    over_long = "A" * (MAX_FIELD_LENGTH + 200)

    item: dict[str, Any] = {
        "title": hostile_title,
        "notes": over_long,
        "url": "file:///etc/passwd",
    }

    [result] = validate_manifest_items([item], DEFAULT_PROFILE)

    # Document still loads: at least the cleaned title survives.
    assert result.fields

    # title: cleaned, not rejected -- control/bidi/zero-width characters removed.
    assert "title" in result.fields
    cleaned_title = result.fields["title"]
    for hostile_char in "\u0007‮​":
        assert hostile_char not in cleaned_title
    assert "Evil" in cleaned_title and "Title" in cleaned_title and "attack" in cleaned_title

    # notes (attribution field): cleaned to the max length, not dropped.
    assert "notes" in result.fields
    assert len(result.fields["notes"]) == MAX_FIELD_LENGTH

    # url: rejected outright (file:// is not http/https) -- excluded, item still loads.
    assert "url" not in result.fields
    assert "url" in result.rejected_fields


def test_rejected_field_is_logged_without_its_content(
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret_value = "file://super-secret-internal-path/do-not-log-me"
    item: dict[str, Any] = {"url": secret_value}

    with caplog.at_level(logging.WARNING, logger="rag_app.corpus.metadata_validate"):
        [result] = validate_manifest_items([item], DEFAULT_PROFILE)

    assert "url" in result.rejected_fields
    for record in caplog.records:
        assert secret_value not in record.getMessage()
    assert any("url" in record.getMessage() for record in caplog.records)


def test_a_non_string_field_is_rejected_without_raising() -> None:
    item: dict[str, Any] = {"title": 12345}

    [result] = validate_manifest_items([item], DEFAULT_PROFILE)

    assert "title" not in result.fields
    assert "title" in result.rejected_fields


def test_bidi_isolate_characters_are_stripped_not_only_overrides() -> None:
    """DA-corpus-profile-1: bidi *isolate* characters (LRI/RLI/FSI/PDI, U+2066-U+2069)
    are the same Trojan Source attack family (CVE-2021-42574) as the bidi
    *override* characters already covered by the original hostile-metadata test --
    this test uses ONLY isolates (no override characters) so it cannot pass by
    accident on the override-stripping logic alone."""
    lri, rli, fsi, pdi = (chr(c) for c in (0x2066, 0x2067, 0x2068, 0x2069))
    alm = chr(0x061C)  # Arabic Letter Mark -- same disguise family
    hostile_title = f"Evil{lri}Isolate{rli}{fsi}{pdi}attack{alm}"

    [result] = validate_manifest_items([{"title": hostile_title}], DEFAULT_PROFILE)

    cleaned_title = result.fields["title"]
    for isolate_char in (lri, rli, fsi, pdi, alm):
        assert isolate_char not in cleaned_title
    assert cleaned_title == "EvilIsolateattack"


def test_embedded_crlf_and_tab_are_collapsed_to_a_single_line() -> None:
    """DA-corpus-profile-2: an embedded CR/LF/tab must never survive into a cleaned
    field -- metadata fields are single-line, so a value shaped like a header/line
    injection (e.g. a fake extra header appended after a newline) collapses onto one
    line and is no longer two logical lines."""
    hostile_title = "Evil\r\nInjected-Header: x\ttabbed"

    [result] = validate_manifest_items([{"title": hostile_title}], DEFAULT_PROFILE)

    cleaned_title = result.fields["title"]
    assert "\r" not in cleaned_title
    assert "\n" not in cleaned_title
    assert "\t" not in cleaned_title
    assert cleaned_title == "Evil Injected-Header: x tabbed"


def test_an_explicit_empty_url_field_is_treated_as_missing() -> None:
    """DA-corpus-profile-4: an explicit empty-string source-URL field is dropped,
    like a genuinely missing field, rather than kept as a present-but-empty URL."""
    [result] = validate_manifest_items([{"title": "Doc", "url": ""}], DEFAULT_PROFILE)

    assert "url" not in result.fields
    assert "url" not in result.rejected_fields
    assert result.fields["title"] == "Doc"
