# Corpus profile + render-safety metadata validation

> T17.pre.6 (block `corpus-profile`, DEC-093). Code: `backend/src/rag_app/corpus/profile.py`,
> `backend/src/rag_app/corpus/metadata_validate.py`. Tests: `backend/tests/test_corpus_profile.py`.

## Why

Before this block, "which corpus is this" was implicit: `scripts/fetch_corpus.py` hard-codes a
`SOURCES` list of OWASP items (Top 10 editions, Cheat Sheet Series) with OWASP-specific field names,
and `rag_app.ingestion.pipeline` reads those fields (`title`, `url`, `version`, `category_rank`,
`notes`) with no generalised notion of "corpus" and no validation of the free-text fields before
they are stored and later rendered back to the user (citations today; the document generator,
17-doc-gen, next).

## Design

**`CorpusProfile`** (`rag_app.corpus.profile`) is a frozen dataclass: `name`, `collections`,
`versions`, `attribution` (a human-readable credit/licence line for the whole corpus),
`attribution_fields` (which manifest-item field names carry attribution/credit text),
`source_url_field` (which field holds the citable source URL), `text_fields` (other free-text
fields to validate, e.g. `title`). `validated_fields()` returns the union of those three field-name
sets. `DEFAULT_PROFILE` is the OWASP corpus, built from the exact field names
`scripts/fetch_corpus.py`'s `Source` dataclass already produces, so the default profile reproduces
today's OWASP behaviour unchanged (proven by
`test_default_profile_reproduces_todays_owasp_metadata_unchanged`, which loads the real `SOURCES`
list and asserts nothing is rejected or altered). `register_profile()` / `get_profile()` are a tiny
in-memory registry keyed by name — loading a second corpus with different collections, versions or
field names needs only a new `CorpusProfile` value, never a change to this module.

**`metadata_validate.validate_item` / `validate_manifest_items`** (`rag_app.corpus.metadata_validate`)
take a profile's `validated_fields()` and, per item:

1. Unicode NFC-normalise the value.
2. Strip C0/C1 control characters, bidi-override (U+202A–U+202E), bidi-isolate (U+2066–U+2069),
   the Arabic Letter Mark (U+061C) and zero-width characters (U+200B–U+200F, U+2060, U+FEFF) — the
   Trojan Source attack family (CVE-2021-42574): these can disguise what a field visibly renders as
   (e.g. a bidi character reversing a file extension). Fix round 1 (DA-corpus-profile-1) added the
   isolate characters and ALM, which the first version missed even though the override characters
   were already covered.
3. Collapse tab/CR/LF and the Unicode line/paragraph separators (U+2028, U+2029, U+0085) to a single
   space (`" ".join(value.split())`) — metadata fields are single-line, so an embedded CR/LF can
   never smuggle a second logical line through this validator (fix round 1,
   DA-corpus-profile-2: the first version's comment claimed this collapse already happened; it did
   not).
4. Cap the value at `MAX_FIELD_LENGTH` (500 chars).
5. For the profile's `source_url_field` only: an empty string is dropped (treated as a missing field,
   fix round 1, DA-corpus-profile-4); otherwise the field is rejected outright unless its URL scheme
   is `http`/`https` (`file://`, `javascript:`, etc. are rejected, not cleaned — there is no safe way
   to "clean" an unsafe scheme into a usable citation link).

A rejected field is **logged by name only, never its value** (`logger.warning("... : %s",
field_name)`) and is simply excluded from the returned `fields` dict — the item still loads with
whatever fields survived; nothing raises on hostile input.

**No licence allow-list** (DEC-093 owner item 5, 2026-12-05 23:55 — "generated documents belong to
the user": the licence table, licence warning and `license_mode` switch were removed from the whole
document-generator feature). This validator never inspects or rejects a field because of its licence
*value* — only for render safety (control/bidi/zero-width characters, length, URL scheme).

## Self-reported boundaries

- **Wired into `scripts/fetch_corpus.py` (block `17-A`) and now into the ingestion pipeline
  too (block `17-B`, T17.pre.3).** `write_manifest` validates every item's free-text fields
  through `validate_item`/`DEFAULT_PROFILE` before writing the manifest (T17.pre.2) — see
  `docs/corpus/CORPUS_VERSIONS.md`. `rag_app.ingestion.pipeline.run_ingestion` reads a
  manifest path explicitly now (`manifest_path`, default `data/corpus_manifest.json`
  unchanged), so the extended fetch's already-validated `corpus_manifest_extended.json`
  can be ingested as a new corpus version without any further profile wiring — see
  `docs/corpus/CORPUS_VERSIONS.md`'s "Ingesting a second corpus version".
- **`MAX_FIELD_LENGTH` is a single constant (500 chars)** shared by every field of every profile —
  there is no per-field override. Good enough for titles/attribution lines; a corpus whose
  legitimate field needs more will need a profile-level override added later if it ever matters.
- **The in-memory profile registry is process-local and not persisted** — a profile registered in one
  process is invisible to another. Fine for the ingestion CLI (one-shot process); a future admin UI
  for editing profiles (not planned) would need real persistence.
- **No per-field length override, no locale-aware truncation**: truncation is a plain Python slice,
  which can cut a multi-codepoint grapheme (e.g. an emoji or combining sequence) mid-way. Acceptable
  for the metadata fields in scope (titles, short attribution lines); not safe to reuse verbatim for
  long-form rendered content.
- **The source-URL check is scheme-only, not host-aware** (DA-corpus-profile-3): `_is_safe_url` only
  verifies the URL scheme is `http`/`https` — it does not detect userinfo or lookalike-host tricks
  such as `https://owasp.org@attacker.com/` (the browser-visible host is `attacker.com`, not
  `owasp.org`) or `https://owasp.org.attacker.com/`, both of which pass this check unchanged. This
  matches T17.pre.6's Done-when exactly (no allow-list beyond scheme was asked for), but any future
  reuse of this validator for something a user might click (citations, the document generator's
  source list) must not assume "scheme-safe" also means "phishing-safe" — a host allow-list or a
  rendered "visit this exact host" confirmation would be a separate control, not implied by this one.

## Testing

`backend/tests/test_corpus_profile.py`:

- `test_default_profile_reproduces_todays_owasp_metadata_unchanged` — loads the real
  `scripts/fetch_corpus.py` `SOURCES` list (no network: it is a static Python list) and asserts the
  default profile's validation changes nothing and rejects nothing, so existing retrieval/eval
  behaviour for the OWASP corpus is unaffected.
- `test_a_second_corpus_loads_by_profile_alone_no_code_change` — registers a second profile with
  different collections, versions and field names (an ASVS-shaped fixture) and validates it with the
  exact same function, proving genericity.
- `test_hostile_metadata_fixture_is_cleaned_or_rejected_field_by_field` — control characters, a bidi
  override, a zero-width character, a `file://` URL and an over-long field: each is cleaned or
  rejected individually and the item still loads.
- `test_rejected_field_is_logged_without_its_content` — the log line names the field, never the
  rejected value.
- `test_bidi_isolate_characters_are_stripped_not_only_overrides` (fix round 1,
  DA-corpus-profile-1) — isolate characters (LRI/RLI/FSI/PDI) and ALM only, no override characters,
  so it cannot pass by accident on the override-stripping logic alone.
- `test_embedded_crlf_and_tab_are_collapsed_to_a_single_line` (fix round 1, DA-corpus-profile-2) —
  a title shaped like a header-injection payload (`"Evil\r\nInjected-Header: x\ttabbed"`) collapses
  onto one line.
- `test_an_explicit_empty_url_field_is_treated_as_missing` (fix round 1, DA-corpus-profile-4).
