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
2. Strip C0/C1 control characters (except tab/LF/CR) and bidi-override + zero-width characters
   (`​`–`‏`, `‪`–`‮`, `⁠`, `﻿`) — these can disguise what a field
   visibly renders as (e.g. an RLO character reversing a file extension).
3. Cap the value at `MAX_FIELD_LENGTH` (500 chars).
4. For the profile's `source_url_field` only: reject the field outright unless its URL scheme is
   `http`/`https` (`file://`, `javascript:`, etc. are rejected, not cleaned — there is no safe way to
   "clean" an unsafe scheme into a usable citation link).

A rejected field is **logged by name only, never its value** (`logger.warning("... : %s",
field_name)`) and is simply excluded from the returned `fields` dict — the item still loads with
whatever fields survived; nothing raises on hostile input.

**No licence allow-list** (DEC-093 owner item 5, 2026-12-05 23:55 — "generated documents belong to
the user": the licence table, licence warning and `license_mode` switch were removed from the whole
document-generator feature). This validator never inspects or rejects a field because of its licence
*value* — only for render safety (control/bidi/zero-width characters, length, URL scheme).

## Self-reported boundaries

- **Not wired into the ingestion pipeline yet.** `rag_app.ingestion.pipeline.run_ingestion` and
  `scripts/fetch_corpus.py` are unchanged by this block and stay OWASP-only; they do not yet call
  `validate_manifest_items`. Wiring a real second corpus into the fetch/ingest CLI is T17.pre.2
  (Fetch) and T17.pre.3 (Ingest + embed), not this block — this block ships the reusable primitive
  and proves it against both the real OWASP data and a synthetic second-profile fixture.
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
