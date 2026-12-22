"""Configurable corpus profile (T17.pre.6, DEC-093).

Before this module, "which corpus is this" was implicit in hard-coded OWASP field
names and values scattered across ``scripts/fetch_corpus.py`` (the ``SOURCES`` list)
and the ingestion pipeline. A ``CorpusProfile`` makes that explicit and replaceable:
a corpus name, its collections, the version labels it uses, which manifest-item
fields carry free-text attribution/licence credit, and which field holds the citable
source URL. Loading a *second* corpus (different name/collections/versions/field
names) needs only a new ``CorpusProfile`` value registered via ``register_profile`` --
never a change to this module or to ``metadata_validate``.

The OWASP corpus (today's only shipped corpus) is ``DEFAULT_PROFILE``, built from the
exact field names ``scripts/fetch_corpus.py``'s ``Source`` dataclass already produces
(``title``, ``notes``, ``url``) so today's retrieval/eval behaviour is unaffected.

**T15.22.1 (DEC-136 layer 1, block deploy-profile):** ``assistant_name``/``domain_label_en``/
``domain_label_es``/``privacy_note_en``/``privacy_note_es`` below make the identity/privacy
wording ``rag_app.assistant.identity`` returns configurable per deployment profile too, the
same way the corpus's own shape already is -- a second install (a different corpus, a
different assistant name) needs only its own ``CorpusProfile`` value, never a change to
``assistant.identity``'s code. Deliberately domain-agnostic defaults (DEC-140's "the corpus
may stop being OWASP" framing): ``DEFAULT_PROFILE`` sets OWASP-specific wording explicitly
below, exactly like its other OWASP-specific fields already do.

**Self-reported boundary:** this module only describes a profile and lets it be
looked up by name; it is not yet wired into ``rag_app.ingestion.pipeline`` or
``scripts/fetch_corpus.py`` (those stay OWASP-only today). Wiring a real second
corpus into the ingestion CLI is the Fetch/Ingest rows (T17.pre.2/T17.pre.3), not
this block -- see ``docs/corpus/CORPUS_PROFILE.md``.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CorpusProfile:
    """One corpus's shape: display name, collections, version labels, and which
    manifest-item field names carry attribution text / the citable source URL."""

    name: str
    collections: tuple[str, ...]
    versions: tuple[str, ...]
    attribution: str
    attribution_fields: tuple[str, ...] = ()
    source_url_field: str = "url"
    text_fields: tuple[str, ...] = ("title",)
    # T15.22.1 (DEC-136 layer 1): the fixed identity/privacy texts `assistant.identity`
    # returns -- domain-agnostic defaults so a profile for a non-security corpus never has
    # to override `assistant_name` alone to stop sounding like a security assistant.
    assistant_name: str = "the assistant"
    domain_label_en: str = "a curated knowledge base"
    domain_label_es: str = "una base de conocimiento curada"
    privacy_note_en: str = (
        "I don't share your conversations outside this app. You can request an export or "
        "deletion of your account data at any time from your account settings."
    )
    privacy_note_es: str = (
        "No comparto tus conversaciones fuera de esta aplicación. Puedes solicitar la "
        "exportación o eliminación de los datos de tu cuenta en cualquier momento desde tus "
        "ajustes de cuenta."
    )

    def validated_fields(self) -> tuple[str, ...]:
        """Every manifest-item field this profile wants render-safety-validated."""
        fields = {self.source_url_field, *self.attribution_fields, *self.text_fields}
        return tuple(sorted(fields))


DEFAULT_PROFILE = CorpusProfile(
    name="owasp",
    collections=("top10", "cheatsheets"),
    versions=("2017", "2021", "2025", "current"),
    attribution="OWASP Foundation -- Top 10 and Cheat Sheet Series, CC BY-SA 4.0.",
    attribution_fields=("notes",),
    source_url_field="url",
    text_fields=("title",),
    assistant_name="SecRAG",
    domain_label_en="the OWASP Top 10 and Cheat Sheet Series",
    domain_label_es="el Top 10 de OWASP y la serie de Cheat Sheets",
)

_REGISTRY: dict[str, CorpusProfile] = {DEFAULT_PROFILE.name: DEFAULT_PROFILE}


def register_profile(profile: CorpusProfile) -> None:
    """Register (or replace) a profile by its ``name`` -- the only step a second
    corpus needs; no code in this package changes."""
    _REGISTRY[profile.name] = profile


def get_profile(name: str) -> CorpusProfile:
    try:
        return _REGISTRY[name]
    except KeyError:
        known = ", ".join(sorted(_REGISTRY))
        raise KeyError(f"unknown corpus profile {name!r}; known profiles: {known}") from None


def known_profiles() -> tuple[str, ...]:
    return tuple(sorted(_REGISTRY))
