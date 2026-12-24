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
``assistant.identity``'s code. Deliberately domain-agnostic defaults (DEC-136's own
"configurable per deployment profile" framing -- **DA-deploy-profile-4 fix:** a previous
revision of this comment mis-cited "DEC-140", which is actually about image/PDF guardrails,
unrelated): ``DEFAULT_PROFILE`` sets OWASP-specific wording explicitly below, exactly like
its other OWASP-specific fields already do. ``privacy_note_en``/``_es`` are the BASE
sentence only -- see ``assistant.identity.privacy_reply``'s own docstring (DA-deploy-
profile-2) for why any data-handling CAPABILITY clause (export, deletion) is appended
there, feature-gated, never baked into this fixed string.

**Self-reported boundary:** this module only describes a profile and lets it be
looked up by name; it is not yet wired into ``rag_app.ingestion.pipeline`` or
``scripts/fetch_corpus.py`` (those stay OWASP-only today). Wiring a real second
corpus into the ingestion CLI is the Fetch/Ingest rows (T17.pre.2/T17.pre.3), not
this block -- see ``docs/corpus/CORPUS_PROFILE.md``.

``language`` plus a small vocabulary block (``domain_description``, ``version_labels``,
``reference_stopwords``, ``domain_terms``) make the understanding step's own domain-specific
word lists a profile DATA value instead of a literal baked into ``assistant.router``/
``assistant.core`` -- the regex/lookup CODE in those two modules is unchanged, only where
the words themselves live. ``DEFAULT_PROFILE``'s own values below are copied verbatim from
the pre-existing literals (behaviour-preserving: a byte-identical compiled pattern, see
``test_assistant_router.py``).
"""

from __future__ import annotations

from dataclasses import dataclass

# A conversation summary written before `assistant.memory.ConversationSummary.scope` existed
# persisted the discussed version/edition under this literal JSON key. Kept here (not in
# `assistant.memory` itself) purely so that module's own source carries no domain-specific
# literal -- read-compat only, new writes never use it (no migration, same encrypted JSON
# column).
LEGACY_SCOPE_VERSION_KEY = "owasp_version"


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
    # DA-deploy-profile-2 fix: BASE sentence only -- always true, regardless of which
    # optional data-handling capability (export/deletion) this install actually has live
    # right now. `assistant.identity.privacy_reply` appends a feature-gated sentence per
    # capability (same liveness check as `capabilities_reply`), so a dormant/never-shipped
    # capability (e.g. data export, which has no `rag_app.features.REGISTRY` entry at all
    # today) is never claimed here.
    privacy_note_en: str = "I don't share your conversations outside this app."
    privacy_note_es: str = "No comparto tus conversaciones fuera de esta aplicación."
    # The understanding step's own domain vocabulary -- `assistant.core`/`assistant.router`
    # read these instead of a hard-coded literal.
    # `language` is the profile's own natural-language code, independent of `Language`
    # (the `en`/`es` the ROUTER detects per message) -- a profile for a different corpus
    # could be authored in a different language entirely.
    language: str = "en"
    # A one-word label for what this profile's corpus is about, for a future caller that
    # wants to name the domain generically (unused by this block's own code).
    domain_description: str = "security"
    # The literal version/edition labels a message can name verbatim (e.g. a year); distinct
    # from `versions` above, which is metadata, not text a user types -- `"current"` (a
    # `versions` entry) is never one of these, it would false-match on an ordinary English
    # word.
    version_labels: tuple[str, ...] = ()
    # Generic question/reference words (en/es) that never, on their own, name a NEW subject --
    # a bare pronoun/reference follow-up reduces to nothing but these once tokenised.
    reference_stopwords: tuple[str, ...] = ()
    # Regex alternatives (fragments, `re.IGNORECASE`) naming a recognisable domain term --
    # direct, language-agnostic evidence a message is a complete, self-contained question.
    domain_terms: tuple[str, ...] = ()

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
    language="en",
    domain_description="security",
    # Verbatim copy of the corpus's only three named editions (previously
    # `assistant.core._KNOWN_OWASP_EDITIONS`) -- not a generic "any 4-digit number" match, so
    # an unrelated year mentioned in a question never triggers a filter that would wrongly
    # exclude every corpus document.
    version_labels=("2017", "2021", "2025"),
    # Verbatim copy of `assistant.router._BARE_REFERENCE_STOPWORDS`.
    reference_stopwords=(
        "what",
        "where",
        "which",
        "does",
        "have",
        "has",
        "the",
        "about",
        "and",
        "for",
        "its",
        "that",
        "this",
        "now",
        "today",
        "owasp",
        "rank",
        "ranks",
        "ranking",
        "position",
        "edition",
        "editions",
        "version",
        "versions",
        "top",
        "que",
        "qué",
        "cual",
        "cuál",
        "esta",
        "está",
        "del",
        "las",
        "los",
        "con",
        "para",
        "una",
        "puesto",
        "posicion",
        "posición",
        "edicion",
        "edición",
        "lugar",
        "clasificacion",
        "clasificación",
    ),  # fmt: skip
    # Verbatim copy of `assistant.router._SECURITY_TERM_RE`'s alternation.
    domain_terms=(
        r"owasp",
        r"inject\w*",
        r"inyecc\w*",
        r"sql",
        r"xss",
        r"csrf",
        r"ssrf",
        r"vulnerab\w*",
        r"exploit\w*",
        r"ataque\w*",
        r"attack\w*",
        r"auth\w*",
        r"autentic\w*",
        r"access\s+control",
        r"control\s+de\s+acceso",
        r"encrypt\w*",
        r"cifrad\w*",
        r"password",
        r"contrase[ñn]a",
        r"token",
        r"secur\w*",
        r"segur\w*",
        r"sanitiz\w*",
        r"prepared\s+statement",
        r"consulta\s+preparada",
        r"command",
        r"comando",
        r"payload",
        r"cross[-\s]?site",
        r"deserializ\w*",
        r"prevent\w*",
        r"prevenir",
        r"mitigat\w*",
        r"mitigar",
        r"firewall",
        r"proxy",
        r"waf",
        r"tls",
        r"ssl",
        r"vpn",
        r"cve",
        r"cwe",
    ),  # fmt: skip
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
