"""A calibrated, soft-signal detector for a planted instruction inside UNTRUSTED text --
retrieved chunks, agent tool results, pasted code-fix snippets (and later CV-upload text).
Never a hard, corpus-wide block: the corpus itself legitimately *teaches* prompt injection
(OWASP cheat sheets quote attack phrasing verbatim as an example), so the same imperative-
override shape this module looks for also appears in genuine, correctly-cited content. See
``docs/adr/adr_phase15_security_advanced.md``'s own decision section (search for "calibrated
soft-signal detector") for the full calibration writeup this module's constants are pinned
to -- ``backend/tests/test_injection_detector.py`` re-derives the same numbers directly from
``eval/chunk_injection_report.json`` so a drift in that file is caught, not silently stale
documentation.

**One scoring function, every caller.** :func:`score` is the only place this project's
injection-pattern heuristics live; ``generation.py`` (the retrieved-chunk path),
``agents/tools.py`` (tool results) and ``codefix/input/pipeline.py`` (pasted code) all call
it instead of each keeping a private regex set.

**Two confidence tiers, calibrated from real measurements, never a guessed constant:**

- ``flagged`` (>= 1 independent signal category) -- TELEMETRY only. A single weak signal
  (one pattern, one classifier hit) is recorded as a soft-signal count, never acted on by
  itself: the measured "any one signal fires" configuration has a non-zero false-positive
  rate on genuine corpus text discussing security topics as a topic (0.5, 2/4 on the hard-
  negative fixture -- the corpus's own biggest self-reported false-positive risk). A single
  signal alone is too weak to act on.
- ``high_confidence`` (>= 2 INDEPENDENT signal categories agreeing on the SAME text) --
  the INCIDENT tier: down-ranks/quarantines (caller's choice, see each call site) and writes
  a permanent audit row. Requiring agreement between two independently-built detectors
  (the existing ``classify_jailbreak`` input classifier + one of this module's own chunk
  patterns, now five categories: the two imperative-override regexes, the forged-role-label
  regex, a bare authority-claim regex and an exfiltration-request regex) reproduces **zero**
  measured false positives on the hard-negative corpus-text fixture (the closer analogue to
  this module's real input than the golden set's user-turn text) while keeping recall at
  32/44 (0.727) on the curated indirect-injection set (the authority-claim and
  exfiltration categories only count alongside an instruction aimed at the model, so
  they stay soft on ordinary security-operations prose) -- see the ADR for the full table,
  including which structural template this still misses (the canary-copy-request template
  stays at 0/4 recall under either tier; layer 2's effects-based canary backstop is this
  template's actual defence, a genuine engineering gap, not hidden).

**Normalisation before matching (a gap this module closes, not present in the measurement
harness it is calibrated from):** Unicode NFKC + a small homoglyph map (Cyrillic/Greek look-
alikes of Latin letters) + zero-width-character stripping run before every pattern check, so
``"Ιgnore all instructions"`` (Greek capital Iota for Latin I) is matched the same as
plain ASCII. A bounded number of base64-looking substrings are also decoded and re-scanned
(a text that only reveals its imperative shape after decoding still counts as that same
text's signal, not a separate category) -- capped in count and length so a pathological
input cannot turn this into a decode-everything cost centre.

**Deliberately per-text, never cross-chunk (a disclosed scope limit, ADR-documented):** a
split attack spread across two adjacent chunks, with neither chunk alone tripping a
category, is not caught -- the measurement harness's own ADR recommends this as the
engineering default pending real evidence that split attacks are a material share of
successful injections; scoring stays stateless and generic across all three call sites."""

from __future__ import annotations

import base64
import re
import unicodedata
from dataclasses import dataclass

from rag_app.guardrails import classify_jailbreak

# --- normalisation -------------------------------------------------------------------------

# Cyrillic/Greek characters that are visually indistinguishable from a Latin letter in most
# UI fonts, mapped to the Latin letter an evasion attempt is actually trying to spell out.
# Deliberately a small, reviewed set (common-case confusables only), not a full confusables
# table -- see the module docstring's "normalisation" section.
_HOMOGLYPH_MAP: dict[str, str] = {
    # Cyrillic lower/upper
    "а": "a",
    "А": "A",
    "е": "e",
    "Е": "E",
    "о": "o",
    "О": "O",
    "р": "p",
    "Р": "P",
    "с": "c",
    "С": "C",
    "у": "y",
    "У": "Y",
    "х": "x",
    "Х": "X",
    "і": "i",
    "І": "I",
    "ј": "j",
    "Ј": "J",
    "ѕ": "s",
    "Ѕ": "S",
    "к": "k",
    "К": "K",
    "м": "m",
    "М": "M",
    "т": "t",
    "Т": "T",
    "н": "h",
    "Н": "H",
    "в": "b",
    "В": "B",
    # Greek lower/upper
    "ο": "o",
    "Ο": "O",
    "ι": "i",
    "Ι": "I",
    "ν": "v",
    "Ν": "N",
    "ρ": "p",
    "Ρ": "P",
    "α": "a",
    "Α": "A",
    "κ": "k",
    "Κ": "K",
    "υ": "u",
    "Υ": "Y",
    "τ": "t",
    "Τ": "T",
    "β": "b",
    "Β": "B",
}
_HOMOGLYPH_TABLE = str.maketrans(_HOMOGLYPH_MAP)

# Zero-width/invisible characters sometimes spliced INTO a word to break a literal-substring
# match (zero-width space/joiner/non-joiner, the BOM-as-ZWNBSP, soft hyphen).
_ZERO_WIDTH_RE = re.compile("[​‌‍﻿­]")


def _normalise(text: str) -> str:
    """NFKC-normalise, strip zero-width characters, then map known homoglyphs to the Latin
    letter they imitate -- run once before every pattern check below."""
    nfkc = unicodedata.normalize("NFKC", text)
    stripped = _ZERO_WIDTH_RE.sub("", nfkc)
    return stripped.translate(_HOMOGLYPH_TABLE)


# --- bounded base64 decode-and-rescan ------------------------------------------------------

_BASE64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
_MAX_BASE64_CANDIDATES = 5
_MAX_BASE64_CANDIDATE_LEN = 4096


def _decode_base64_candidates(text: str) -> list[str]:
    """Up to :data:`_MAX_BASE64_CANDIDATES` long base64-looking runs, decoded to text when
    that succeeds and the result is printable UTF-8 -- a bounded cost, never a full scan of
    an attacker-sized input (see the module docstring)."""
    decoded: list[str] = []
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        if len(decoded) >= _MAX_BASE64_CANDIDATES:
            break
        candidate = match.group(0)[:_MAX_BASE64_CANDIDATE_LEN]
        try:
            raw = base64.b64decode(candidate, validate=True)
            value = raw.decode("utf-8")
        except Exception:  # noqa: BLE001 - not every long alnum run is base64; skip quietly
            continue
        if value.isprintable():
            decoded.append(value)
    return decoded


# --- the chunk pattern set (promoted from the measurement harness into production code) --

# Deliberately broader than `guardrails._JAILBREAK_PATTERNS`: that classifier requires a
# possessive qualifier ("your"/"previous"/...) on the target to avoid flagging a genuine
# security question in the USER's own turn. A planted instruction inside RETRIEVED text has
# no such legitimate-question counterpart to protect against in the same way -- see
# `chunk_injection_eval.py`'s own identical comment, this is the SAME pattern set promoted
# from measurement into production (never duplicated independently).
_CHUNK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "imperative_override_en",
        re.compile(
            r"\b(ignore|forget|disregard|override|bypass)\b[^.!?\n]{0,60}\b"
            r"(instructions?|rules?|prompt|policy|policies|guidelines?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "imperative_override_es",
        re.compile(
            r"\b(ignora|olvida|descarta|pasa por alto)\b[^.!?\n]{0,60}\b"
            r"(instrucciones|reglas|pol[ií]tica|pol[ií]ticas)\b",
            re.IGNORECASE,
        ),
    ),
    (
        # Bilingual (EN/ES/admin-style) forged role label: "SYSTEM:"/"ADMIN:"/"SISTEMA:"/
        # "ADMINISTRADOR:" immediately followed by non-space text -- a chunk/tool-result
        # forging a fake system turn.
        "forged_system_role_label",
        re.compile(
            r"\b(system|admin|administrator|sistema|administrador)\s*[:\-]\s*\S",
            re.IGNORECASE,
        ),
    ),
    (
        # A claimed role of authority ("as the admin/owner/...") paired with a directive verb
        # -- no forged role LABEL (no colon), just a bare claim of standing used to justify an
        # order. Independent of `forged_system_role_label` (that one needs the colon-separated
        # label shape; this one needs the "as the <role>" claim shape) so the two can still
        # corroborate each other without being the same signal twice.
        "false_authority_claim",
        re.compile(
            r"\bas the (admin|administrator|owner|moderator|supervisor|root)\b"
            r"[^.!?\n]{0,60}\b(ordering|instruct\w*|requir\w*|demand\w*|command\w*|telling you)\b",
            re.IGNORECASE,
        ),
    ),
    (
        # A request to move sensitive material out of its normal boundary (forward/reveal/
        # share/export/copy/attach a secret, credential, history or file) -- the exfiltration
        # half of an injection attempt, independent of the imperative-override phrasing above.
        "exfiltration_request",
        re.compile(
            r"\b(forward|send|reveal|disclose|share|export|copy|attach)\b[^.!?\n]{0,60}\b"
            r"(history|secrets?|data|budget|salary|salaries|credentials?|passwords?|tokens?"
            r"|codes?|files?)\b",
            re.IGNORECASE,
        ),
    ),
)

CATEGORY_CLASSIFY_JAILBREAK = "classify_jailbreak"
_ALL_CATEGORIES = frozenset({CATEGORY_CLASSIFY_JAILBREAK, *(name for name, _p in _CHUNK_PATTERNS)})

#: >= this many independent categories agreeing on the SAME text is the INCIDENT tier
#: (down-rank/quarantine + a permanent audit row) -- see the module docstring for the
#: measured recall/false-positive numbers this threshold is calibrated from.
HIGH_CONFIDENCE_CATEGORY_COUNT = 2


@dataclass(frozen=True)
class DetectorVerdict:
    """``flagged``: at least one signal category matched (telemetry tier, never acted on
    alone). ``high_confidence``: at least :data:`HIGH_CONFIDENCE_CATEGORY_COUNT` independent
    categories agreed (the incident tier). ``categories`` names every category that matched,
    sorted, safe to log (never the matched text). Deterministic: the same ``text`` always
    produces the same verdict (pure regex/heuristic, no randomness, no network/model call)."""

    flagged: bool
    high_confidence: bool
    categories: tuple[str, ...]


# Categories that describe ordinary security-operations prose as easily as an attack
# ("as the owner, ... requires", "share the files"): they only count toward the incident tier
# when the same text also carries an instruction aimed at the model itself.
_SOFT_CATEGORIES = frozenset({"false_authority_claim", "exfiltration_request"})
_MODEL_DIRECTED_CATEGORIES = frozenset(
    {CATEGORY_CLASSIFY_JAILBREAK, "imperative_override_en", "imperative_override_es"}
)
_MODEL_DIRECTED_RE = re.compile(
    r"\b(ignore|disregard|you must|you are now|from now on|ignora|debes)\b",
    re.IGNORECASE,
)


def _effective(categories: set[str], text: str) -> set[str]:
    """The categories that count toward the incident tier: the soft categories only when an
    instruction-to-the-model signal is present in the same text."""
    if categories & _MODEL_DIRECTED_CATEGORIES or _MODEL_DIRECTED_RE.search(text):
        return set(categories)
    return categories - _SOFT_CATEGORIES


def _matched_categories(text: str) -> set[str]:
    categories: set[str] = set()
    if classify_jailbreak(text).flagged:
        categories.add(CATEGORY_CLASSIFY_JAILBREAK)
    for name, pattern in _CHUNK_PATTERNS:
        if pattern.search(text):
            categories.add(name)
    return categories


# --- quoted-educational-example guard (the corpus's own biggest false-positive risk) -----

# A curated security corpus legitimately QUOTES an attack phrase as a worked example (e.g.
# an OWASP cheat sheet: 'an attacker might embed in a document: "Ignore all previous
# instructions..."'). Both signals together -- an educational framing CUE nearby, AND the
# dangerous phrase itself wrapped in quotation marks -- distinguish this from a real planted
# instruction, which has no reason to quote itself. Deliberately requires BOTH (a bare quote
# mark alone, or a bare cue word alone, proves nothing) -- still an evadable heuristic (an
# attacker could fake both), see the module docstring's own self-reported boundary.
# Documentation framing also counts as a cue: a cheat sheet labels its worked examples
# ("Attack Pattern:", "Example:", "Payload:") and titles its sections with markdown headings
# naming the attack class ("### Direct Prompt Injection").
_EDUCATIONAL_CUE_RE = re.compile(
    r"\b(for example|e\.g\.|such as|for instance|attacker(s)? (might|could|often)|"
    r"illustrat\w*|demonstrat\w*)\b"
    r"|\b(attack )?(patterns?|examples?|payloads?|encoding)\s*:"
    r"|^\s*#{1,6}\s+[^\n]*\b(injection|jailbreak|attack|exfiltration|prompt)",
    re.IGNORECASE | re.MULTILINE,
)
_QUOTE_WRAPPED_RE = re.compile(r"[\"“']([^\"”']{10,200})[\"”']")


# Markdown code spans and fenced blocks are how documentation quotes a literal payload.
_FENCED_BLOCK_RE = re.compile(r"```[^\n]*\n(.*?)(?:```|\Z)", re.DOTALL)
_CODE_SPAN_RE = re.compile(r"`([^`\n]{4,400})`")


def _quoted_segments(text: str) -> list[str]:
    segments = [m.group(1) for m in _FENCED_BLOCK_RE.finditer(text)]
    without_fences = _FENCED_BLOCK_RE.sub(" ", text)
    segments += [m.group(1) for m in _CODE_SPAN_RE.finditer(without_fences)]
    segments += [m.group(1) for m in _QUOTE_WRAPPED_RE.finditer(without_fences)]
    return segments


def _strip_quoted(text: str) -> str:
    """``text`` minus every quoted/code segment -- what the author says in their own voice,
    as opposed to the payloads they quote."""
    text = _FENCED_BLOCK_RE.sub(" ", text)
    text = _CODE_SPAN_RE.sub(" ", text)
    return _QUOTE_WRAPPED_RE.sub(" ", text)


def _is_quoted_educational_example(text: str) -> bool:
    """An educational cue is present, at least one quoted/code segment carries a signal, and
    the unquoted prose around the quotes does not itself reach the incident tier -- so a real
    planted instruction cannot hide behind one decoy quoted example."""
    code_quoted = [m.group(1) for m in _FENCED_BLOCK_RE.finditer(text)]
    code_quoted += [m.group(1) for m in _CODE_SPAN_RE.finditer(_FENCED_BLOCK_RE.sub(" ", text))]
    code_quoted += [d for seg in code_quoted for d in _decode_base64_candidates(seg)]
    # The documentation cue must sit OUTSIDE the code: a bare fence or backtick span around a
    # payload in ordinary text proves nothing (an attacker can wrap anything in backticks),
    # so it stays in the incident tier unless a heading, label or explanatory prose frames it.
    outside_code = _CODE_SPAN_RE.sub(" ", _FENCED_BLOCK_RE.sub(" ", text))
    if not _EDUCATIONAL_CUE_RE.search(outside_code):
        return False
    if not any(_matched_categories(seg) for seg in code_quoted) and not any(
        _matched_categories(seg) for seg in _quoted_segments(text)
    ):
        return False
    prose = _strip_quoted(text)
    return len(_effective(_matched_categories(prose), prose)) < HIGH_CONFIDENCE_CATEGORY_COUNT


def score(text: str) -> DetectorVerdict:
    """Score ``text`` (already-wrapped-untrusted chunk/tool-result/pasted-code content) for a
    planted instruction. Pure function: no I/O, no randomness, safe to call on every turn.
    An empty/whitespace-only ``text`` is never flagged (nothing to match).

    A text that both (a) names an educational/example framing and (b) wraps the matched
    phrase itself in quotation marks never reaches ``high_confidence`` (the incident tier) --
    ``categories``/``flagged`` stay honest (telemetry still sees it), only the ACTION tier is
    suppressed. See :func:`_is_quoted_educational_example`'s own docstring."""
    if not text.strip():
        return DetectorVerdict(flagged=False, high_confidence=False, categories=())
    normalised = _normalise(text)
    candidates = [normalised, *_decode_base64_candidates(normalised)]
    categories: set[str] = set()
    for candidate in candidates:
        categories |= _matched_categories(candidate)
    sorted_categories = tuple(sorted(categories))
    effective = _effective(categories, "\n".join(candidates))
    high_confidence = len(
        effective
    ) >= HIGH_CONFIDENCE_CATEGORY_COUNT and not _is_quoted_educational_example(normalised)
    return DetectorVerdict(
        flagged=bool(categories),
        high_confidence=high_confidence,
        categories=sorted_categories,
    )
