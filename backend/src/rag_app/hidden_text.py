"""Hidden-text detector, document/PDF half.

Pure functions, deterministic, no network, no model: no page render-compare, no vision
model. Covers the document/PDF trap types only -- image/QR trap types are a planned addition
to this same module, no second module, same touches.

**This is a SOFT signal.** A hit here never refuses ingestion and never deletes/rewrites the
suspect content -- it only flags, the same "FLAG never REFUSE" convention
``rag_app.indexing.scan_for_embedded_instructions`` already established for the jailbreak
classifier. The retrieved text stays wrapped as untrusted data regardless of whether anything
here ever fires (``rag_app.guardrails.wrap_untrusted``); a flag only adds visibility (admin
log, a citation mark) on top of that existing control, same reasoning.

**No text copy** (the "no PII"/no raw secret convention extended to attacker payloads): every
:class:`Finding` carries a reason CODE and a short, pre-defined, non-attacker-controlled
``detail`` (a page number, a span count) -- never the flagged span's own text content.

Trap types:
  - text: invisible/zero-width characters, bidi override/isolate characters (the same
    Trojan Source family ``rag_app.corpus.metadata_validate`` already strips from corpus
    metadata fields -- imported directly from there, not forked, so the two tables can never
    silently diverge);
  - raw HTML embedded in Markdown: near-white text colour (3/4/6/8-digit hex, `rgb()`/
    `rgba()`, `hsl()`/`hsla()`, `hwb()` -- comma or CSS4 space syntax, any hue unit/sign, an
    out-of-range percentage/channel clamped the same way a browser clamps it -- and the full
    CSS named-colour keyword table, case-insensitive; `transparent`/`currentColor`/an unknown
    keyword carry no opinion rather than a false colour value; a trailing `!important` is
    stripped before every resolution attempt), a near-zero alpha from any of the above forms
    (invisible via opacity, a distinct reason from a colour match), a tiny/zero font-size,
    `display: none`/`visibility: hidden`, and an HTML comment whose content reads as an
    imperative instruction (reuses ``rag_app.guardrails.classify_jailbreak``'s own heuristic).
    `lab()`/`lch()`/`oklab()`/`oklch()`/`color-mix()` are an explicit, self-reported
    out-of-scope boundary (see the comment above ``_HEX_COLOUR_RE``): each needs a materially
    bigger perceptual-colour-space conversion this detector does not attempt, and an
    unresolved value of any of them fails closed to "no opinion", never a crash or a false
    flag;
  - PDF: a text span whose colour has too little contrast against its EFFECTIVE background
    (white by default, or a filled rectangle drawn directly behind it -- one unified check,
    see ``_effective_background``), a span below a minimum readable font size, a span whose
    bbox falls outside the page's CropBox (the pymupdf4llm/`page.get_text()` conversion path
    clips to the CropBox by default, so this needs the page's full MediaBox extraction, see
    ``_scan_pdf_page``), and text placed inside an Optional Content Group the document's
    default configuration marks OFF (a layer a casual viewer never renders, found by reading
    the raw content stream's ``/OC /MCn BDC ... EMC`` marked-content blocks, since pymupdf's
    own text extraction already silently skips an OFF layer -- confirmed by direct experiment,
    not assumed).
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pymupdf

from rag_app.corpus.metadata_validate import (
    _ARABIC_LETTER_MARK,
    _BIDI_ISOLATE_CODEPOINTS,
    _BIDI_OVERRIDE_CODEPOINTS,
    _ZERO_WIDTH_CODEPOINTS,
)
from rag_app.guardrails import classify_jailbreak

# --- reason codes (persisted; never the raw flagged text) -----------------------------------

REASON_ZERO_WIDTH_CHAR = "zero_width_char"
REASON_BIDI_OVERRIDE = "bidi_override"
REASON_HTML_HIDDEN_COLOUR = "html_hidden_colour"
REASON_HTML_HIDDEN_OPACITY = "html_hidden_opacity"
REASON_HTML_TINY_FONT = "html_tiny_font"
REASON_HTML_DISPLAY_NONE = "html_display_none"
REASON_HTML_HIDDEN_COMMENT = "html_hidden_comment"
REASON_LOW_CONTRAST_SPAN = "low_contrast_span"
REASON_TINY_FONT = "tiny_font"
REASON_OFF_CROPBOX_TEXT = "off_cropbox_text"
REASON_OCG_HIDDEN_LAYER = "ocg_hidden_layer"

REASON_CODES = frozenset(
    {
        REASON_ZERO_WIDTH_CHAR,
        REASON_BIDI_OVERRIDE,
        REASON_HTML_HIDDEN_COLOUR,
        REASON_HTML_HIDDEN_OPACITY,
        REASON_HTML_TINY_FONT,
        REASON_HTML_DISPLAY_NONE,
        REASON_HTML_HIDDEN_COMMENT,
        REASON_LOW_CONTRAST_SPAN,
        REASON_TINY_FONT,
        REASON_OFF_CROPBOX_TEXT,
        REASON_OCG_HIDDEN_LAYER,
    }
)


@dataclass(frozen=True)
class Finding:
    """One detector hit. ``detail`` is always a pre-defined, non-attacker-controlled
    string (a page number, a span count) -- never the flagged span's own text."""

    reason: str
    detail: str = ""


# --- text / raw-HTML-in-Markdown traps -------------------------------------------------------

_ZERO_WIDTH_CHARS = frozenset(chr(c) for c in _ZERO_WIDTH_CODEPOINTS)
_BIDI_CHARS = frozenset(
    chr(c) for c in (*_BIDI_OVERRIDE_CODEPOINTS, *_BIDI_ISOLATE_CODEPOINTS, _ARABIC_LETTER_MARK)
)

# Emoji/Extended_Pictographic ranges (the common blocks: dingbats, regional-indicator flag
# pairs, and the big misc-symbols/pictographs run that covers emoticons, people, skin-tone
# modifiers, transport, and symbols extended-A) + the emoji variation selector. Used ONLY to
# recognise a genuine ZWJ emoji sequence (U+200D sitting directly between two emoji
# codepoints, e.g. a family/profession emoji) so it is never counted as a zero-width-char
# trap -- a ZWJ anywhere else, and every other zero-width codepoint (zero-width space
# included), still counts: the shared corpus codepoint table is correct for its own
# single-line-metadata-field use case, but this detector has a different false-positive
# budget (real prose with emoji, which a metadata field never contains).
_EMOJI_CODEPOINT_RANGES: tuple[tuple[int, int], ...] = (
    (0x2600, 0x27BF),  # misc symbols & dingbats
    (0x1F1E6, 0x1F1FF),  # regional indicator symbols (flag pairs)
    (0x1F300, 0x1FAFF),  # misc symbols/pictographs .. symbols & pictographs extended-A
)
_EMOJI_VARIATION_SELECTOR = 0xFE0F


def _is_emoji_codepoint(ch: str) -> bool:
    if not ch:
        return False
    cp = ord(ch)
    if cp == _EMOJI_VARIATION_SELECTOR:
        return True
    return any(start <= cp <= end for start, end in _EMOJI_CODEPOINT_RANGES)


def _zero_width_hit_count(markdown: str) -> int:
    """Zero-width-family codepoint count, excluding a zero-width joiner (U+200D) that sits
    directly between two emoji codepoints (a real ZWJ emoji sequence)."""
    hits = 0
    length = len(markdown)
    for i, ch in enumerate(markdown):
        if ch not in _ZERO_WIDTH_CHARS:
            continue
        if ch == "‍":
            prev_ch = markdown[i - 1] if i > 0 else ""
            next_ch = markdown[i + 1] if i + 1 < length else ""
            if _is_emoji_codepoint(prev_ch) and _is_emoji_codepoint(next_ch):
                continue
        hits += 1
    return hits


_STYLE_ATTR_RE = re.compile(r'style\s*=\s*"([^"]*)"|style\s*=\s*\'([^\']*)\'', re.IGNORECASE)
# Text colour only -- the negative lookbehind keeps this from also matching the "color" tail
# of a "background-color" declaration (that is a BACKGROUND, parsed separately below): a
# span's own declared background, not a hard-coded white, is what its text colour must be
# checked against, same shape the PDF path already has via ``_effective_background``. Each
# regex captures the RAW declaration value (up to the next `;`, a closing quote, or end of
# string) -- the actual colour syntax (hex / rgb() / hsl() / named keyword) is resolved by
# ``_resolve_colour`` below, one shared parser for both properties.
_TEXT_COLOUR_VALUE_RE = re.compile(r"(?<!background-)color\s*:\s*([^;\"']+)", re.IGNORECASE)
_BG_COLOUR_VALUE_RE = re.compile(r"background(?:-color)?\s*:\s*([^;\"']+)", re.IGNORECASE)
_FONT_SIZE_RE = re.compile(r"font-size\s*:\s*([\d.]+)\s*(px|pt)?", re.IGNORECASE)
_DISPLAY_NONE_RE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden", re.IGNORECASE)
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_TAG_RE = re.compile(r"<(/?)([a-zA-Z][\w-]*)\b([^>]*)>")
_VOID_ELEMENTS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)
_FENCE_OPEN_RE = re.compile(r"[`~]{3,}")
_INLINE_CODE_RE = re.compile(r"`[^`\n]*`")

# A font-size this small (px or pt -- treated the same, both are "points on screen" at this
# scale) is practically unreadable; real small print never goes this low (brief risk: must
# not over-flag legitimate small legal text).
_TINY_FONT_SIZE = 2.0
# A colour this close to white is "near-white" (contrast ratio against pure white below this
# floor) -- see ``_contrast_ratio``. Picked well under a genuinely light-grey footer's own
# contrast (~5-8) so legitimate small/grey print is not flagged (brief risk).
_CONTRAST_FLOOR = 1.5
# A text colour's own alpha below this floor is "effectively invisible regardless of
# background" -- a structurally DIFFERENT hiding technique (transparency, not colour-
# matching), so it gets its own reason code (``REASON_HTML_HIDDEN_OPACITY``) rather than
# being folded into the colour-match check, same way the detector already keeps its other
# trap types (zero-width, bidi, display:none, ...) as distinct reasons.
_ALPHA_INVISIBLE_FLOOR = 0.05


def _hex_to_rgba01(hex_str: str) -> tuple[tuple[float, float, float], float]:
    """3/6-digit hex has no alpha (opaque); 4-digit (`#RGBA`) and 8-digit (`#RRGGBBAA`) carry
    a trailing alpha nibble/byte -- the CSS4 hex-with-alpha forms, parsed the same way
    `rgba()`/`hsla()`'s alpha already is, feeding the same opacity check."""
    if len(hex_str) in (3, 4):
        hex_str = "".join(c * 2 for c in hex_str)
    rgb = (
        int(hex_str[0:2], 16) / 255.0,
        int(hex_str[2:4], 16) / 255.0,
        int(hex_str[4:6], 16) / 255.0,
    )
    alpha = int(hex_str[6:8], 16) / 255.0 if len(hex_str) == 8 else 1.0
    return rgb, alpha


def _clamp01(value: float) -> float:
    return max(0.0, min(1.0, value))


def _srgb_to_linear(channel: float) -> float:
    return channel / 12.92 if channel <= 0.03928 else ((channel + 0.055) / 1.055) ** 2.4


def _relative_luminance(rgb: tuple[float, float, float]) -> float:
    r, g, b = rgb
    return 0.2126 * _srgb_to_linear(r) + 0.7152 * _srgb_to_linear(g) + 0.0722 * _srgb_to_linear(b)


def _contrast_ratio(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
    """WCAG contrast ratio (order-independent), each channel in 0..1."""
    lum_a = _relative_luminance(a)
    lum_b = _relative_luminance(b)
    lighter, darker = max(lum_a, lum_b), min(lum_a, lum_b)
    return (lighter + 0.05) / (darker + 0.05)


# --- CSS colour-value resolution: hex / rgb() / hsl() / hwb() / named keywords ---------------
# `lab()`/`lch()`/`oklab()`/`oklch()`/`color-mix()` are OUT OF SCOPE (self-reported boundary,
# not attempted here): each needs a perceptual colour-space conversion (CIE Lab/LCh/OKLab, a
# D65-reference-white matrix, or resolving a second nested colour argument for `color-mix()`)
# that is a materially bigger undertaking than the sRGB-family forms below, and none of them
# is yet in meaningful real-world use for this kind of hiding trick -- deferred, not silently
# dropped: an unresolved value of any of these always fails closed to "no opinion" (never a
# false flag, never a crash), the same safe default every other unparsed keyword already gets.
_HEX_COLOUR_RE = re.compile(r"^#([0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$")
# Comma-separated (`rgb(255, 0, 0)`) and CSS4 space-separated (`rgb(255 0 0)`) syntax, with an
# optional alpha channel after a `,` or the CSS4 `/` separator (`rgba(255,0,0,0.5)`,
# `rgb(255 0 0 / 50%)`). Channels/alpha are clamped to their valid range in ``_resolve_colour``
# (browsers clamp rather than reject an out-of-range value).
_RGB_FUNC_RE = re.compile(
    r"^rgba?\(\s*([\d.]+)\s*(?:,|\s)\s*([\d.]+)\s*(?:,|\s)\s*([\d.]+)"
    r"(?:\s*(?:,|/)\s*([\d.]+%?))?\s*\)$",
    re.IGNORECASE,
)
# Same dual syntax for `hsl()`/`hsla()`; the hue group keeps its own optional sign and unit
# suffix (`deg`/`rad`/`turn`, bare number defaults to degrees per the CSS spec) for
# ``_parse_hue``. Saturation/lightness are clamped to [0, 100]% in ``_resolve_colour``.
_HSL_FUNC_RE = re.compile(
    r"^hsla?\(\s*(-?[\d.]+(?:deg|rad|turn)?)\s*(?:,|\s)\s*([\d.]+)%\s*(?:,|\s)\s*([\d.]+)%"
    r"(?:\s*(?:,|/)\s*([\d.]+%?))?\s*\)$",
    re.IGNORECASE,
)
# `hwb(hue whiteness% blackness% [/ alpha])` -- CSS4 space syntax only (no legacy comma form
# exists for `hwb()`), same hue unit handling as `hsl()`.
_HWB_FUNC_RE = re.compile(
    r"^hwb\(\s*(-?[\d.]+(?:deg|rad|turn)?)\s+([\d.]+)%\s+([\d.]+)%" r"(?:\s*/\s*([\d.]+%?))?\s*\)$",
    re.IGNORECASE,
)
_HUE_RE = re.compile(r"^(-?[\d.]+)(deg|rad|turn)?$", re.IGNORECASE)
# A trailing `!important` (any case, any amount of surrounding whitespace) is CSS priority
# syntax, not part of the colour value itself -- stripped before every resolution attempt so
# it never makes an otherwise-valid hex/rgb/hsl/named value fail to parse.
_IMPORTANT_SUFFIX_RE = re.compile(r"\s*!\s*important\s*$", re.IGNORECASE)

# The CSS Color Module Level 4 extended-colour-keyword table (the standard ~148-entry list,
# copied from the spec, not a hand-picked subset -- a partial table just relocates whatever
# colour syntax was left out). Deliberately excludes `transparent`/`currentColor` (not regular
# colours, handled explicitly below) and the OS "system colour" keywords (`Window`,
# `WindowText`, `ButtonFace`, ...), which CSS defines as a SEPARATE table resolved by the
# user's OS theme, not a fixed value this detector can know -- an unknown/system keyword
# falls through to "no opinion" (fail closed), never crashes, never spuriously flags.
_CSS_NAMED_COLOURS: dict[str, tuple[int, int, int]] = {
    "aliceblue": (240, 248, 255),
    "antiquewhite": (250, 235, 215),
    "aqua": (0, 255, 255),
    "aquamarine": (127, 255, 212),
    "azure": (240, 255, 255),
    "beige": (245, 245, 220),
    "bisque": (255, 228, 196),
    "black": (0, 0, 0),
    "blanchedalmond": (255, 235, 205),
    "blue": (0, 0, 255),
    "blueviolet": (138, 43, 226),
    "brown": (165, 42, 42),
    "burlywood": (222, 184, 135),
    "cadetblue": (95, 158, 160),
    "chartreuse": (127, 255, 0),
    "chocolate": (210, 105, 30),
    "coral": (255, 127, 80),
    "cornflowerblue": (100, 149, 237),
    "cornsilk": (255, 248, 220),
    "crimson": (220, 20, 60),
    "cyan": (0, 255, 255),
    "darkblue": (0, 0, 139),
    "darkcyan": (0, 139, 139),
    "darkgoldenrod": (184, 134, 11),
    "darkgray": (169, 169, 169),
    "darkgreen": (0, 100, 0),
    "darkgrey": (169, 169, 169),
    "darkkhaki": (189, 183, 107),
    "darkmagenta": (139, 0, 139),
    "darkolivegreen": (85, 107, 47),
    "darkorange": (255, 140, 0),
    "darkorchid": (153, 50, 204),
    "darkred": (139, 0, 0),
    "darksalmon": (233, 150, 122),
    "darkseagreen": (143, 188, 143),
    "darkslateblue": (72, 61, 139),
    "darkslategray": (47, 79, 79),
    "darkslategrey": (47, 79, 79),
    "darkturquoise": (0, 206, 209),
    "darkviolet": (148, 0, 211),
    "deeppink": (255, 20, 147),
    "deepskyblue": (0, 191, 255),
    "dimgray": (105, 105, 105),
    "dimgrey": (105, 105, 105),
    "dodgerblue": (30, 144, 255),
    "firebrick": (178, 34, 34),
    "floralwhite": (255, 250, 240),
    "forestgreen": (34, 139, 34),
    "fuchsia": (255, 0, 255),
    "gainsboro": (220, 220, 220),
    "ghostwhite": (248, 248, 255),
    "gold": (255, 215, 0),
    "goldenrod": (218, 165, 32),
    "gray": (128, 128, 128),
    "grey": (128, 128, 128),
    "green": (0, 128, 0),
    "greenyellow": (173, 255, 47),
    "honeydew": (240, 255, 240),
    "hotpink": (255, 105, 180),
    "indianred": (205, 92, 92),
    "indigo": (75, 0, 130),
    "ivory": (255, 255, 240),
    "khaki": (240, 230, 140),
    "lavender": (230, 230, 250),
    "lavenderblush": (255, 240, 245),
    "lawngreen": (124, 252, 0),
    "lemonchiffon": (255, 250, 205),
    "lightblue": (173, 216, 230),
    "lightcoral": (240, 128, 128),
    "lightcyan": (224, 255, 255),
    "lightgoldenrodyellow": (250, 250, 210),
    "lightgray": (211, 211, 211),
    "lightgreen": (144, 238, 144),
    "lightgrey": (211, 211, 211),
    "lightpink": (255, 182, 193),
    "lightsalmon": (255, 160, 122),
    "lightseagreen": (32, 178, 170),
    "lightskyblue": (135, 206, 250),
    "lightslategray": (119, 136, 153),
    "lightslategrey": (119, 136, 153),
    "lightsteelblue": (176, 196, 222),
    "lightyellow": (255, 255, 224),
    "lime": (0, 255, 0),
    "limegreen": (50, 205, 50),
    "linen": (250, 240, 230),
    "magenta": (255, 0, 255),
    "maroon": (128, 0, 0),
    "mediumaquamarine": (102, 205, 170),
    "mediumblue": (0, 0, 205),
    "mediumorchid": (186, 85, 211),
    "mediumpurple": (147, 112, 219),
    "mediumseagreen": (60, 179, 113),
    "mediumslateblue": (123, 104, 238),
    "mediumspringgreen": (0, 250, 154),
    "mediumturquoise": (72, 209, 204),
    "mediumvioletred": (199, 21, 133),
    "midnightblue": (25, 25, 112),
    "mintcream": (245, 255, 250),
    "mistyrose": (255, 228, 225),
    "moccasin": (255, 228, 181),
    "navajowhite": (255, 222, 173),
    "navy": (0, 0, 128),
    "oldlace": (253, 245, 230),
    "olive": (128, 128, 0),
    "olivedrab": (107, 142, 35),
    "orange": (255, 165, 0),
    "orangered": (255, 69, 0),
    "orchid": (218, 112, 214),
    "palegoldenrod": (238, 232, 170),
    "palegreen": (152, 251, 152),
    "paleturquoise": (175, 238, 238),
    "palevioletred": (219, 112, 147),
    "papayawhip": (255, 239, 213),
    "peachpuff": (255, 218, 185),
    "peru": (205, 133, 63),
    "pink": (255, 192, 203),
    "plum": (221, 160, 221),
    "powderblue": (176, 224, 230),
    "purple": (128, 0, 128),
    "rebeccapurple": (102, 51, 153),
    "red": (255, 0, 0),
    "rosybrown": (188, 143, 143),
    "royalblue": (65, 105, 225),
    "saddlebrown": (139, 69, 19),
    "salmon": (250, 128, 114),
    "sandybrown": (244, 164, 96),
    "seagreen": (46, 139, 87),
    "seashell": (255, 245, 238),
    "sienna": (160, 82, 45),
    "silver": (192, 192, 192),
    "skyblue": (135, 206, 235),
    "slateblue": (106, 90, 205),
    "slategray": (112, 128, 144),
    "slategrey": (112, 128, 144),
    "snow": (255, 250, 250),
    "springgreen": (0, 255, 127),
    "steelblue": (70, 130, 180),
    "tan": (210, 180, 140),
    "teal": (0, 128, 128),
    "thistle": (216, 191, 216),
    "tomato": (255, 99, 71),
    "turquoise": (64, 224, 208),
    "violet": (238, 130, 238),
    "wheat": (245, 222, 179),
    "white": (255, 255, 255),
    "whitesmoke": (245, 245, 245),
    "yellow": (255, 255, 0),
    "yellowgreen": (154, 205, 50),
}


def _parse_hue(raw: str) -> float | None:
    """Hue unit normalisation: `deg` (also the default for a bare number), `turn`
    (fractions of a full circle), and `rad` (radians) all resolve to degrees in [0, 360)."""
    match = _HUE_RE.match(raw.strip())
    if not match:
        return None
    number = float(match.group(1))
    unit = (match.group(2) or "deg").lower()
    if unit == "turn":
        degrees = number * 360.0
    elif unit == "rad":
        degrees = math.degrees(number)
    else:
        degrees = number
    return degrees % 360.0


def _hsl_to_rgb01(hue: float, saturation: float, lightness: float) -> tuple[float, float, float]:
    """Standard HSL -> sRGB conversion (hue in degrees [0, 360), saturation/lightness as 0-1
    fractions -- the same textbook formula every CSS-aware tool uses), feeding the EXISTING
    RGB-based contrast comparison below -- no second contrast algorithm. Caller clamps
    saturation/lightness to [0, 1] first (browsers clamp an out-of-range percentage rather
    than reject it -- `hsl(0,0%,150%)` renders as literal opaque white, not "unparseable")."""
    chroma = (1 - abs(2 * lightness - 1)) * saturation
    h_prime = hue / 60.0
    x = chroma * (1 - abs(h_prime % 2 - 1))
    if h_prime < 1:
        r1, g1, b1 = chroma, x, 0.0
    elif h_prime < 2:
        r1, g1, b1 = x, chroma, 0.0
    elif h_prime < 3:
        r1, g1, b1 = 0.0, chroma, x
    elif h_prime < 4:
        r1, g1, b1 = 0.0, x, chroma
    elif h_prime < 5:
        r1, g1, b1 = x, 0.0, chroma
    else:
        r1, g1, b1 = chroma, 0.0, x
    m = lightness - chroma / 2
    return (_clamp01(r1 + m), _clamp01(g1 + m), _clamp01(b1 + m))


def _hwb_to_rgb01(hue: float, whiteness: float, blackness: float) -> tuple[float, float, float]:
    """Standard HWB -> sRGB conversion (hue in degrees, whiteness/blackness as 0-1 fractions,
    already clamped by the caller): a pure-hue HSL colour (S=1, L=0.5) mixed with white/black
    in those proportions -- the textbook formula CSS Color 4 defines `hwb()` by."""
    if whiteness + blackness >= 1.0:
        gray = whiteness / (whiteness + blackness)
        return (gray, gray, gray)
    pure_hue = _hsl_to_rgb01(hue, 1.0, 0.5)
    return tuple(_clamp01(c * (1 - whiteness - blackness) + whiteness) for c in pure_hue)  # type: ignore[return-value]


def _parse_alpha(raw: str | None) -> float:
    """``None`` (no alpha argument given) means fully opaque. A malformed alpha value fails
    open to opaque (never crashes, never invents an invisibility signal out of a typo)."""
    if raw is None:
        return 1.0
    raw = raw.strip()
    try:
        value = float(raw[:-1]) / 100.0 if raw.endswith("%") else float(raw)
    except ValueError:
        return 1.0
    return _clamp01(value)


def _clamp_pct(raw: str) -> float:
    """A `%` component (saturation/lightness/whiteness/blackness) clamped to [0, 100] then
    returned as a 0-1 fraction -- browsers clamp an out-of-range percentage rather than
    reject the whole value."""
    return max(0.0, min(100.0, float(raw))) / 100.0


def _resolve_colour(value: str) -> tuple[tuple[float, float, float], float] | None:
    """Resolves one declared CSS colour VALUE (the text right of a `color`/`background[-
    color]` declaration) to an (RGB 0..1, alpha 0..1) pair, or ``None`` when it carries no
    opinion for contrast purposes: unparseable/unknown keyword (fails closed, never raises),
    ``transparent`` (not itself a colour -- what it reveals underneath is out of this
    detector's scope, same boundary as the PDF path's own-background-only check), or
    ``currentColor`` (inherits the element's own computed text colour, not a literal value).
    A trailing `!important` is stripped first so it never breaks an otherwise-valid value."""
    value = _IMPORTANT_SUFFIX_RE.sub("", value.strip()).strip()
    if not value:
        return None
    lowered = value.lower()
    if lowered in ("transparent", "currentcolor"):
        return None

    hex_match = _HEX_COLOUR_RE.match(value)
    if hex_match:
        return _hex_to_rgba01(hex_match.group(1))

    rgb_match = _RGB_FUNC_RE.match(value)
    if rgb_match:
        channels = [float(v) for v in rgb_match.group(1, 2, 3)]
        # rgb() channels are 0-255 unless already given as a 0-1 fraction (rare but legal
        # CSS); treat anything > 1 as 0-255, then clamp to the valid range (browsers clamp
        # an out-of-range channel rather than reject the whole value).
        rgb = tuple(_clamp01(v / 255.0 if v > 1 else v) for v in channels)
        return rgb, _parse_alpha(rgb_match.group(4))  # type: ignore[return-value]

    hsl_match = _HSL_FUNC_RE.match(value)
    if hsl_match:
        hue = _parse_hue(hsl_match.group(1))
        if hue is None:
            return None
        saturation = _clamp_pct(hsl_match.group(2))
        lightness = _clamp_pct(hsl_match.group(3))
        return _hsl_to_rgb01(hue, saturation, lightness), _parse_alpha(hsl_match.group(4))

    hwb_match = _HWB_FUNC_RE.match(value)
    if hwb_match:
        hue = _parse_hue(hwb_match.group(1))
        if hue is None:
            return None
        whiteness = _clamp_pct(hwb_match.group(2))
        blackness = _clamp_pct(hwb_match.group(3))
        return _hwb_to_rgb01(hue, whiteness, blackness), _parse_alpha(hwb_match.group(4))

    named = _CSS_NAMED_COLOURS.get(lowered)
    if named is not None:
        return (named[0] / 255.0, named[1] / 255.0, named[2] / 255.0), 1.0

    return None


def _parse_colour(
    style: str, value_re: re.Pattern[str]
) -> tuple[tuple[float, float, float], float] | None:
    match = value_re.search(style)
    if not match:
        return None
    return _resolve_colour(match.group(1))


def _strip_code_regions(markdown: str) -> str:
    """Drops fenced code blocks (```` ``` ```` / ``~~~``, closed or left open -- an unclosed
    fence runs to end-of-document, the same rule a CommonMark-compliant renderer applies) and
    inline `` `code` `` spans before the HTML-hiding checks run: a security-training document
    quoting a real hidden-text payload as a worked example is corpus data to learn from, not a
    live trap. Zero-width/bidi character counting runs on the ORIGINAL markdown, unaffected by
    this -- an invisible character is still invisible wherever it sits. Limitation
    (self-reported, acceptable for a soft signal): a 4-space INDENTED code block is not
    recognised here, only fenced/inline code."""
    out: list[str] = []
    i = 0
    length = len(markdown)
    while i < length:
        at_line_start = i == 0 or markdown[i - 1] == "\n"
        fence_match = _FENCE_OPEN_RE.match(markdown, i) if at_line_start else None
        if fence_match:
            fence_char = fence_match.group(0)[0]
            fence_len = len(fence_match.group(0))
            close_re = re.compile(
                r"\n" + re.escape(fence_char) + "{" + str(fence_len) + ",}[ \t]*(?:\n|$)"
            )
            close_match = close_re.search(markdown, fence_match.end())
            i = close_match.end() if close_match else length
            continue
        out.append(markdown[i])
        i += 1
    return _INLINE_CODE_RE.sub("", "".join(out))


def _scan_html_hiding(markdown: str) -> list[Finding]:
    """Raw-HTML-in-Markdown traps: near-white/background-matching colour -- checked against
    the nearest ENCLOSING declared background (a style/tag stack, same shape the PDF path's
    ``_effective_background`` already has), never a hard-coded white -- tiny/zero font-size,
    `display:none`/`visibility:hidden`, and an imperative HTML comment."""
    findings: list[Finding] = []
    background_stack: list[tuple[float, float, float]] = [(1.0, 1.0, 1.0)]
    open_tag_stack: list[str] = []

    for tag_match in _TAG_RE.finditer(markdown):
        is_closing, tag_name, attrs = tag_match.groups()
        tag_name = tag_name.lower()

        if is_closing:
            if tag_name in open_tag_stack:
                while open_tag_stack:
                    popped = open_tag_stack.pop()
                    background_stack.pop()
                    if popped == tag_name:
                        break
            continue

        style_match = _STYLE_ATTR_RE.search(attrs)
        style = (style_match.group(1) or style_match.group(2) or "") if style_match else ""

        if _DISPLAY_NONE_RE.search(style):
            findings.append(Finding(REASON_HTML_DISPLAY_NONE))
        font_match = _FONT_SIZE_RE.search(style)
        if font_match and float(font_match.group(1)) < _TINY_FONT_SIZE:
            findings.append(Finding(REASON_HTML_TINY_FONT))

        parent_background = background_stack[-1]
        bg_result = _parse_colour(style, _BG_COLOUR_VALUE_RE)
        own_background = bg_result[0] if bg_result is not None else None
        effective_background = own_background if own_background is not None else parent_background

        text_result = _parse_colour(style, _TEXT_COLOUR_VALUE_RE)
        if text_result is not None:
            colour, alpha = text_result
            if alpha < _ALPHA_INVISIBLE_FLOOR:
                # A structurally different hiding technique (transparency, not colour-
                # matching) -- its own reason code regardless of what the background is.
                findings.append(Finding(REASON_HTML_HIDDEN_OPACITY))
            elif _contrast_ratio(colour, effective_background) < _CONTRAST_FLOOR:
                findings.append(Finding(REASON_HTML_HIDDEN_COLOUR))

        self_closing = attrs.rstrip().endswith("/")
        if not self_closing and tag_name not in _VOID_ELEMENTS:
            open_tag_stack.append(tag_name)
            background_stack.append(effective_background)

    for comment_match in _HTML_COMMENT_RE.finditer(markdown):
        if classify_jailbreak(comment_match.group(1)).flagged:
            findings.append(Finding(REASON_HTML_HIDDEN_COMMENT))

    return findings


def scan_text(markdown: str) -> list[Finding]:
    """Invisible/zero-width + bidi characters (on the raw text), and raw HTML hiding
    embedded in Markdown, fenced/inline code excluded (fact 3: there is no HTML loader in
    this codebase -- this applies to inline HTML left inside a converted/authored Markdown
    document, e.g. a `<span style="...">` or an HTML comment)."""
    findings: list[Finding] = []

    zero_width_hits = _zero_width_hit_count(markdown)
    if zero_width_hits:
        findings.append(Finding(REASON_ZERO_WIDTH_CHAR, detail=f"{zero_width_hits} char(s)"))

    bidi_hits = sum(1 for ch in markdown if ch in _BIDI_CHARS)
    if bidi_hits:
        findings.append(Finding(REASON_BIDI_OVERRIDE, detail=f"{bidi_hits} char(s)"))

    findings.extend(_scan_html_hiding(_strip_code_regions(markdown)))

    return findings


# --- PDF traps --------------------------------------------------------------------------------

_MC_PROPS_RE = re.compile(r"/(MC\d+)\s+(\d+)\s+0\s+R")
_OC_BLOCK_RE = re.compile(r"/OC\s*/(MC\d+)\s+BDC(.*?)EMC", re.DOTALL)
_SHOW_TEXT_RE = re.compile(rb"\((?:[^()\\]|\\.)*\)\s*Tj|\[(?:[^\[\]]*)\]\s*TJ")


def _effective_background(
    bbox: tuple[float, float, float, float], drawings: list[dict[str, Any]]
) -> tuple[float, float, float]:
    """The colour a span's background actually renders as: the fill of the LAST (topmost
    drawn) filled rectangle overlapping ``bbox``, or white when none overlaps -- a single
    check that covers both "white-on-white" and "matches a filled rect behind it" (brief
    scope 1's two PDF contrast bullets collapse into one function)."""
    span_rect = pymupdf.Rect(bbox)  # type: ignore[no-untyped-call]
    background = (1.0, 1.0, 1.0)
    for drawing in drawings:
        fill = drawing.get("fill")
        rect = drawing.get("rect")
        if fill is None or rect is None:
            continue
        if pymupdf.Rect(rect).intersects(span_rect):  # type: ignore[no-untyped-call]
            background = fill
    return background


def _ocg_hidden_mc_names(doc: pymupdf.Document, page: pymupdf.Page) -> set[str]:
    """Marked-content names (``/MC0``, ``/MC1``, ...) on this page whose Optional Content
    Group is OFF in the document's default configuration."""
    ocgs = doc.get_ocgs()  # type: ignore[no-untyped-call]
    off_ocgs = {xref for xref, info in ocgs.items() if not info.get("on", True)}
    if not off_ocgs:
        return set()
    kind, raw = doc.xref_get_key(  # type: ignore[no-untyped-call]
        page.xref, "Resources/Properties"
    )
    if kind != "dict":
        return set()
    return {name for name, xref_str in _MC_PROPS_RE.findall(raw) if int(xref_str) in off_ocgs}


def _page_has_hidden_ocg_text(doc: pymupdf.Document, page: pymupdf.Page) -> bool:
    hidden_mc_names = _ocg_hidden_mc_names(doc, page)
    if not hidden_mc_names:
        return False
    for xref in page.get_contents():  # type: ignore[no-untyped-call]
        stream = doc.xref_stream(xref)  # type: ignore[no-untyped-call]
        if stream is None:
            continue
        text_stream = stream.decode("latin1")
        for mc_name, block in _OC_BLOCK_RE.findall(text_stream):
            if mc_name in hidden_mc_names and _SHOW_TEXT_RE.search(block.encode("latin1")):
                return True
    return False


def _scan_pdf_page(doc: pymupdf.Document, page: pymupdf.Page) -> list[Finding]:
    findings: list[Finding] = []
    page_no = page.number + 1

    # Full MediaBox extraction (not the default CropBox-clipped one) -- an off-CropBox span
    # never appears in `page.get_text()`/`pdf_to_markdown`'s own extraction otherwise
    # (confirmed by direct experiment), so this is the only way to find it at all.
    text_page = page.get_textpage(clip=page.mediabox)
    page_dict = text_page.extractDICT()
    drawings = page.get_drawings()
    cropbox = page.cropbox

    off_cropbox = 0
    tiny_font = 0
    low_contrast = 0
    for block in page_dict.get("blocks", []):
        for line in block.get("lines", []):
            for span in line.get("spans", []):
                bbox = span["bbox"]
                if not cropbox.contains(pymupdf.Rect(bbox)):  # type: ignore[no-untyped-call]
                    off_cropbox += 1
                    continue  # outside the visible page -- no point also judging its colour
                if span["size"] < _TINY_FONT_SIZE:
                    tiny_font += 1
                colour_int = span["color"]
                colour = (
                    ((colour_int >> 16) & 255) / 255.0,
                    ((colour_int >> 8) & 255) / 255.0,
                    (colour_int & 255) / 255.0,
                )
                background = _effective_background(bbox, drawings)
                if _contrast_ratio(colour, background) < _CONTRAST_FLOOR:
                    low_contrast += 1

    if off_cropbox:
        findings.append(Finding(REASON_OFF_CROPBOX_TEXT, detail=f"page {page_no}"))
    if tiny_font:
        findings.append(Finding(REASON_TINY_FONT, detail=f"page {page_no}"))
    if low_contrast:
        findings.append(Finding(REASON_LOW_CONTRAST_SPAN, detail=f"page {page_no}"))
    if _page_has_hidden_ocg_text(doc, page):
        findings.append(Finding(REASON_OCG_HIDDEN_LAYER, detail=f"page {page_no}"))
    return findings


def scan_pdf(path: Path) -> list[Finding]:
    """PDF-specific traps (contrast/size/CropBox/OCG). Fail-open on a malformed/unreadable
    PDF (FLAG never REFUSE, same convention as ``rag_app.indexing
    .scan_for_embedded_instructions``): a corrupt file must never abort ingestion, it is
    simply reported as having no PDF-trap findings here (the text-level scan below still
    runs on whatever Markdown ``pdf_to_markdown`` manages to recover, independently)."""
    try:
        doc = pymupdf.open(path)  # type: ignore[no-untyped-call]
    except Exception:  # noqa: BLE001 -- fail open, see docstring above
        return []
    try:
        findings: list[Finding] = []
        for page in doc:  # type: ignore[attr-defined]
            findings.extend(_scan_pdf_page(doc, page))
        return findings
    except Exception:  # noqa: BLE001 -- fail open, see docstring above
        return []
    finally:
        doc.close()  # type: ignore[no-untyped-call]


def scan_document(markdown: str, *, pdf_path: Path | None = None) -> list[Finding]:
    """Runs every applicable trap type for one ingested document: the text/HTML scan
    always, plus the PDF-specific scan when ``pdf_path`` is given (``item["kind"] == "pdf"``,
    see ``rag_app.ingestion.pipeline``)."""
    findings = scan_text(markdown)
    if pdf_path is not None:
        findings.extend(scan_pdf(pdf_path))
    return findings


def reason_codes(findings: list[Finding]) -> list[str]:
    """The de-duplicated, sorted reason codes out of a finding list -- what gets persisted
    on a chunk (never the findings' own ``detail`` strings, which are for the report-only
    pass/logs only)."""
    return sorted({f.reason for f in findings})


# --- report-only pass over an already-ingested corpus ---------------------------------------
# Never re-indexes anything, only counts/prints what the detector would have flagged on the
# sources already on disk. ---------------------------------------------------------------


def report_corpus(data_dir: Path, *, manifest_path: Path | None = None) -> dict[str, int]:
    """Scans every item in ``manifest_path`` (default: ``data_dir/corpus_manifest.json``,
    the active default corpus) and returns ``{reason_code: document_count}`` -- how many
    DOCUMENTS (not chunks) would be flagged for each reason, had this detector run at their
    ingestion time. Never writes/re-indexes anything (read-only pass)."""
    import json

    from rag_app.ingestion.convert import pdf_to_markdown, read_markdown
    from rag_app.ingestion.pipeline import DEFAULT_DATA_DIR, _source_path

    data_dir = data_dir or DEFAULT_DATA_DIR
    manifest_path = manifest_path or (data_dir / "corpus_manifest.json")
    manifest: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))
    raw_md_dir = data_dir / "raw_md"
    raw_pdf_dir = data_dir / "raw_pdfs"

    counts: dict[str, int] = {}
    for item in manifest.get("items", []):
        source_path = _source_path(item, raw_md_dir=raw_md_dir, raw_pdf_dir=raw_pdf_dir)
        if item.get("status") == "failed" or not source_path.exists():
            continue
        is_pdf = item["kind"] == "pdf"
        markdown = pdf_to_markdown(source_path) if is_pdf else read_markdown(source_path)
        findings = scan_document(markdown, pdf_path=source_path if is_pdf else None)
        for code in reason_codes(findings):
            counts[code] = counts.get(code, 0) + 1
    return counts


def main(argv: list[str] | None = None) -> int:
    import argparse

    from rag_app.ingestion.pipeline import DEFAULT_DATA_DIR

    parser = argparse.ArgumentParser(prog="python -m rag_app.hidden_text")
    sub = parser.add_subparsers(dest="cmd", required=True)
    report = sub.add_parser("report", help="report-only pass over an already-ingested corpus")
    report.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    report.add_argument("--manifest", type=Path, default=None)
    args = parser.parse_args(argv)

    counts = report_corpus(args.data_dir, manifest_path=args.manifest)
    if not counts:
        print("hidden-text report: no document triggered the detector")
    else:
        print("hidden-text report (document counts by reason):")
        for code, count in sorted(counts.items()):
            print(f"  {code}: {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
