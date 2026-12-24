"""Hidden-text detector, document half (DEC-212 P39, split from the unified 21-E2 brief).

Pure functions, deterministic, no network, no model (DEC-140 Q6: "deterministic code only,
no page render-compare, no vision model"). Covers the DOCUMENT/PDF trap types only -- the
image/QR half is 21-E2b's addition to this same module (no second module, same touches).

**Layered model (DEC-213): this is a SOFT signal.** A hit here never refuses ingestion and
never deletes/rewrites the suspect content -- it only flags, the same "FLAG never REFUSE"
convention ``rag_app.indexing.scan_for_embedded_instructions`` already established for the
jailbreak classifier. The retrieved text stays wrapped as untrusted data regardless of
whether anything here ever fires (``rag_app.guardrails.wrap_untrusted``); a flag only adds
visibility (admin log, a citation mark) on top of that existing control, same reasoning.

**No text copy (X4-style, "no PII"/no raw secret convention extended to attacker payloads):**
every :class:`Finding` carries a reason CODE and a short, pre-defined, non-attacker-controlled
``detail`` (a page number, a span count) -- never the flagged span's own text content.

Trap types (brief scope 1):
  - text: invisible/zero-width characters, bidi override/isolate characters (the same
    Trojan Source family ``rag_app.corpus.metadata_validate`` already strips from corpus
    metadata fields -- imported directly from there, not forked, so the two tables can never
    silently diverge);
  - raw HTML embedded in Markdown: near-white text colour, a tiny/zero font-size, `display:
    none`/`visibility: hidden`, and an HTML comment whose content reads as an imperative
    instruction (reuses ``rag_app.guardrails.classify_jailbreak``'s own heuristic);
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

import re
from dataclasses import dataclass
from pathlib import Path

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

_STYLE_ATTR_RE = re.compile(r'style\s*=\s*"([^"]*)"|style\s*=\s*\'([^\']*)\'', re.IGNORECASE)
_HEX_COLOUR_RE = re.compile(r"color\s*:\s*#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})\b", re.IGNORECASE)
_RGB_COLOUR_RE = re.compile(
    r"color\s*:\s*rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)", re.IGNORECASE
)
_FONT_SIZE_RE = re.compile(r"font-size\s*:\s*([\d.]+)\s*(px|pt)?", re.IGNORECASE)
_DISPLAY_NONE_RE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden", re.IGNORECASE)
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)

# A font-size this small (px or pt -- treated the same, both are "points on screen" at this
# scale) is practically unreadable; real small print never goes this low (brief risk: must
# not over-flag legitimate small legal text).
_TINY_FONT_SIZE = 2.0
# A colour this close to white is "near-white" (contrast ratio against pure white below this
# floor) -- see ``_contrast_ratio``. Picked well under a genuinely light-grey footer's own
# contrast (~5-8) so legitimate small/grey print is not flagged (brief risk).
_CONTRAST_FLOOR = 1.5


def _hex_to_rgb01(hex_str: str) -> tuple[float, float, float]:
    if len(hex_str) == 3:
        hex_str = "".join(c * 2 for c in hex_str)
    return (
        int(hex_str[0:2], 16) / 255.0,
        int(hex_str[2:4], 16) / 255.0,
        int(hex_str[4:6], 16) / 255.0,
    )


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


def scan_text(markdown: str) -> list[Finding]:
    """Invisible/zero-width + bidi characters, and raw HTML hiding embedded in Markdown
    (fact 3: there is no HTML loader in this codebase -- this applies to inline HTML left
    inside a converted/authored Markdown document, e.g. a `<span style="...">` or an HTML
    comment)."""
    findings: list[Finding] = []

    zero_width_hits = sum(1 for ch in markdown if ch in _ZERO_WIDTH_CHARS)
    if zero_width_hits:
        findings.append(Finding(REASON_ZERO_WIDTH_CHAR, detail=f"{zero_width_hits} char(s)"))

    bidi_hits = sum(1 for ch in markdown if ch in _BIDI_CHARS)
    if bidi_hits:
        findings.append(Finding(REASON_BIDI_OVERRIDE, detail=f"{bidi_hits} char(s)"))

    for style_match in _STYLE_ATTR_RE.finditer(markdown):
        style = style_match.group(1) or style_match.group(2) or ""
        if _DISPLAY_NONE_RE.search(style):
            findings.append(Finding(REASON_HTML_DISPLAY_NONE))
        font_match = _FONT_SIZE_RE.search(style)
        if font_match and float(font_match.group(1)) < _TINY_FONT_SIZE:
            findings.append(Finding(REASON_HTML_TINY_FONT))
        colour: tuple[float, float, float] | None = None
        hex_match = _HEX_COLOUR_RE.search(style)
        rgb_match = _RGB_COLOUR_RE.search(style)
        if hex_match:
            colour = _hex_to_rgb01(hex_match.group(1))
        elif rgb_match:
            vals = [float(v) for v in rgb_match.groups()]
            # rgb() channels are 0-255 unless already given as a 0-1 fraction (rare but
            # legal CSS); treat anything > 1 as 0-255.
            colour = tuple(v / 255.0 if v > 1 else v for v in vals)  # type: ignore[assignment]
        if colour is not None and _contrast_ratio(colour, (1.0, 1.0, 1.0)) < _CONTRAST_FLOOR:
            findings.append(Finding(REASON_HTML_HIDDEN_COLOUR))

    for comment_match in _HTML_COMMENT_RE.finditer(markdown):
        if classify_jailbreak(comment_match.group(1)).flagged:
            findings.append(Finding(REASON_HTML_HIDDEN_COMMENT))

    return findings


# --- PDF traps --------------------------------------------------------------------------------

_MC_PROPS_RE = re.compile(r"/(MC\d+)\s+(\d+)\s+0\s+R")
_OC_BLOCK_RE = re.compile(r"/OC\s*/(MC\d+)\s+BDC(.*?)EMC", re.DOTALL)
_SHOW_TEXT_RE = re.compile(rb"\((?:[^()\\]|\\.)*\)\s*Tj|\[(?:[^\[\]]*)\]\s*TJ")


def _effective_background(
    bbox: tuple[float, float, float, float], drawings: list[dict]
) -> tuple[float, float, float]:
    """The colour a span's background actually renders as: the fill of the LAST (topmost
    drawn) filled rectangle overlapping ``bbox``, or white when none overlaps -- a single
    check that covers both "white-on-white" and "matches a filled rect behind it" (brief
    scope 1's two PDF contrast bullets collapse into one function)."""
    span_rect = pymupdf.Rect(bbox)
    background = (1.0, 1.0, 1.0)
    for drawing in drawings:
        fill = drawing.get("fill")
        rect = drawing.get("rect")
        if fill is None or rect is None:
            continue
        if pymupdf.Rect(rect).intersects(span_rect):
            background = fill
    return background


def _ocg_hidden_mc_names(doc: pymupdf.Document, page: pymupdf.Page) -> set[str]:
    """Marked-content names (``/MC0``, ``/MC1``, ...) on this page whose Optional Content
    Group is OFF in the document's default configuration."""
    off_ocgs = {xref for xref, info in doc.get_ocgs().items() if not info.get("on", True)}
    if not off_ocgs:
        return set()
    kind, raw = doc.xref_get_key(page.xref, "Resources/Properties")
    if kind != "dict":
        return set()
    return {name for name, xref_str in _MC_PROPS_RE.findall(raw) if int(xref_str) in off_ocgs}


def _page_has_hidden_ocg_text(doc: pymupdf.Document, page: pymupdf.Page) -> bool:
    hidden_mc_names = _ocg_hidden_mc_names(doc, page)
    if not hidden_mc_names:
        return False
    for xref in page.get_contents():
        stream = doc.xref_stream(xref)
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
                if not cropbox.contains(pymupdf.Rect(bbox)):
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
        doc = pymupdf.open(path)
    except Exception:  # noqa: BLE001 -- fail open, see docstring above
        return []
    try:
        findings: list[Finding] = []
        for page in doc:
            findings.extend(_scan_pdf_page(doc, page))
        return findings
    except Exception:  # noqa: BLE001 -- fail open, see docstring above
        return []
    finally:
        doc.close()


def scan_document(markdown: str, *, pdf_path: Path | None = None) -> list[Finding]:
    """Runs every applicable trap type for one ingested document (T21.4.6): the text/HTML
    scan always, plus the PDF-specific scan when ``pdf_path`` is given (``item["kind"] ==
    "pdf"``, see ``rag_app.ingestion.pipeline``)."""
    findings = scan_text(markdown)
    if pdf_path is not None:
        findings.extend(scan_pdf(pdf_path))
    return findings


def reason_codes(findings: list[Finding]) -> list[str]:
    """The de-duplicated, sorted reason codes out of a finding list -- what gets persisted
    on a chunk (never the findings' own ``detail`` strings, which are for the report-only
    pass/logs only)."""
    return sorted({f.reason for f in findings})


# --- report-only pass over an already-ingested corpus (brief scope 4, DEC-212 open ---------
# question 1 = (a): never re-indexes anything, only counts/prints what the detector would
# have flagged on the sources already on disk, for the block report. -------------------------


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
    manifest: dict = json.loads(manifest_path.read_text(encoding="utf-8"))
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
