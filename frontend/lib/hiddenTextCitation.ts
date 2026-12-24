// DEC-212 P39 (backend ``rag_app.hidden_text``) / DEC-211 frame 7 ("hidden text detected" mark
// on a citation + its admin log). Pure helpers so `node --test lib/*.test.ts` (this repo's
// ONLY unit-test convention; no component-rendering harness exists here, see
// components/admin/AuditPanel.tsx's own comment) can exercise the actual logic, not just read
// it off the chat page's Citations component.

import type { Citation } from "./api.ts";

// Human-readable text for each backend reason code (`rag_app.hidden_text.REASON_CODES`) --
// an unmapped code still renders (falls back to the raw code) rather than hiding the whole
// mark, so a future reason code never silently disappears from the UI.
const REASON_LABELS: Record<string, string> = {
  zero_width_char: "an invisible zero-width character",
  bidi_override: "a bidirectional-text override/isolate character",
  html_hidden_colour: "text coloured to match its own background",
  html_tiny_font: "text shrunk to an unreadable size",
  html_display_none: "text hidden from normal display",
  html_hidden_comment: "an HTML comment reading as an instruction",
  low_contrast_span: "text with too little contrast against its background",
  tiny_font: "text in an unreadably small font",
  off_cropbox_text: "text placed outside the visible page area",
  ocg_hidden_layer: "text in a layer turned off by default",
};

export function hiddenTextReasonLabel(reasonCode: string): string {
  return REASON_LABELS[reasonCode] ?? reasonCode;
}

/** The expanded tooltip's body text (frame 7: "Hidden text detected in this source. The
 * document contained text the detector could not find a legitimate reason to hide ..."). */
export function hiddenTextTooltip(reasons: readonly string[]): string {
  const described = reasons.length > 0 ? reasons.map(hiddenTextReasonLabel).join("; ") : null;
  const cause = described ? ` (${described})` : "";
  return (
    `The document contained text the detector could not find a legitimate reason to hide` +
    `${cause}. It was excluded from the answer and treated as untrusted, same as any other` +
    ` unverified input.`
  );
}

/** Whether a citation is flagged at all (older stored turns have neither key -- see
 * `Citation`'s own comment in api.ts). */
export function isFlaggedCitation(citation: Pick<Citation, "hidden_text">): boolean {
  return citation.hidden_text === true;
}
