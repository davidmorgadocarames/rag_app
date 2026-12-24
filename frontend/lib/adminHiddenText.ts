// DEC-212 P39 (backend ``rag_app.hidden_text``) / DEC-211 frame 7 ("Admin -- hidden-text
// events"). Same C5 extraction pattern as adminSwitches.ts/adminAccounts.ts/adminAudit.ts
// etc.: pure helpers over the SAME already-fetched `/admin/audit/events` list the generic
// Audit section uses -- never a new backend call, never a new endpoint.

import type { AuditEventOut } from "./api.ts";
import { hiddenTextReasonLabel } from "./hiddenTextCitation.ts";

const HIDDEN_TEXT_EVENT_TYPE = "hidden_text_detected";

/** `event_type` alone identifies a hidden-text incident row (unlike the switches filter,
 * which needs a `target` prefix match -- this event type is unique to this control, see
 * `rag_app.audit.EVENT_HIDDEN_TEXT_DETECTED`'s own docstring). */
export function isHiddenTextAuditEvent(event: AuditEventOut): boolean {
  return event.event_type === HIDDEN_TEXT_EVENT_TYPE;
}

export function hiddenTextAuditTrail(events: readonly AuditEventOut[]): AuditEventOut[] {
  return events.filter(isHiddenTextAuditEvent);
}

/** `result` is a comma-joined list of opaque reason codes (never raw flagged text, see
 * `rag_app.audit.record_event`'s own "no PII" discipline) -- humanised for the admin row,
 * same mapping the chat citation mark's own tooltip uses. */
export function hiddenTextReasonsLabel(result: string): string {
  if (!result || result === "n/a") return "n/a";
  return result
    .split(",")
    .map((code) => hiddenTextReasonLabel(code.trim()))
    .join("; ");
}
