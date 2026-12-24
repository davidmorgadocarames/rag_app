import assert from "node:assert/strict";
import { test } from "node:test";

import { hiddenTextAuditTrail, hiddenTextReasonsLabel, isHiddenTextAuditEvent } from "./adminHiddenText.ts";
import type { AuditEventOut } from "./api.ts";

function event(partial: Partial<AuditEventOut> & { id: string }): AuditEventOut {
  return {
    event_type: "login_success",
    user_id: null,
    actor_role: null,
    target: null,
    result: "success",
    ip_hmac: null,
    created_at: "2026-11-30T03:00:00Z",
    ...partial,
  };
}

test("isHiddenTextAuditEvent: only the hidden_text_detected event type matches", () => {
  assert.equal(isHiddenTextAuditEvent(event({ id: "a", event_type: "hidden_text_detected" })), true);
  assert.equal(isHiddenTextAuditEvent(event({ id: "b", event_type: "login_success" })), false);
  assert.equal(isHiddenTextAuditEvent(event({ id: "c", event_type: "csp_report" })), false);
});

test("hiddenTextAuditTrail: filters the generic audit list down to hidden-text rows only", () => {
  const events = [
    event({ id: "a", event_type: "hidden_text_detected" }),
    event({ id: "b", event_type: "login_success" }),
    event({ id: "c", event_type: "hidden_text_detected" }),
  ];
  const trail = hiddenTextAuditTrail(events);
  assert.deepEqual(
    trail.map((e) => e.id),
    ["a", "c"],
  );
});

test("hiddenTextReasonsLabel: humanises every comma-joined reason code", () => {
  assert.equal(
    hiddenTextReasonsLabel("low_contrast_span,tiny_font"),
    "text with too little contrast against its background; text in an unreadably small font",
  );
});

test("hiddenTextReasonsLabel: 'n/a' and empty both render as 'n/a'", () => {
  assert.equal(hiddenTextReasonsLabel("n/a"), "n/a");
  assert.equal(hiddenTextReasonsLabel(""), "n/a");
});
