import assert from "node:assert/strict";
import { test } from "node:test";

import { actorCellText, auditNavTag, shouldAutoLoadAudit } from "./adminAudit.ts";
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

test("actorCellText: no user_id at all (lockout/csp_report, by design) shows 'system'", () => {
  assert.equal(actorCellText(null, null), "system");
  // Even a stray actor_role (should never happen -- no user_id means no join target) still
  // reads "system": the ABSENCE of an actor, not the role, is what this branch is about.
  assert.equal(actorCellText(null, "admin"), "system");
});

test("actorCellText: a real user_id with a resolved role shows that role", () => {
  assert.equal(actorCellText("11111111-1111-1111-1111-111111111111", "admin"), "admin");
  assert.equal(actorCellText("11111111-1111-1111-1111-111111111111", "user"), "user");
});

test("actorCellText: a user_id whose account no longer resolves a role shows 'unknown', never a crash", () => {
  assert.equal(actorCellText("11111111-1111-1111-1111-111111111111", null), "unknown");
});

test("auditNavTag: 'n/a' before the lazily-fetched section has ever loaded (never a fabricated 0)", () => {
  assert.equal(auditNavTag(null), "n/a");
});

test("auditNavTag: the real count once loaded, including a genuine zero", () => {
  assert.equal(auditNavTag([]), "0 recent");
  assert.equal(auditNavTag([event({ id: "a" }), event({ id: "b" })]), "2 recent");
});

test("shouldAutoLoadAudit: fires the very first time the Audit tab is opened", () => {
  assert.equal(shouldAutoLoadAudit("audit", null, false, null), true);
});

test("shouldAutoLoadAudit: FE-M3 regression -- a failed fetch must NOT be retried automatically", () => {
  // Before the fix this was the exact state that re-triggered the effect on every
  // auditLoading true->false flip: events stays null forever on a persistent 4xx, and
  // nothing else in the old condition ever became false.
  assert.equal(shouldAutoLoadAudit("audit", null, false, "Something went wrong."), false);
});

test("shouldAutoLoadAudit: never fires while a request is already in flight", () => {
  assert.equal(shouldAutoLoadAudit("audit", null, true, null), false);
});

test("shouldAutoLoadAudit: never fires once events have already loaded", () => {
  assert.equal(shouldAutoLoadAudit("audit", [], false, null), false);
});

test("shouldAutoLoadAudit: never fires outside the audit section", () => {
  assert.equal(shouldAutoLoadAudit("triage", null, false, null), false);
});
