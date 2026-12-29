import assert from "node:assert/strict";
import { test } from "node:test";

import type { AuditEventOut } from "./api.ts";
import {
  enforcedLabel,
  enforcedTone,
  expiryInputToIso,
  isoToExpiryInput,
  isSwitchAuditEvent,
  kindsForCategory,
  parseGroupsInput,
  rolloutSwitchId,
  switchAuditTrail,
  switchModeTone,
  SWITCH_CATALOGUE,
} from "./adminSwitches.ts";

test("every catalogue entry's buildId starts with its own category, exactly like the backend's own validation", () => {
  for (const entry of SWITCH_CATALOGUE) {
    const id = entry.buildId(entry.needsId ? "some-id" : undefined);
    assert.ok(
      id.startsWith(`${entry.category}:`),
      `${entry.category}/${entry.kind} built "${id}", which does not start with "${entry.category}:"`,
    );
  }
});

test("kindsForCategory only returns that category's own catalogue entries", () => {
  const chatKinds = kindsForCategory("chat");
  assert.deepEqual(
    chatKinds.map((k) => k.kind),
    ["pause_all", "pause_user"],
  );
  assert.ok(chatKinds.every((k) => k.category === "chat"));
});

test("the per-id builders interpolate the given id (chat_pause_user_id/accounts_suspend_user_id/agent_tools_tool_id/models_retire_id parity)", () => {
  const byKind = Object.fromEntries(SWITCH_CATALOGUE.map((k) => [`${k.category}:${k.kind}`, k]));
  assert.equal(byKind["chat:pause_user"].buildId("user-1"), "chat:pause_user:user-1");
  assert.equal(byKind["accounts:suspend_user"].buildId("user-2"), "accounts:suspend_user:user-2");
  assert.equal(byKind["agent_tools:tool"].buildId("tool-a"), "agent_tools:tool:tool-a");
  assert.equal(byKind["models:retire"].buildId("model-x"), "models:retire:model-x");
});

test("switchModeTone: 'on' (engaged) is crit, every other mode is ok", () => {
  assert.equal(switchModeTone("on"), "crit");
  assert.equal(switchModeTone("off"), "ok");
});

test("enforcedTone/enforcedLabel read the backend's own honest signal, never invert it", () => {
  assert.equal(enforcedTone(true), "ok");
  assert.equal(enforcedTone(false), "off");
  assert.equal(enforcedLabel(true, "chat"), "Enforced");
  assert.equal(enforcedLabel(false, "agent_tools"), "Not yet enforced");
});

test("enforcedLabel: a rollout row's own enforced=false means 'ignored', never 'not yet enforced'", () => {
  assert.equal(enforcedLabel(false, "rollout"), "Ignored — security control");
  assert.equal(enforcedLabel(true, "rollout"), "Enforced");
});

test("expiryInputToIso: blank is no expiry, a real local value becomes a real ISO instant", () => {
  assert.equal(expiryInputToIso(""), null);
  const iso = expiryInputToIso("2027-01-15T10:30");
  assert.ok(iso !== null);
  assert.ok(!Number.isNaN(new Date(iso as string).getTime()));
});

test("expiryInputToIso: an unparsable string is treated as no expiry, never throws", () => {
  assert.equal(expiryInputToIso("not-a-date"), null);
});

test("isoToExpiryInput: null/undefined/empty all round-trip to the blank picker value", () => {
  assert.equal(isoToExpiryInput(null), "");
  assert.equal(isoToExpiryInput(undefined), "");
});

test("expiryInputToIso/isoToExpiryInput round-trip a real local value (minute precision)", () => {
  const original = "2027-06-01T08:05";
  const iso = expiryInputToIso(original) as string;
  const back = isoToExpiryInput(iso);
  assert.equal(back, original);
});

test("rolloutSwitchId matches the backend's own rollout_id() builder", () => {
  assert.equal(rolloutSwitchId("rag-rerank"), "rollout:rag-rerank");
});

test("parseGroupsInput trims, drops empties, keeps order", () => {
  assert.deepEqual(parseGroupsInput(" beta , , early-access ,beta"), [
    "beta",
    "early-access",
    "beta",
  ]);
  assert.deepEqual(parseGroupsInput(""), []);
});

function fakeEvent(overrides: Partial<AuditEventOut>): AuditEventOut {
  return {
    id: "evt-1",
    event_type: "admin_action",
    user_id: "admin-1",
    actor_role: "admin",
    target: null,
    result: "ok",
    ip_hmac: null,
    created_at: "2027-01-01T00:00:00Z",
    ...overrides,
  };
}

test("isSwitchAuditEvent: only switch_set/switch_clear targets match, a null target does not", () => {
  assert.equal(isSwitchAuditEvent(fakeEvent({ target: "switch_set:chat:pause_all" })), true);
  assert.equal(isSwitchAuditEvent(fakeEvent({ target: "switch_clear:email:pause_sends" })), true);
  assert.equal(isSwitchAuditEvent(fakeEvent({ target: null })), false);
  // A DIFFERENT admin action (e.g. erasure) must never be mistaken for a switch change.
  assert.equal(isSwitchAuditEvent(fakeEvent({ target: "purge_now:req-1" })), false);
});

test("switchAuditTrail filters a mixed event list down to switch-only rows, preserving order", () => {
  const events = [
    fakeEvent({ id: "1", target: "switch_set:chat:pause_all" }),
    fakeEvent({ id: "2", target: "purge_now:req-1" }),
    fakeEvent({ id: "3", target: "switch_clear:chat:pause_all" }),
  ];
  assert.deepEqual(
    switchAuditTrail(events).map((e) => e.id),
    ["1", "3"],
  );
});
