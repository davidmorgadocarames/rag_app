import assert from "node:assert/strict";
import { test } from "node:test";

import {
  formatInviteDepartment,
  formatInviteExpiresAt,
  inviteIsRevocable,
  inviteStatusLabel,
  inviteStatusTone,
  ONE_TIME_LINK_NOTE,
} from "./adminAccounts.ts";

test("each invite status maps to its own StatusBadge tone", () => {
  assert.equal(inviteStatusTone("pending"), "ok");
  assert.equal(inviteStatusTone("redeemed"), "off");
  assert.equal(inviteStatusTone("revoked"), "crit");
  assert.equal(inviteStatusTone("expired"), "warn");
});

test("the label is just the capitalised status", () => {
  assert.equal(inviteStatusLabel("pending"), "Pending");
  assert.equal(inviteStatusLabel("redeemed"), "Redeemed");
  assert.equal(inviteStatusLabel("revoked"), "Revoked");
  assert.equal(inviteStatusLabel("expired"), "Expired");
});

test("only a pending invite can still be revoked", () => {
  assert.equal(inviteIsRevocable("pending"), true);
  assert.equal(inviteIsRevocable("redeemed"), false);
  assert.equal(inviteIsRevocable("revoked"), false);
  assert.equal(inviteIsRevocable("expired"), false);
});

test("expires_at reuses the dashboard's own 'day Mon HH:mm' UTC format", () => {
  assert.equal(formatInviteExpiresAt("2026-12-05T10:00:00Z"), "5 Dec 10:00");
});

test("the department column shows the name, or an em dash when there is none", () => {
  assert.equal(formatInviteDepartment("Engineering"), "Engineering");
  assert.equal(formatInviteDepartment(null), "—");
});

// T15.9.5 changes-since-plan item (b): the exact wording the panel shows next to the
// one-time link -- pinned here so a future edit cannot accidentally soften or drop the
// "you will not see it again" warning without this test noticing.
test("the one-time-link note says it is shown once and will not be shown again", () => {
  assert.match(ONE_TIME_LINK_NOTE, /once/i);
  assert.match(ONE_TIME_LINK_NOTE, /not be able to see this link again/i);
});
