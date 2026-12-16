// Unit tests for lib/adminRequests.ts (T15.15.2, block 15-reqpanel-fe): query building, tone
// mapping and the SSE reconnect backoff schedule. No DOM/EventSource here (same reasoning as
// lib/adminStream.ts's own header comment): the actual `EventSource` wiring lives in
// RequestsPanel.tsx, covered by frontend/e2e/requests-panel.spec.ts instead.

import assert from "node:assert/strict";
import { test } from "node:test";

import {
  filtersToQuery,
  reconnectDelayMs,
  RECONNECT_BACKOFF_MS,
  resultTone,
} from "./adminRequests.ts";

test("filtersToQuery omits every absent/falsy filter", () => {
  assert.equal(filtersToQuery({}), "");
  assert.equal(filtersToQuery({ suspicious_only: false }), "");
  assert.equal(filtersToQuery({ kind: "" }), "");
});

test("filtersToQuery encodes every set filter", () => {
  const qs = filtersToQuery({
    kind: "login",
    result: "locked",
    user_id: "11111111-1111-1111-1111-111111111111",
    suspicious_only: true,
    since: "2026-12-01T00:00:00.000Z",
    until: "2026-12-02T00:00:00.000Z",
    limit: 25,
    offset: 50,
  });
  const params = new URLSearchParams(qs.slice(1));
  assert.equal(params.get("kind"), "login");
  assert.equal(params.get("result"), "locked");
  assert.equal(params.get("user_id"), "11111111-1111-1111-1111-111111111111");
  assert.equal(params.get("suspicious_only"), "true");
  assert.equal(params.get("since"), "2026-12-01T00:00:00.000Z");
  assert.equal(params.get("until"), "2026-12-02T00:00:00.000Z");
  assert.equal(params.get("limit"), "25");
  assert.equal(params.get("offset"), "50");
});

test("resultTone always reads crit for a flagged row, whatever its result text", () => {
  assert.equal(resultTone("success", "repeated_failures"), "crit");
  assert.equal(resultTone("invalid_credentials", "ip_spray_blocked"), "crit");
});

test("resultTone reads ok only for a clean success/ok, warn for everything else", () => {
  assert.equal(resultTone("success", null), "ok");
  assert.equal(resultTone("ok", null), "ok");
  assert.equal(resultTone("invalid_credentials", null), "warn");
  assert.equal(resultTone("locked", null), "warn");
  assert.equal(resultTone("interrupted", null), "warn");
});

test("reconnectDelayMs increases with each attempt, then holds at the last step", () => {
  assert.equal(reconnectDelayMs(0), RECONNECT_BACKOFF_MS[0]);
  assert.equal(reconnectDelayMs(1), RECONNECT_BACKOFF_MS[1]);
  const last = RECONNECT_BACKOFF_MS.length - 1;
  assert.equal(reconnectDelayMs(last), RECONNECT_BACKOFF_MS[last]);
  assert.equal(reconnectDelayMs(last + 10), RECONNECT_BACKOFF_MS[last]);
  for (let i = 0; i + 1 < RECONNECT_BACKOFF_MS.length; i++) {
    assert.ok(RECONNECT_BACKOFF_MS[i] < RECONNECT_BACKOFF_MS[i + 1], "schedule must increase");
  }
});

test("reconnectDelayMs never indexes negative on a negative attempt", () => {
  assert.equal(reconnectDelayMs(-1), RECONNECT_BACKOFF_MS[0]);
});
