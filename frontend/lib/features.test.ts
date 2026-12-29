// T15.10.6 (DEC-076): pure unit coverage for `isFeatureVisible` -- the network half
// (`meFeatures()`, a thin `request()` wrapper) is exercised end-to-end by
// `frontend/e2e/dormant.spec.ts`, same split as every other `lib/api.ts` call (this repo's
// `lib/*.test.ts` files never mock `fetch`).

import assert from "node:assert/strict";
import { test } from "node:test";

import { isFeatureVisible, type MeFeature } from "./features.ts";

// The ids used to pick these fixtures (`identity-mfa`/`abuse-rate-limiting` were used here
// previously) are never a real rollout target -- `rag-sse-token-usage`/`rag-rerank`/
// `rag-chitchat` only exercise `isFeatureVisible`'s own data shape here, never backend
// enforcement (see `backend/tests/test_rollout_never_switchable.py` for the real, pinned
// contract).
const LAUNCHED_ON: MeFeature = {
  id: "rag-sse-token-usage",
  name: "Streaming",
  rollout: "on",
  enabled_for_me: true,
};
const LAUNCHED_OFF: MeFeature = {
  id: "rag-rerank",
  name: "Rerank",
  rollout: "off",
  enabled_for_me: false,
};
const LAUNCHED_PCT: MeFeature = {
  id: "rag-chitchat",
  name: "Chit-chat",
  rollout: "percentage",
  // "percentage"/"groups" is resolved SERVER-SIDE, per caller -- this fixture is
  // the response a caller NOT in the admitted bucket would actually get.
  enabled_for_me: false,
};

test("isFeatureVisible: true for a listed feature enabled for this caller", () => {
  assert.equal(isFeatureVisible([LAUNCHED_ON], "rag-sse-token-usage"), true);
});

test("isFeatureVisible: false for a listed feature not enabled for this caller", () => {
  assert.equal(isFeatureVisible([LAUNCHED_OFF], "rag-rerank"), false);
});

test("isFeatureVisible: reads enabled_for_me directly for 'percentage'/'groups' rows (server-side per-user gate)", () => {
  assert.equal(isFeatureVisible([LAUNCHED_PCT], "rag-chitchat"), false);
  const admitted: MeFeature = { ...LAUNCHED_PCT, enabled_for_me: true };
  assert.equal(isFeatureVisible([admitted], "rag-chitchat"), true);
});

test("isFeatureVisible: false for an id never listed at all (dormant/retired/unknown)", () => {
  assert.equal(isFeatureVisible([LAUNCHED_ON], "rag-answer-cache"), false);
  assert.equal(isFeatureVisible([], "anything"), false);
});
