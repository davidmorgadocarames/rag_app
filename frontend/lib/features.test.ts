// T15.10.6 (DEC-076): pure unit coverage for `isFeatureVisible` -- the network half
// (`meFeatures()`, a thin `request()` wrapper) is exercised end-to-end by
// `frontend/e2e/dormant.spec.ts`, same split as every other `lib/api.ts` call (this repo's
// `lib/*.test.ts` files never mock `fetch`).

import assert from "node:assert/strict";
import { test } from "node:test";

import { isFeatureVisible, type MeFeature } from "./features.ts";

const LAUNCHED_ON: MeFeature = { id: "identity-mfa", name: "MFA", rollout: "on" };
const LAUNCHED_OFF: MeFeature = { id: "abuse-rate-limiting", name: "Rate limiting", rollout: "off" };
const LAUNCHED_PCT: MeFeature = { id: "rag-chitchat", name: "Chit-chat", rollout: "percentage" };

test("isFeatureVisible: true for a listed feature with rollout 'on'", () => {
  assert.equal(isFeatureVisible([LAUNCHED_ON], "identity-mfa"), true);
});

test("isFeatureVisible: false for a listed feature with rollout 'off'", () => {
  assert.equal(isFeatureVisible([LAUNCHED_OFF], "abuse-rate-limiting"), false);
});

test("isFeatureVisible: true for 'percentage'/'groups' (server-side per-user gate, not here)", () => {
  assert.equal(isFeatureVisible([LAUNCHED_PCT], "rag-chitchat"), true);
});

test("isFeatureVisible: false for an id never listed at all (dormant/retired/unknown)", () => {
  assert.equal(isFeatureVisible([LAUNCHED_ON], "rag-answer-cache"), false);
  assert.equal(isFeatureVisible([], "anything"), false);
});
