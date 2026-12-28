import assert from "node:assert/strict";
import { test } from "node:test";

import { resolveFeatureGateState } from "./featureGate.ts";
import type { MeFeature, MeFeaturesResponse } from "./features.ts";

function response(features: readonly MeFeature[]): MeFeaturesResponse {
  return { features: [...features] };
}

test("resolveFeatureGateState: 'loading' while the /me/features call has not settled yet", () => {
  assert.equal(resolveFeatureGateState("stream-v2", null, false), "loading");
});

test("resolveFeatureGateState: 'hidden' on a failed call, even before any response exists", () => {
  assert.equal(resolveFeatureGateState("stream-v2", null, true), "hidden");
});

test("resolveFeatureGateState: 'visible' for a feature enabled for this caller", () => {
  const res = response([{ id: "stream-v2", name: "x", rollout: "on", enabled_for_me: true }]);
  assert.equal(resolveFeatureGateState("stream-v2", res, false), "visible");
});

test("resolveFeatureGateState: 'hidden' for a feature not enabled for this caller", () => {
  const res = response([{ id: "stream-v2", name: "x", rollout: "off", enabled_for_me: false }]);
  assert.equal(resolveFeatureGateState("stream-v2", res, false), "hidden");
});

test("resolveFeatureGateState: 'hidden' for an id never listed at all (dormant/retired/unknown)", () => {
  const res = response([]);
  assert.equal(resolveFeatureGateState("stream-v2", res, false), "hidden");
});
