import assert from "node:assert/strict";
import { test } from "node:test";

import { isMounted, STAGES } from "./stage.ts";

test("launched is always mounted", () => {
  assert.equal(isMounted("launched"), true);
  assert.equal(isMounted("launched", true), true);
});

test("dormant is mounted only with previewAll", () => {
  assert.equal(isMounted("dormant"), false);
  assert.equal(isMounted("dormant", false), false);
  assert.equal(isMounted("dormant", true), true);
});

test("retired is never mounted", () => {
  assert.equal(isMounted("retired"), false);
  assert.equal(isMounted("retired", true), false);
});

test("the default (no previewAll argument) is the safe, prod shape", () => {
  assert.equal(isMounted("dormant"), false);
});

test("STAGES lists exactly the three stages, no duplicates", () => {
  assert.deepEqual([...STAGES].sort(), ["dormant", "launched", "retired"]);
  assert.equal(new Set(STAGES).size, STAGES.length);
});
