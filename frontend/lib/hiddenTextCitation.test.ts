import assert from "node:assert/strict";
import { test } from "node:test";

import { hiddenTextReasonLabel, hiddenTextTooltip, isFlaggedCitation } from "./hiddenTextCitation.ts";

test("hiddenTextReasonLabel: a known reason code gets a human-readable label", () => {
  assert.equal(
    hiddenTextReasonLabel("low_contrast_span"),
    "text with too little contrast against its background",
  );
});

test("hiddenTextReasonLabel: an unknown reason code falls back to the raw code (never hidden)", () => {
  assert.equal(hiddenTextReasonLabel("some_future_reason"), "some_future_reason");
});

test("hiddenTextTooltip: no reasons still renders a generic explanation", () => {
  const text = hiddenTextTooltip([]);
  assert.match(text, /could not find a legitimate reason to hide/);
  // The chunk stays in context (DEC-213 soft signal) -- the tooltip must never claim
  // exclusion, only that it was flagged and kept as untrusted reference data.
  assert.match(text, /kept as untrusted reference data/);
  assert.doesNotMatch(text, /excluded/i);
});

test("hiddenTextTooltip: includes every reason's human label", () => {
  const text = hiddenTextTooltip(["low_contrast_span", "tiny_font"]);
  assert.match(text, /too little contrast/);
  assert.match(text, /unreadably small font/);
});

test("isFlaggedCitation: true only when hidden_text is exactly true", () => {
  assert.equal(isFlaggedCitation({ hidden_text: true }), true);
  assert.equal(isFlaggedCitation({ hidden_text: false }), false);
  assert.equal(isFlaggedCitation({ hidden_text: undefined }), false);
  assert.equal(isFlaggedCitation({}), false);
});
