import assert from "node:assert/strict";
import { test } from "node:test";

import { modelsPanelMessage } from "./adminModels.ts";

test("modelsPanelMessage: still loading (null) reads differently from a genuinely empty list", () => {
  assert.equal(modelsPanelMessage(null), "Loading…");
  assert.equal(modelsPanelMessage([]), "No models are currently offered to users.");
});

test("modelsPanelMessage: singular vs plural count, straight from the backend's own list", () => {
  assert.equal(
    modelsPanelMessage([{ id: "a", label: "Model A" }]),
    "1 model currently offered to users.",
  );
  assert.equal(
    modelsPanelMessage([
      { id: "a", label: "Model A" },
      { id: "b", label: "Model B" },
    ]),
    "2 models currently offered to users.",
  );
});
