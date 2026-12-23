import assert from "node:assert/strict";
import { test } from "node:test";

import { createCrossTabActivity } from "./crossTabActivity.ts";

test("FE-M5: a ping from one tab is received by another tab on the same channel", async () => {
  const tabA = createCrossTabActivity("fe-m5-test-1");
  const tabB = createCrossTabActivity("fe-m5-test-1");
  assert.ok(tabA && tabB);
  try {
    let received = false;
    const unsubscribe = tabB!.subscribe(() => {
      received = true;
    });
    try {
      tabA!.notify();
      // BroadcastChannel delivery is asynchronous even within one process.
      await new Promise((resolve) => setTimeout(resolve, 10));
      assert.equal(received, true);
    } finally {
      unsubscribe();
    }
  } finally {
    // Always close both channels, even if an assertion above threw: an open
    // BroadcastChannel keeps the Node event loop alive, hanging the whole test file.
    tabA!.close();
    tabB!.close();
  }
});

test("FE-M5: a tab never receives its OWN notify() as an activity ping", async () => {
  const tab = createCrossTabActivity("fe-m5-test-2");
  assert.ok(tab);
  try {
    let received = false;
    tab!.subscribe(() => {
      received = true;
    });
    tab!.notify();
    await new Promise((resolve) => setTimeout(resolve, 10));
    assert.equal(received, false);
  } finally {
    tab!.close();
  }
});

test("FE-M5: two tabs on DIFFERENT channel names never see each other's pings", async () => {
  const tabA = createCrossTabActivity("fe-m5-test-3a");
  const tabB = createCrossTabActivity("fe-m5-test-3b");
  assert.ok(tabA && tabB);
  try {
    let received = false;
    tabB!.subscribe(() => {
      received = true;
    });
    tabA!.notify();
    await new Promise((resolve) => setTimeout(resolve, 10));
    assert.equal(received, false);
  } finally {
    tabA!.close();
    tabB!.close();
  }
});

test("FE-M5: unsubscribe stops further delivery to that listener", async () => {
  const tabA = createCrossTabActivity("fe-m5-test-4");
  const tabB = createCrossTabActivity("fe-m5-test-4");
  assert.ok(tabA && tabB);
  try {
    let count = 0;
    const unsubscribe = tabB!.subscribe(() => {
      count += 1;
    });
    unsubscribe();
    tabA!.notify();
    await new Promise((resolve) => setTimeout(resolve, 10));
    assert.equal(count, 0);
  } finally {
    tabA!.close();
    tabB!.close();
  }
});

test("FE-M5: createCrossTabActivity returns null, not a throwing stub, when BroadcastChannel does not exist", () => {
  const original = globalThis.BroadcastChannel;
  // @ts-expect-error -- simulating an older runtime with no BroadcastChannel global
  delete globalThis.BroadcastChannel;
  try {
    assert.equal(createCrossTabActivity("fe-m5-test-5"), null);
  } finally {
    globalThis.BroadcastChannel = original;
  }
});
