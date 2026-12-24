import assert from "node:assert/strict";
import { test } from "node:test";

import { createCrossTabActivity, createStorageFallbackActivity } from "./crossTabActivity.ts";

// A fixed `setTimeout` wait for BroadcastChannel delivery is flaky under load: a busy test
// runner (e.g. many `node --test` files running concurrently in CI) can push the real
// delivery past a small fixed delay even though nothing is actually broken (CI frontend-lint
// job failure, 2026-12-24). Poll the real counter instead, bounded only by a generous
// deadlock guard that only fires if delivery is genuinely broken. `performance.now()` is used
// for the guard (not `Date.now()`) so it still works in the one test below that mocks `Date`.
async function waitForCount(getCount: () => number, want: number, timeoutMs = 2000): Promise<void> {
  const start = performance.now();
  while (getCount() < want) {
    if (performance.now() - start > timeoutMs) {
      throw new Error(
        `timed out after ${timeoutMs}ms waiting for count to reach ${want} (got ${getCount()})`,
      );
    }
    await new Promise((resolve) => setTimeout(resolve, 1));
  }
}

test("FE-M5: a ping from one tab is received by another tab on the same channel", async () => {
  const tabA = createCrossTabActivity("fe-m5-test-1");
  const tabB = createCrossTabActivity("fe-m5-test-1");
  assert.ok(tabA && tabB);
  try {
    let receivedCount = 0;
    const unsubscribe = tabB!.subscribe(() => {
      receivedCount += 1;
    });
    try {
      tabA!.notify();
      // BroadcastChannel delivery is asynchronous even within one process.
      await waitForCount(() => receivedCount, 1);
      assert.equal(receivedCount, 1);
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
  // A second, independent tab on the SAME channel: used only to confirm the ping was truly
  // delivered before asserting the sender's own subscribe was never called -- otherwise the
  // "never received" assertion could pass vacuously while delivery was still in flight.
  const witness = createCrossTabActivity("fe-m5-test-2");
  assert.ok(tab && witness);
  try {
    let received = false;
    let witnessCount = 0;
    tab!.subscribe(() => {
      received = true;
    });
    witness!.subscribe(() => {
      witnessCount += 1;
    });
    tab!.notify();
    await waitForCount(() => witnessCount, 1);
    assert.equal(received, false);
  } finally {
    tab!.close();
    witness!.close();
  }
});

test("FE-M5: two tabs on DIFFERENT channel names never see each other's pings", async () => {
  const tabA = createCrossTabActivity("fe-m5-test-3a");
  const tabB = createCrossTabActivity("fe-m5-test-3b");
  // A witness on tabA's OWN channel: confirms tabA's ping was actually delivered somewhere
  // before asserting tabB (a different channel) never saw it.
  const witnessA = createCrossTabActivity("fe-m5-test-3a");
  assert.ok(tabA && tabB && witnessA);
  try {
    let received = false;
    let witnessCount = 0;
    tabB!.subscribe(() => {
      received = true;
    });
    witnessA!.subscribe(() => {
      witnessCount += 1;
    });
    tabA!.notify();
    await waitForCount(() => witnessCount, 1);
    assert.equal(received, false);
  } finally {
    tabA!.close();
    tabB!.close();
    witnessA!.close();
  }
});

test("FE-M5: unsubscribe stops further delivery to that listener", async () => {
  const tabA = createCrossTabActivity("fe-m5-test-4");
  const tabB = createCrossTabActivity("fe-m5-test-4");
  // A witness on the same channel, subscribed AFTER tabB unsubscribes: confirms the ping was
  // actually delivered to the channel before asserting tabB's (unsubscribed) count stayed 0.
  const witness = createCrossTabActivity("fe-m5-test-4");
  assert.ok(tabA && tabB && witness);
  try {
    let count = 0;
    let witnessCount = 0;
    const unsubscribe = tabB!.subscribe(() => {
      count += 1;
    });
    unsubscribe();
    witness!.subscribe(() => {
      witnessCount += 1;
    });
    tabA!.notify();
    await waitForCount(() => witnessCount, 1);
    assert.equal(count, 0);
  } finally {
    tabA!.close();
    tabB!.close();
    witness!.close();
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

// --- fix round 1: constructor safety, a localStorage fallback, and a throttled notify() ---

test("a BroadcastChannel constructor that throws is treated as absent, not an uncaught error", () => {
  const original = globalThis.BroadcastChannel;
  // @ts-expect-error -- simulating a sandboxed/opaque-origin frame (SecurityError on construct)
  globalThis.BroadcastChannel = class {
    constructor() {
      throw new DOMException("blocked", "SecurityError");
    }
  };
  try {
    assert.doesNotThrow(() => createCrossTabActivity("fe-m5-test-6"));
    assert.equal(createCrossTabActivity("fe-m5-test-6"), null);
  } finally {
    globalThis.BroadcastChannel = original;
  }
});

test("notify() is throttled -- two calls in quick succession produce only one ping, a later one past the window produces another", async (t) => {
  t.mock.timers.enable({ apis: ["Date"] });
  const tabA = createCrossTabActivity("fe-m5-test-7");
  const tabB = createCrossTabActivity("fe-m5-test-7");
  assert.ok(tabA && tabB);
  try {
    let count = 0;
    tabB!.subscribe(() => {
      count += 1;
    });

    tabA!.notify();
    tabA!.notify(); // e.g. two scroll events a few ms apart -- must not post a second time
    // BroadcastChannel delivery is asynchronous even within one process (same wait the
    // other tests in this file already use) -- a real timer, unaffected by the mocked Date.
    await waitForCount(() => count, 1);
    assert.equal(count, 1);

    t.mock.timers.tick(6_000); // past NOTIFY_THROTTLE_MS
    tabA!.notify();
    await waitForCount(() => count, 2);
    assert.equal(count, 2);
  } finally {
    tabA!.close();
    tabB!.close();
  }
});

test("createCrossTabActivity returns null, not an uncaught throw, when localStorage's own getter throws", () => {
  const originalBroadcastChannel = globalThis.BroadcastChannel;
  const originalWindow = (globalThis as { window?: unknown }).window;
  // @ts-expect-error -- simulating a runtime with no BroadcastChannel at all
  delete globalThis.BroadcastChannel;
  // @ts-expect-error -- a minimal stand-in; only the two methods the fallback path uses
  globalThis.window = { addEventListener() {}, removeEventListener() {} };
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    get() {
      // Merely reading `localStorage` throws in a sandboxed/opaque-origin frame or with
      // storage blocked -- the exact case the ctor try/catch around it must swallow.
      throw new DOMException("blocked", "SecurityError");
    },
  });
  try {
    assert.doesNotThrow(() => createCrossTabActivity("fe-m5-test-8"));
    assert.equal(createCrossTabActivity("fe-m5-test-8"), null);
  } finally {
    delete (globalThis as { localStorage?: unknown }).localStorage;
    globalThis.BroadcastChannel = originalBroadcastChannel;
    if (originalWindow === undefined) {
      delete (globalThis as { window?: unknown }).window;
    } else {
      (globalThis as { window?: unknown }).window = originalWindow;
    }
  }
});

test("the localStorage fallback notifies subscribers via a real storage event, throttled the same way", () => {
  const written: Record<string, string> = {};
  const storage = {
    setItem(key: string, value: string) {
      written[key] = value;
    },
  };
  const listeners: Array<(event: Event) => void> = [];
  const target = {
    addEventListener(_type: string, cb: (event: Event) => void) {
      listeners.push(cb);
    },
    removeEventListener(_type: string, cb: (event: Event) => void) {
      const i = listeners.indexOf(cb);
      if (i >= 0) listeners.splice(i, 1);
    },
  };

  const activity = createStorageFallbackActivity(storage, target as unknown as typeof window);
  let received = 0;
  activity.subscribe(() => {
    received += 1;
  });

  activity.notify();
  assert.ok(Object.keys(written).length === 1, "notify() must write a key other tabs can see");
  // Simulate the browser delivering the storage event to another tab's window listeners.
  const [key] = Object.keys(written);
  for (const cb of listeners) cb({ key } as StorageEvent);
  assert.equal(received, 1);

  activity.notify(); // same throttle window -- must not write again
  assert.equal(Object.keys(written).length, 1);
});
