import assert from "node:assert/strict";
import { test } from "node:test";

import { createCrossTabActivity, createStorageFallbackActivity } from "./crossTabActivity.ts";

// A fixed sleep before checking "was the message delivered" is flaky on a slow/noisy CI
// runner: BroadcastChannel delivery is asynchronous, and a busy host can take longer than any
// small fixed wait to schedule the callback even though delivery itself is not broken. This
// resolves as soon as the subscribed callback actually fires (or `timeoutMs` elapses with no
// delivery at all, which is a real failure, not noise) -- deterministic regardless of host
// speed, and still proves the property within a generous bound.
function waitForActivity(
  subscribe: (onActivity: () => void) => () => void,
  timeoutMs = 5_000,
): Promise<boolean> {
  return new Promise((resolve) => {
    let timer: ReturnType<typeof setTimeout>;
    const unsubscribe = subscribe(() => {
      clearTimeout(timer);
      unsubscribe();
      resolve(true);
    });
    timer = setTimeout(() => {
      unsubscribe();
      resolve(false);
    }, timeoutMs);
  });
}

test("a ping from one tab is received by another tab on the same channel", async () => {
  const tabA = createCrossTabActivity("fe-m5-test-1");
  const tabB = createCrossTabActivity("fe-m5-test-1");
  assert.ok(tabA && tabB);
  try {
    const received = waitForActivity((cb) => tabB!.subscribe(cb));
    tabA!.notify();
    assert.equal(await received, true);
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

    // A second, one-shot listener on the same channel just to know "delivery happened" --
    // registered after the counting listener above, so by the time it resolves the count
    // listener has already run for the same message (listeners on one EventTarget fire
    // synchronously, in registration order, per dispatched event).
    const firstDelivery = waitForActivity((cb) => tabB!.subscribe(cb));
    tabA!.notify();
    tabA!.notify(); // e.g. two scroll events a few ms apart -- must not post a second time
    assert.equal(await firstDelivery, true);
    assert.equal(count, 1);

    t.mock.timers.tick(6_000); // past NOTIFY_THROTTLE_MS
    const secondDelivery = waitForActivity((cb) => tabB!.subscribe(cb));
    tabA!.notify();
    assert.equal(await secondDelivery, true);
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
