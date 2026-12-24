import assert from "node:assert/strict";
import { test } from "node:test";

import { createPendingRetry } from "./pendingRetry.ts";

type Key = "a" | "b";

test("createPendingRetry: editing the field after a failure, then Retry, sends the NEW value (fails on a stale-closure cache)", async () => {
  const pendingRetry = createPendingRetry<Key>();
  let field = "old-code";
  const sent: string[] = [];

  pendingRetry.set("a"); // "a" just failed
  field = "new-code"; // the user edits the input before pressing Retry

  await pendingRetry.retry<void>({
    a: {
      isEmpty: () => !field,
      run: async () => {
        sent.push(field); // read fresh, at retry time -- never the value captured at `set()`
      },
    },
    b: {
      isEmpty: () => true,
      run: async () => {
        sent.push("b");
      },
    },
  });

  assert.deepEqual(sent, ["new-code"]);
});

test("createPendingRetry: starting a DIFFERENT action replaces the pending one -- Retry only ever runs the latest", async () => {
  const pendingRetry = createPendingRetry<Key>();
  const sent: Key[] = [];

  pendingRetry.set("a"); // "a" fails
  pendingRetry.set("b"); // the user then starts "b" instead, which also fails
  assert.equal(pendingRetry.current(), "b");

  await pendingRetry.retry<void>({
    a: {
      isEmpty: () => false,
      run: async () => {
        sent.push("a");
      },
    },
    b: {
      isEmpty: () => false,
      run: async () => {
        sent.push("b");
      },
    },
  });

  assert.deepEqual(sent, ["b"], "only the action that most recently failed is ever retried");
});

test("createPendingRetry: Retry with an empty field sends nothing at all", async () => {
  const pendingRetry = createPendingRetry<Key>();
  pendingRetry.set("a");
  let ran = false;

  await pendingRetry.retry<void>({
    a: {
      isEmpty: () => true, // the user cleared the field before pressing Retry
      run: async () => {
        ran = true;
      },
    },
    b: { isEmpty: () => true, run: async () => {} },
  });

  assert.equal(ran, false, "a single-use code must never be sent when the field is empty");
});

test("createPendingRetry: no pending action at all is a no-op", async () => {
  const pendingRetry = createPendingRetry<Key>();
  let ran = false;
  await pendingRetry.retry<void>({
    a: {
      isEmpty: () => false,
      run: async () => {
        ran = true;
      },
    },
    b: {
      isEmpty: () => false,
      run: async () => {
        ran = true;
      },
    },
  });
  assert.equal(ran, false);
});

test("createPendingRetry: clear() drops the pending action -- a later Retry (with nothing newly failed) sends nothing", async () => {
  const pendingRetry = createPendingRetry<Key>();
  pendingRetry.set("a");
  pendingRetry.clear();
  assert.equal(pendingRetry.current(), null);

  let ran = false;
  await pendingRetry.retry<void>({
    a: {
      isEmpty: () => false,
      run: async () => {
        ran = true;
      },
    },
    b: {
      isEmpty: () => false,
      run: async () => {
        ran = true;
      },
    },
  });
  assert.equal(ran, false);
});

test("createPendingRetry: two Retry calls fired fast (a double click) -- exactly one send", async () => {
  const pendingRetry = createPendingRetry<Key>();
  pendingRetry.set("a");
  let calls = 0;
  let resolveFirst: (() => void) | undefined;

  const actions = {
    a: {
      isEmpty: () => false,
      run: () =>
        new Promise<void>((resolve) => {
          calls += 1;
          resolveFirst = resolve;
        }),
    },
    b: { isEmpty: () => true, run: async () => {} },
  };

  // No `await` between the two -- the second call lands while the first is still in flight,
  // the same "same tick, double-click" race lib/retryGuard.test.ts's own test covers.
  const first = pendingRetry.retry(actions);
  const second = pendingRetry.retry(actions);

  assert.equal(calls, 1, "the second call must never invoke run() a second time");
  resolveFirst?.();
  await Promise.all([first, second]);
  assert.equal(calls, 1);
});
