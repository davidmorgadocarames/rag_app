import assert from "node:assert/strict";
import { test } from "node:test";

import { createIdleWatch } from "./idleTimer.ts";

/** A fake, synchronous timer pair: `advance(ms)` fires any callback whose deadline has
 * passed, in deadline order -- no real wall-clock wait, deterministic for `node --test`. */
function fakeTimers() {
  let now = 0;
  let nextId = 1;
  const pending = new Map<number, { at: number; cb: () => void }>();

  return {
    setTimer: (cb: () => void, ms: number): number => {
      const id = nextId++;
      pending.set(id, { at: now + ms, cb });
      return id;
    },
    clearTimer: (handle: unknown): void => {
      pending.delete(handle as number);
    },
    advance: (ms: number): void => {
      now += ms;
      for (const [id, entry] of [...pending.entries()].sort((a, b) => a[1].at - b[1].at)) {
        if (entry.at <= now && pending.has(id)) {
          pending.delete(id);
          entry.cb();
        }
      }
    },
    pendingCount: (): number => pending.size,
  };
}

test("createIdleWatch: fires onExpire once the timeout elapses with no touch()", () => {
  const timers = fakeTimers();
  let expired = 0;
  createIdleWatch({
    timeoutMs: 1000,
    onExpire: () => {
      expired += 1;
    },
    setTimer: timers.setTimer,
    clearTimer: timers.clearTimer,
  });

  timers.advance(999);
  assert.equal(expired, 0);
  timers.advance(1);
  assert.equal(expired, 1);
});

test("createIdleWatch: touch() before the deadline re-arms it instead of firing early", () => {
  const timers = fakeTimers();
  let expired = 0;
  const watch = createIdleWatch({
    timeoutMs: 1000,
    onExpire: () => {
      expired += 1;
    },
    setTimer: timers.setTimer,
    clearTimer: timers.clearTimer,
  });

  timers.advance(600);
  watch.touch(); // activity at t=600 -- the deadline moves to t=1600, not t=1000
  timers.advance(600); // t=1200: still before the NEW deadline
  assert.equal(expired, 0);
  timers.advance(400); // t=1600: now it fires
  assert.equal(expired, 1);
});

test("createIdleWatch: repeated touch() keeps deferring it indefinitely", () => {
  const timers = fakeTimers();
  let expired = 0;
  const watch = createIdleWatch({
    timeoutMs: 1000,
    onExpire: () => {
      expired += 1;
    },
    setTimer: timers.setTimer,
    clearTimer: timers.clearTimer,
  });

  for (let i = 0; i < 20; i++) {
    timers.advance(900); // always under the 1000ms timeout
    watch.touch();
  }
  assert.equal(expired, 0);
});

test("createIdleWatch: stop() cancels the pending timeout for good", () => {
  const timers = fakeTimers();
  let expired = 0;
  const watch = createIdleWatch({
    timeoutMs: 1000,
    onExpire: () => {
      expired += 1;
    },
    setTimer: timers.setTimer,
    clearTimer: timers.clearTimer,
  });

  watch.stop();
  assert.equal(timers.pendingCount(), 0);
  timers.advance(5000);
  assert.equal(expired, 0);
});

test("createIdleWatch: touch() after stop() is a no-op, never re-arms", () => {
  const timers = fakeTimers();
  let expired = 0;
  const watch = createIdleWatch({
    timeoutMs: 1000,
    onExpire: () => {
      expired += 1;
    },
    setTimer: timers.setTimer,
    clearTimer: timers.clearTimer,
  });

  watch.stop();
  watch.touch();
  assert.equal(timers.pendingCount(), 0);
  timers.advance(5000);
  assert.equal(expired, 0);
});

test("createIdleWatch: starts already armed -- no touch() needed to begin counting down", () => {
  const timers = fakeTimers();
  let expired = 0;
  createIdleWatch({
    timeoutMs: 500,
    onExpire: () => {
      expired += 1;
    },
    setTimer: timers.setTimer,
    clearTimer: timers.clearTimer,
  });

  timers.advance(500);
  assert.equal(expired, 1);
});

test("createIdleWatch: onExpire fires exactly once even if advance() overshoots far past it", () => {
  const timers = fakeTimers();
  let expired = 0;
  createIdleWatch({
    timeoutMs: 100,
    onExpire: () => {
      expired += 1;
    },
    setTimer: timers.setTimer,
    clearTimer: timers.clearTimer,
  });

  timers.advance(10_000);
  assert.equal(expired, 1);
});
