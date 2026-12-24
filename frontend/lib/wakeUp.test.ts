import assert from "node:assert/strict";
import { test } from "node:test";

import {
  backoffDelayMs,
  classifyWakeSignal,
  wakeThenRunOnce,
  WakeUpError,
  withWakeRetry,
} from "./wakeUp.ts";

// --- classifyWakeSignal (pure) -----------------------------------------------------------

test("classifyWakeSignal: a real 4xx/other 5xx is never a wake-up signal", () => {
  assert.equal(classifyWakeSignal(401, "unauthorized"), "none");
  assert.equal(classifyWakeSignal(403, "forbidden"), "none");
  assert.equal(classifyWakeSignal(404, "not found"), "none");
  assert.equal(classifyWakeSignal(422, "validation"), "none");
  assert.equal(classifyWakeSignal(429, "rate limited"), "none");
  assert.equal(classifyWakeSignal(500, "internal error"), "none");
  assert.equal(classifyWakeSignal(200, null), "none");
});

test("classifyWakeSignal: the BFF's own 'upstream unreachable' 502 is safe (never reached the backend)", () => {
  assert.equal(classifyWakeSignal(502, "upstream unreachable"), "safe");
});

test("classifyWakeSignal: a BFF timeout or any other 502/503/504 pass-through is unsafe", () => {
  assert.equal(classifyWakeSignal(502, "upstream timed out"), "unsafe");
  assert.equal(classifyWakeSignal(503, "service unavailable"), "unsafe");
  assert.equal(classifyWakeSignal(504, "gateway timeout"), "unsafe");
  assert.equal(classifyWakeSignal(502, null), "unsafe");
});

test("FE-M4 (bugs-now, 2026-12-23): a client-side fetch rejection (no response at all) is 'unsafe', not 'safe'", () => {
  // The browser's own `fetch()` to the BFF can also reject AFTER the request already
  // reached the BFF and was forwarded upstream (a connection reset, a mobile network
  // handover, the BFF process itself restarting mid-request) -- it is NOT proof the request
  // never reached the backend, unlike the BFF's own "upstream unreachable" 502 above. Before
  // this fix it was classified "safe", so a non-idempotent call (chat, an admin mutation,
  // mfaConfirm, ...) was auto-resent on any such rejection -- see api.test.ts's own
  // regression test for the end-to-end behaviour this classification drives.
  assert.equal(classifyWakeSignal(null, null), "unsafe");
});

// --- backoffDelayMs (pure) --------------------------------------------------------------

test("backoffDelayMs grows then caps, with a fixed rand it is deterministic", () => {
  const rand = () => 0.5; // no jitter offset
  const d1 = backoffDelayMs(1, rand);
  const d2 = backoffDelayMs(2, rand);
  const d10 = backoffDelayMs(10, rand);
  assert.ok(d1 >= 900 && d1 <= 1100, `d1=${d1}`);
  assert.ok(d2 > d1, `d2=${d2} should exceed d1=${d1}`);
  assert.ok(d10 <= 8000, `d10=${d10} should be capped at 8000`);
});

test("backoffDelayMs jitter stays within +/-20%", () => {
  const low = backoffDelayMs(1, () => 0); // -20%
  const high = backoffDelayMs(1, () => 1); // +20%
  assert.ok(low < 1000 && low >= 790, `low=${low}`);
  assert.ok(high > 1000 && high <= 1210, `high=${high}`);
});

// --- withWakeRetry -----------------------------------------------------------------------

function fakeClock() {
  let t = 0;
  return {
    now: () => t,
    sleep: async (ms: number) => {
      t += ms;
    },
  };
}

test("withWakeRetry: a real error (classified 'none') is rethrown immediately, no retry/backoff", async () => {
  let calls = 0;
  const { now, sleep } = fakeClock();
  await assert.rejects(
    () =>
      withWakeRetry({
        attempt: async () => {
          calls += 1;
          throw new Error("wrong password");
        },
        classifyError: () => "none",
        idempotent: false,
        now,
        sleep,
      }),
    /wrong password/,
  );
  assert.equal(calls, 1);
});

test("withWakeRetry: a 'safe' failure is retried automatically until it succeeds, with onWaking/onRecovered fired", async () => {
  let calls = 0;
  let waking = 0;
  let recovered = 0;
  const { now, sleep } = fakeClock();
  const result = await withWakeRetry({
    attempt: async () => {
      calls += 1;
      if (calls < 3) throw new Error("connect failed");
      return "ok";
    },
    classifyError: () => "safe",
    idempotent: false,
    onWaking: () => {
      waking += 1;
    },
    onRecovered: () => {
      recovered += 1;
    },
    now,
    sleep,
    rand: () => 0.5,
  });
  assert.equal(result, "ok");
  assert.equal(calls, 3);
  assert.equal(waking, 1); // only the FIRST failure flips into the waking state
  assert.equal(recovered, 1);
});

test("withWakeRetry: a 'safe' failure that never resolves is exhausted at the budget, as a WakeUpError", async () => {
  let calls = 0;
  const { now, sleep } = fakeClock();
  await assert.rejects(
    () =>
      withWakeRetry({
        attempt: async () => {
          calls += 1;
          throw new Error("still cold");
        },
        classifyError: () => "safe",
        idempotent: false,
        budgetMs: 5_000,
        now,
        sleep,
        rand: () => 0.5,
      }),
    (err: unknown) => err instanceof WakeUpError && err.phase === "exhausted",
  );
  assert.ok(calls > 1, "should have retried at least once before giving up");
});

test("withWakeRetry: an 'unsafe' failure on a NON-idempotent call throws immediately -- no automatic resend", async () => {
  let calls = 0;
  let waking = 0;
  const { now, sleep } = fakeClock();
  await assert.rejects(
    () =>
      withWakeRetry({
        attempt: async () => {
          calls += 1;
          throw new Error("timed out");
        },
        classifyError: () => "unsafe",
        idempotent: false,
        onWaking: () => {
          waking += 1;
        },
        now,
        sleep,
      }),
    (err: unknown) => err instanceof WakeUpError && err.phase === "unsafe",
  );
  // Exactly one attempt: a chat question (or any other non-idempotent action) is NEVER
  // resubmitted automatically once the BFF cannot prove it never reached the backend.
  assert.equal(calls, 1);
  assert.equal(waking, 1, "the waking state is still shown, just without an auto-retry loop");
});

test("withWakeRetry: an 'unsafe' failure on an idempotent call IS retried, like 'safe'", async () => {
  let calls = 0;
  const { now, sleep } = fakeClock();
  const result = await withWakeRetry({
    attempt: async () => {
      calls += 1;
      if (calls < 2) throw new Error("503 service unavailable");
      return "ok";
    },
    classifyError: () => "unsafe",
    idempotent: true,
    now,
    sleep,
    rand: () => 0.5,
  });
  assert.equal(result, "ok");
  assert.equal(calls, 2);
});

test("withWakeRetry: neverRetry rethrows a 'safe' failure immediately -- no auto-retry even though 'safe' is otherwise always retried", async () => {
  let calls = 0;
  const { now, sleep } = fakeClock();
  const original = new Error("connect failed");
  await assert.rejects(
    () =>
      withWakeRetry({
        attempt: async () => {
          calls += 1;
          throw original;
        },
        classifyError: () => "safe",
        idempotent: false,
        neverRetry: true,
        now,
        sleep,
      }),
    (err: unknown) => err === original, // the ORIGINAL error, never a WakeUpError wrapper
  );
  assert.equal(calls, 1);
});

test("withWakeRetry: neverRetry still lets a genuine success through on the first attempt", async () => {
  let calls = 0;
  const { now, sleep } = fakeClock();
  const result = await withWakeRetry({
    attempt: async () => {
      calls += 1;
      return "ok";
    },
    classifyError: () => "safe",
    idempotent: false,
    neverRetry: true,
    now,
    sleep,
  });
  assert.equal(result, "ok");
  assert.equal(calls, 1);
});

// --- wakeThenRunOnce -----------------------------------------------------------------------
//
// Fails on the pre-fix code: a bare `neverRetry: true` call rethrows unchanged on its very
// first failure, before `withWakeRetry` ever reaches the classify step that flips into the
// waking state -- so a single-use call never showed the banner even on a genuine cold start.

test("wakeThenRunOnce: the common case -- a warm probe, then the payload exactly once, no banner", async () => {
  let probeCalls = 0;
  let payloadCalls = 0;
  let waking = 0;
  const result = await wakeThenRunOnce({
    probe: async () => {
      probeCalls += 1;
      return "me";
    },
    classifyProbeError: () => "none",
    payload: async () => {
      payloadCalls += 1;
      return "done";
    },
    onWaking: () => {
      waking += 1;
    },
  });
  assert.equal(result, "done");
  assert.equal(probeCalls, 1);
  assert.equal(payloadCalls, 1);
  assert.equal(waking, 0, "a warm backend never shows the waking banner");
});

test("wakeThenRunOnce: a cold backend that wakes -- onWaking/onRecovered fire via the probe, the payload still runs exactly once", async () => {
  let probeCalls = 0;
  let payloadCalls = 0;
  let waking = 0;
  let recovered = 0;
  const { now, sleep } = fakeClock();
  const result = await wakeThenRunOnce({
    probe: async () => {
      probeCalls += 1;
      if (probeCalls < 3) throw new Error("connect failed");
      return "me";
    },
    classifyProbeError: () => "safe",
    payload: async () => {
      payloadCalls += 1;
      return "done";
    },
    onWaking: () => {
      waking += 1;
    },
    onRecovered: () => {
      recovered += 1;
    },
    now,
    sleep,
    rand: () => 0.5,
  });
  assert.equal(result, "done");
  assert.equal(probeCalls, 3, "the probe retries on its own, same as any other idempotent call");
  assert.equal(payloadCalls, 1, "the single-use payload is still sent exactly once");
  assert.equal(waking, 1);
  assert.equal(recovered, 1);
});

test("wakeThenRunOnce: a probe that never recovers -- the payload is never even attempted", async () => {
  let probeCalls = 0;
  let payloadCalls = 0;
  const { now, sleep } = fakeClock();
  await assert.rejects(
    () =>
      wakeThenRunOnce({
        probe: async () => {
          probeCalls += 1;
          throw new Error("still cold");
        },
        classifyProbeError: () => "safe",
        payload: async () => {
          payloadCalls += 1;
          return "done";
        },
        budgetMs: 5_000,
        now,
        sleep,
        rand: () => 0.5,
      }),
    (err: unknown) => err instanceof WakeUpError && err.phase === "exhausted",
  );
  assert.ok(probeCalls > 1, "the probe retries before giving up");
  assert.equal(payloadCalls, 0, "a single-use payload must never be sent while the backend cannot be proven awake");
});

test("wakeThenRunOnce: the payload itself fails once after a successful probe -- never resent, even for a 'safe'-looking failure", async () => {
  let probeCalls = 0;
  let payloadCalls = 0;
  const original = new Error("connection reset mid-request");
  await assert.rejects(
    () =>
      wakeThenRunOnce({
        probe: async () => {
          probeCalls += 1;
          return "me";
        },
        classifyProbeError: () => "none",
        payload: async () => {
          payloadCalls += 1;
          throw original; // e.g. a network drop mid-request, after the code already landed
        },
      }),
    (err: unknown) => err === original,
  );
  assert.equal(probeCalls, 1);
  assert.equal(payloadCalls, 1, "exactly one attempt, never auto-resent");
});

test("wakeThenRunOnce: two concurrent calls (a double click) each run their own probe+payload, with no cross-talk", async () => {
  let probeCalls = 0;
  let payloadCalls = 0;
  const results = await Promise.all(
    [0, 1].map(() =>
      wakeThenRunOnce({
        probe: async () => {
          probeCalls += 1;
          return "me";
        },
        classifyProbeError: () => "none",
        payload: async () => {
          payloadCalls += 1;
          return payloadCalls; // each call sees its own distinct outcome
        },
      }),
    ),
  );
  assert.equal(probeCalls, 2, "each click runs its own probe");
  assert.equal(payloadCalls, 2, "each click sends its own payload exactly once");
  assert.deepEqual(new Set(results), new Set([1, 2]));
});
