import assert from "node:assert/strict";
import { test } from "node:test";

import { register } from "../instrumentation.ts";

// 15-F-fix3: `register()` is Next's own boot hook (../instrumentation.ts) -- these tests
// call it directly with an injected env record AND an injected `exitProcess` stub (same DI
// pattern as bffConfig.test.ts / bffProxy.ts's `fetchImpl`), so a real `process.exit()` is
// never actually called and these tests stay hermetic regardless of test order/parallelism.

function recordingExit(): { exitCodes: number[]; exit: (code: number) => void } {
  const exitCodes: number[] = [];
  return { exitCodes, exit: (code: number) => exitCodes.push(code) };
}

test("register() exits(1) in production with CLIENT_IP_HMAC_KEYS unset (boot-time, not per-request)", () => {
  const { exitCodes, exit } = recordingExit();
  register({ BACKEND_URL: "http://backend:8000", NODE_ENV: "production" }, exit);
  assert.deepEqual(exitCodes, [1]);
});

test("register() exits(1) in production with CLIENT_IP_HMAC_KEYS whitespace/commas-only", () => {
  const { exitCodes, exit } = recordingExit();
  register(
    {
      BACKEND_URL: "http://backend:8000",
      NODE_ENV: "production",
      CLIENT_IP_HMAC_KEYS: " , ,  ,",
    },
    exit,
  );
  assert.deepEqual(exitCodes, [1]);
});

test("register() is OK (never exits) in production with a real CLIENT_IP_HMAC_KEYS", () => {
  const { exitCodes, exit } = recordingExit();
  register(
    {
      BACKEND_URL: "http://backend:8000",
      NODE_ENV: "production",
      CLIENT_IP_HMAC_KEYS: "a-shared-secret-key",
    },
    exit,
  );
  assert.deepEqual(exitCodes, []);
});

test("register() is OK (never exits) in dev/unset NODE_ENV with an empty key (negative control)", () => {
  const unset = recordingExit();
  register({ BACKEND_URL: "http://backend:8000" }, unset.exit);
  assert.deepEqual(unset.exitCodes, []);

  const dev = recordingExit();
  register({ BACKEND_URL: "http://backend:8000", NODE_ENV: "development" }, dev.exit);
  assert.deepEqual(dev.exitCodes, []);
});

test("register() exits(1) in production with BACKEND_URL unset (not just CLIENT_IP_HMAC_KEYS)", () => {
  // 15-F-fix4: bffConfig()'s BACKEND_URL check is unconditional (every NODE_ENV) -- in
  // production register() must still treat it as an equally fatal boot error.
  const { exitCodes, exit } = recordingExit();
  register({ NODE_ENV: "production", CLIENT_IP_HMAC_KEYS: "a-shared-secret-key" }, exit);
  assert.deepEqual(exitCodes, [1]);
});

test("register() does NOT exit in dev with BACKEND_URL unset (15-F-fix4 negative control)", () => {
  // Before 15-F-fix4, register() exited(1) here too (bffConfig()'s BACKEND_URL throw is
  // unconditional on NODE_ENV) -- `next dev` started failing at boot instead of failing
  // lazily on first use, a regression this test would have caught.
  const originalConsoleWarn = console.warn;
  const warnings: unknown[] = [];
  console.warn = (...args: unknown[]) => {
    warnings.push(args);
  };
  try {
    const dev = recordingExit();
    register({ NODE_ENV: "development" }, dev.exit);
    assert.deepEqual(dev.exitCodes, []);
    assert.equal(warnings.length, 1);

    const unset = recordingExit();
    register({}, unset.exit);
    assert.deepEqual(unset.exitCodes, []);
  } finally {
    console.warn = originalConsoleWarn;
  }
});

test("register() never runs the Node-only check for a non-nodejs runtime", () => {
  // Next sets NEXT_RUNTIME="edge" for an edge-runtime instrumentation bundle; this app has
  // no edge routes today, but register() must not crash an edge worker over a Node env var
  // it was never meant to read there.
  const { exitCodes, exit } = recordingExit();
  register({ NODE_ENV: "production", NEXT_RUNTIME: "edge" }, exit);
  assert.deepEqual(exitCodes, []);
});

test("register() with NEXT_RUNTIME=nodejs behaves exactly like the unset-runtime default", () => {
  const { exitCodes, exit } = recordingExit();
  register(
    { BACKEND_URL: "http://backend:8000", NODE_ENV: "production", NEXT_RUNTIME: "nodejs" },
    exit,
  );
  assert.deepEqual(exitCodes, [1]);
});

test("the logged error (console.error) never echoes a key value -- only its absence", () => {
  const originalConsoleError = console.error;
  const logged: unknown[] = [];
  console.error = (...args: unknown[]) => {
    logged.push(...args);
  };
  try {
    const { exit } = recordingExit();
    register(
      { BACKEND_URL: "http://backend:8000", NODE_ENV: "production", CLIENT_IP_HMAC_KEYS: "" },
      exit,
    );
  } finally {
    console.error = originalConsoleError;
  }
  assert.equal(logged.length, 1);
  const message = logged[0] instanceof Error ? (logged[0] as Error).message : String(logged[0]);
  assert.match(message, /CLIENT_IP_HMAC_KEYS/);
});
