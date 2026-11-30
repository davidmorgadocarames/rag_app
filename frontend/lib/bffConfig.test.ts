import assert from "node:assert/strict";
import { test } from "node:test";

import { MIN_TIMEOUT_MS, bffConfig } from "./bffConfig.ts";

test("BACKEND_URL is required", () => {
  assert.throws(() => bffConfig({}), /BACKEND_URL/);
});

test("the default timeout is at least the Azure ingress cutoff (DEC-006)", () => {
  const config = bffConfig({ BACKEND_URL: "http://backend:8000" });
  assert.equal(config.timeoutMs, MIN_TIMEOUT_MS);
  assert.ok(config.timeoutMs >= 240_000);
});

test("a configured BFF_TIMEOUT_MS below the floor is clamped up, never down", () => {
  const config = bffConfig({ BACKEND_URL: "http://backend:8000", BFF_TIMEOUT_MS: "1000" });
  assert.equal(config.timeoutMs, MIN_TIMEOUT_MS);
});

test("a configured BFF_TIMEOUT_MS above the floor is honoured", () => {
  const config = bffConfig({ BACKEND_URL: "http://backend:8000", BFF_TIMEOUT_MS: "300000" });
  assert.equal(config.timeoutMs, 300_000);
});

test("CLIENT_IP_HMAC_KEYS is parsed, trimmed and empty entries dropped", () => {
  const config = bffConfig({
    BACKEND_URL: "http://backend:8000",
    CLIENT_IP_HMAC_KEYS: " current-key , previous-key ,,",
  });
  assert.deepEqual(config.clientIpKeys, ["current-key", "previous-key"]);
});

test("no CLIENT_IP_HMAC_KEYS means signing is disabled", () => {
  const config = bffConfig({ BACKEND_URL: "http://backend:8000" });
  assert.deepEqual(config.clientIpKeys, []);
});

test("CLIENT_IP_TRUSTED_HOPS defaults to 0 and parses a configured value", () => {
  assert.equal(bffConfig({ BACKEND_URL: "http://backend:8000" }).trustedHops, 0);
  assert.equal(
    bffConfig({ BACKEND_URL: "http://backend:8000", CLIENT_IP_TRUSTED_HOPS: "1" }).trustedHops,
    1,
  );
});

// DA-15-F-1 (DEC = A, 2026-11-30): NODE_ENV=production + an empty/missing/whitespace-only
// CLIENT_IP_HMAC_KEYS must now refuse at config load, mirroring the backend's ENV=prod
// fail-fast (config.py::validate_api_settings) -- never a silent unsigned fallback in prod.
test("NODE_ENV=production with CLIENT_IP_HMAC_KEYS unset throws, naming the variable", () => {
  assert.throws(
    () => bffConfig({ BACKEND_URL: "http://backend:8000", NODE_ENV: "production" }),
    /CLIENT_IP_HMAC_KEYS/,
  );
});

test("NODE_ENV=production with CLIENT_IP_HMAC_KEYS as whitespace/commas only throws", () => {
  assert.throws(
    () =>
      bffConfig({
        BACKEND_URL: "http://backend:8000",
        NODE_ENV: "production",
        CLIENT_IP_HMAC_KEYS: " , ,  ,",
      }),
    /CLIENT_IP_HMAC_KEYS/,
  );
});

test("the thrown message never echoes any key value", () => {
  try {
    bffConfig({ BACKEND_URL: "http://backend:8000", NODE_ENV: "production" });
    assert.fail("expected bffConfig to throw");
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    assert.match(message, /CLIENT_IP_HMAC_KEYS/);
    assert.doesNotMatch(message, /current-key|previous-key|a-shared-secret-key/);
  }
});

test("NODE_ENV=production with a real CLIENT_IP_HMAC_KEYS is OK", () => {
  const config = bffConfig({
    BACKEND_URL: "http://backend:8000",
    NODE_ENV: "production",
    CLIENT_IP_HMAC_KEYS: "current-key",
  });
  assert.deepEqual(config.clientIpKeys, ["current-key"]);
});

// Negative control (DA-15-F-2 spirit): dev/test keep today's behaviour unchanged -- no
// NODE_ENV=production means an empty CLIENT_IP_HMAC_KEYS is still just "not adopted yet".
test("NODE_ENV unset (dev/test) with CLIENT_IP_HMAC_KEYS empty does NOT throw", () => {
  const config = bffConfig({ BACKEND_URL: "http://backend:8000" });
  assert.deepEqual(config.clientIpKeys, []);
});

test("NODE_ENV=development with CLIENT_IP_HMAC_KEYS empty does NOT throw", () => {
  const config = bffConfig({ BACKEND_URL: "http://backend:8000", NODE_ENV: "development" });
  assert.deepEqual(config.clientIpKeys, []);
});
