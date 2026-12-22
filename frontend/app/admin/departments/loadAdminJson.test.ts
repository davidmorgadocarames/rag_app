import assert from "node:assert/strict";
import { test } from "node:test";

import { loadAdminJson } from "./loadAdminJson.ts";

// Same coverage as lib/adminLoadFeatures.test.ts, generalised over the response type.

test("a config-load error propagates, it is never caught into { waking: true }", async () => {
  const configError = new Error("CLIENT_IP_HMAC_KEYS is not set with NODE_ENV=production");
  let backendCalled = false;
  await assert.rejects(
    () =>
      loadAdminJson(
        () => {
          throw configError;
        },
        async () => {
          backendCalled = true;
          return new Response(null, { status: 200 });
        },
      ),
    (err: unknown) => err === configError,
  );
  assert.equal(backendCalled, false);
});

test("the backend never answering at all (a real cold start) is reported as waking", async () => {
  const result = await loadAdminJson(
    () => "config",
    async () => {
      throw new Error("fetch failed: connect ECONNREFUSED");
    },
  );
  assert.deepEqual(result, { ok: false, waking: true, forcedChangeRequired: false });
});

test("a real 2xx response from the backend is reported ok with its data", async () => {
  const result = await loadAdminJson<string, { users: unknown[] }>(
    () => "config",
    async () => new Response(JSON.stringify({ users: [] }), { status: 200 }),
  );
  assert.deepEqual(result, { ok: true, data: { users: [] } });
});

test("a real 403 (not an admin) is reported NOT waking and NOT forced-change", async () => {
  const result = await loadAdminJson(
    () => "config",
    async () => new Response(JSON.stringify({ detail: "not an admin" }), { status: 403 }),
  );
  assert.deepEqual(result, { ok: false, waking: false, forcedChangeRequired: false });
});

test("a 403 'password change required' is reported forcedChangeRequired, not waking", async () => {
  const result = await loadAdminJson(
    () => "config",
    async () =>
      new Response(JSON.stringify({ detail: "password change required" }), { status: 403 }),
  );
  assert.deepEqual(result, { ok: false, waking: false, forcedChangeRequired: true });
});

test("callBackend receives exactly the value loadConfig returned", async () => {
  const marker = { backendUrl: "http://backend:8000" };
  let received: unknown;
  await loadAdminJson(
    () => marker,
    async (config) => {
      received = config;
      return new Response(null, { status: 200 });
    },
  );
  assert.equal(received, marker);
});
