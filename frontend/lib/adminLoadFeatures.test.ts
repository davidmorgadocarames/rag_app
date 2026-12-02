import assert from "node:assert/strict";
import { test } from "node:test";

import { loadAdminFeatures } from "./adminLoadFeatures.ts";

// 15-F-fix3 (DA re-check on c73f835): proves a BFF config error is never mapped to
// `{ waking: true }` -- the exact bug the re-check found in app/admin/page.tsx's original
// inline loadFeatures(), where bffConfig() was called INSIDE the try that also wraps the
// network call to the backend.

test("a config-load error propagates, it is never caught into { waking: true }", async () => {
  const configError = new Error("CLIENT_IP_HMAC_KEYS is not set with NODE_ENV=production");
  let backendCalled = false;
  await assert.rejects(
    () =>
      loadAdminFeatures(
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
  // the whole point: the backend was never even called, and the error that comes out is the
  // SAME error object -- not laundered into a LoadResult of any shape.
  assert.equal(backendCalled, false);
});

test("the backend never answering at all (a real cold start) is reported as waking", async () => {
  const result = await loadAdminFeatures(
    () => "config",
    async () => {
      throw new Error("fetch failed: connect ECONNREFUSED");
    },
  );
  assert.deepEqual(result, { ok: false, waking: true, forcedChangeRequired: false });
});

test("a real 2xx response from the backend is reported ok with its data", async () => {
  const result = await loadAdminFeatures(
    () => "config",
    async () => new Response(JSON.stringify({ chat_enabled: true }), { status: 200 }),
  );
  assert.deepEqual(result, { ok: true, data: { chat_enabled: true } });
});

test("a real 403 (not an admin) is reported NOT waking and NOT forced-change", async () => {
  const result = await loadAdminFeatures(
    () => "config",
    async () =>
      new Response(JSON.stringify({ detail: "not an admin" }), { status: 403 }),
  );
  assert.deepEqual(result, { ok: false, waking: false, forcedChangeRequired: false });
});

test("a 502 'upstream unreachable' pass-through from the BFF is reported waking", async () => {
  const result = await loadAdminFeatures(
    () => "config",
    async () =>
      new Response(JSON.stringify({ detail: "upstream unreachable" }), { status: 502 }),
  );
  assert.deepEqual(result, { ok: false, waking: true, forcedChangeRequired: false });
});

// T15.9.5: the SAME 403 `rag_app.api.auth.get_current_user` raises for a forced-change
// session on EVERY route outside its own short allow-list -- a DIFFERENT case from "not an
// admin" above (same status, different detail): never waking, and its own distinct flag so
// app/admin/page.tsx can redirect to /change-password instead of showing "no access".
test("a 403 'password change required' is reported forcedChangeRequired, not waking, not a generic no-access", async () => {
  const result = await loadAdminFeatures(
    () => "config",
    async () =>
      new Response(JSON.stringify({ detail: "password change required" }), { status: 403 }),
  );
  assert.deepEqual(result, { ok: false, waking: false, forcedChangeRequired: true });
});

test("callBackend receives exactly the value loadConfig returned", async () => {
  const marker = { backendUrl: "http://backend:8000" };
  let received: unknown;
  await loadAdminFeatures(
    () => marker,
    async (config) => {
      received = config;
      return new Response(null, { status: 200 });
    },
  );
  assert.equal(received, marker);
});
