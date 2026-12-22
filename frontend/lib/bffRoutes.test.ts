import assert from "node:assert/strict";
import { test } from "node:test";

import * as api from "./api.ts";
import * as dataExportApi from "./api/dataExport.ts";
import * as docBucketApi from "./api/docBucket.ts";
import * as streamApi from "./api/stream.ts";
import { ALLOWED_ROUTES, isAllowedUpstreamPath, type AllowedRoute } from "./bffRoutes.ts";
import { allowedFeatureRoutes } from "./bffRoutesFeatures.ts";

test("the allow-listed backend routes pass", () => {
  assert.equal(isAllowedUpstreamPath("POST", "/auth/register"), true);
  assert.equal(isAllowedUpstreamPath("POST", "/auth/login"), true);
  assert.equal(isAllowedUpstreamPath("POST", "/auth/logout"), true);
  assert.equal(isAllowedUpstreamPath("GET", "/auth/me"), true);
  // T12.4.5: POST now (body token), not a GET query param.
  assert.equal(isAllowedUpstreamPath("POST", "/auth/verify"), true);
  // T12.4.4: resend is reached by email now (unauthenticated), still POST.
  assert.equal(isAllowedUpstreamPath("POST", "/auth/resend-verification"), true);
  assert.equal(isAllowedUpstreamPath("DELETE", "/account"), true);
  assert.equal(isAllowedUpstreamPath("POST", "/chat/stream"), true);
  assert.equal(isAllowedUpstreamPath("GET", "/conversations"), true);
  assert.equal(isAllowedUpstreamPath("GET", "/conversations/abc-123"), true);
  assert.equal(isAllowedUpstreamPath("PATCH", "/conversations/abc-123"), true);
  assert.equal(isAllowedUpstreamPath("DELETE", "/conversations/abc-123"), true);
  assert.equal(isAllowedUpstreamPath("POST", "/csp-report"), true);
  assert.equal(isAllowedUpstreamPath("POST", "/account/mfa/enroll"), true);
  assert.equal(isAllowedUpstreamPath("POST", "/account/mfa/confirm"), true);
  assert.equal(isAllowedUpstreamPath("POST", "/account/mfa/step-up"), true);
  // T15.2.1/T15.2.2/T15.2.10 (DEBT-073): session lifecycle + the role-only admin probe.
  assert.equal(isAllowedUpstreamPath("GET", "/account/sessions"), true);
  assert.equal(isAllowedUpstreamPath("POST", "/account/sessions/logout-everywhere"), true);
  assert.equal(isAllowedUpstreamPath("GET", "/account/is-admin"), true);
  assert.equal(isAllowedUpstreamPath("GET", "/admin/ping"), true);
  // T12.4.6 (12b-C): forgot-password request + the reset page's token+password submit.
  assert.equal(isAllowedUpstreamPath("POST", "/auth/forgot-password"), true);
  assert.equal(isAllowedUpstreamPath("POST", "/auth/reset"), true);
  // T15.9.2/T15.9.5: the forced-change page's own submit.
  assert.equal(isAllowedUpstreamPath("POST", "/auth/change-password"), true);
  // T13.2.9: the admin dashboard.
  assert.equal(isAllowedUpstreamPath("GET", "/admin/features"), true);
  assert.equal(isAllowedUpstreamPath("GET", "/admin/metrics"), true);
  assert.equal(isAllowedUpstreamPath("GET", "/admin/latency"), true);
  assert.equal(isAllowedUpstreamPath("GET", "/admin/eval"), true);
  assert.equal(isAllowedUpstreamPath("GET", "/admin/erasure"), true);
  assert.equal(isAllowedUpstreamPath("GET", "/admin/stream"), true);
  // T15.3.6 (15-C-fix): the audit panel's own read.
  assert.equal(isAllowedUpstreamPath("GET", "/admin/audit/events"), true);
  assert.equal(isAllowedUpstreamPath("POST", "/admin/erasure/abc-123/purge-now"), true);
  assert.equal(isAllowedUpstreamPath("POST", "/admin/erasure/abc-123/retry"), true);
  assert.equal(isAllowedUpstreamPath("POST", "/admin/users/erase"), true);
  // T15.9.2/T15.9.4/T15.9.5 (DEC-072 = E1 + D1): admin-created accounts + invite links.
  assert.equal(isAllowedUpstreamPath("POST", "/admin/users"), true);
  assert.equal(isAllowedUpstreamPath("POST", "/admin/invites"), true);
  assert.equal(isAllowedUpstreamPath("GET", "/admin/invites"), true);
  assert.equal(isAllowedUpstreamPath("POST", "/admin/invites/abc-123/revoke"), true);
  // T13.3.5 (13-D, local only): the defence lab's routes.
  assert.equal(isAllowedUpstreamPath("POST", "/admin/lab/run"), true);
  // DEBT-073: the per-probe "Run probe" button (adminLabRunProbe).
  assert.equal(isAllowedUpstreamPath("POST", "/admin/lab/run/sql-injection"), true);
  assert.equal(isAllowedUpstreamPath("GET", "/admin/lab/runs"), true);
});

test("the admin allow-list is /admin/* only -- no wider (T13.2.9)", () => {
  assert.equal(isAllowedUpstreamPath("GET", "/admin"), false);
  assert.equal(isAllowedUpstreamPath("GET", "/admin/users"), false);
  assert.equal(isAllowedUpstreamPath("DELETE", "/admin/users/erase"), false);
  assert.equal(isAllowedUpstreamPath("POST", "/admin/erasure/abc-123/delete-forever"), false);
  assert.equal(isAllowedUpstreamPath("GET", "/admin/erasure/abc-123/purge-now"), false);
});

test("never /metrics, /docs, /redoc or /openapi.json, whatever the method", () => {
  for (const path of ["/metrics", "/docs", "/redoc", "/openapi.json"]) {
    for (const method of ["GET", "POST"]) {
      assert.equal(isAllowedUpstreamPath(method, path), false, `${method} ${path}`);
    }
  }
});

test("a listed path with the wrong method is refused", () => {
  assert.equal(isAllowedUpstreamPath("DELETE", "/auth/me"), false);
  assert.equal(isAllowedUpstreamPath("POST", "/conversations"), false);
  // T12.4.5: the old GET-consumes-the-token shape is gone -- a mail scanner pre-fetching
  // the frontend's /verify?token=... page can no longer reach a GET that would consume it.
  assert.equal(isAllowedUpstreamPath("GET", "/auth/verify"), false);
});

test("a GET of /auth/reset or /auth/forgot-password is refused (POST-only)", () => {
  assert.equal(isAllowedUpstreamPath("GET", "/auth/reset"), false);
  assert.equal(isAllowedUpstreamPath("GET", "/auth/forgot-password"), false);
});

test("the bare /chat route (legacy, non-stream) is not on the BFF allow-list", () => {
  assert.equal(isAllowedUpstreamPath("POST", "/chat"), false);
});

test("an unknown path is a 404 by construction, not a special case", () => {
  assert.equal(isAllowedUpstreamPath("GET", "/anything/else"), false);
});

// T15.10.1 (DEC-076): the dummy feature's own BFF fragment (bffRoutesFeatures.ts), stage
// "dormant" -- refused in the normal (previewAll=false) shape, allowed in preview-all.
test("a dormant feature-route fragment is refused in the normal shape", () => {
  assert.equal(isAllowedUpstreamPath("GET", "/dummy-feature/ping"), false);
  assert.equal(isAllowedUpstreamPath("GET", "/dummy-feature/ping", false), false);
});

test("a dormant feature-route fragment is allowed in the preview-all shape", () => {
  assert.equal(isAllowedUpstreamPath("GET", "/dummy-feature/ping", true), true);
});

// --- DEBT-073: a GENERATED guard tying lib/api.ts to this allow-list ----------------------
//
// The gap DEBT-073 recorded (twice: the lab per-probe route, then 15-B's own three new
// routes) was never a missing fact anyone could have hand-typed correctly -- it was a new
// api.ts call that nobody remembered to ALSO add here. A hand-maintained list of "every path
// api.ts calls" (like the test above) can drift the same way again. This block instead
// EXECUTES every network-reaching export of api.ts with a mocked `fetch` and reads back the
// real (method, upstream path) each one used, so the comparison is against the actual code,
// not a second hand-typed copy of it.

interface CapturedCall {
  method: string;
  path: string; // upstream path, no "/api" prefix
}

function stripApiPrefix(url: string): string {
  assert.ok(url.startsWith("/api"), `expected a relative /api/... BFF path, got "${url}"`);
  return url.slice(4) || "/";
}

/** Runs `invoke`, capturing the single upstream (method, path) its mocked `fetch` used. */
async function captureRoute(invoke: () => Promise<unknown>): Promise<CapturedCall> {
  const calls: CapturedCall[] = [];
  const original = globalThis.fetch;
  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    calls.push({
      method: (init?.method ?? "GET").toUpperCase(),
      path: stripApiPrefix(String(url)),
    });
    // A generic always-OK response: this guard only cares which (method, path) was used,
    // never the parsed result -- whatever happens to the Promise afterwards is swallowed
    // below.
    return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  try {
    await invoke();
  } catch {
    // Downstream parsing/typing of the generic stub response is irrelevant here -- the
    // fetch call itself (captured above) already happened before any of that could matter.
  } finally {
    globalThis.fetch = original;
  }
  assert.equal(calls.length, 1, "expected exactly one fetch call for this invocation");
  return calls[0];
}

// Every api.ts export that reaches the BFF, paired with one representative, valid-shaped
// invocation. Deliberately explicit, not auto-derived from the function signature: the test
// right below this table fails CLOSED (not silently skips) the moment api.ts exports a new
// callable that isn't listed in EITHER this table or NON_ROUTE_EXPORTS, so an export added
// here without ever being wired into one of the two is impossible to miss.
const ROUTE_CALLS: Record<string, () => Promise<unknown>> = {
  register: () => api.register("new@example.test", "a-password"),
  login: () => api.login("new@example.test", "a-password"),
  logout: () => api.logout(),
  me: () => api.me(),
  resendVerification: () => api.resendVerification("new@example.test"),
  verifyEmail: () => api.verifyEmail("a-token"),
  confirmPasswordReset: () => api.confirmPasswordReset("a-token", "a-new-password"),
  forgotPassword: () => api.forgotPassword("new@example.test"),
  deleteAccount: () => api.deleteAccount(),
  changePassword: () => api.changePassword("a-new-password"),
  listSessions: () => api.listSessions(),
  logoutEverywhere: () => api.logoutEverywhere(),
  isAdmin: () => api.isAdmin(),
  mfaEnroll: () => api.mfaEnroll(),
  mfaConfirm: () => api.mfaConfirm("123456"),
  mfaStepUp: () => api.mfaStepUp("123456"),
  adminPing: () => api.adminPing(),
  adminFeatures: () => api.adminFeatures(),
  adminMetrics: () => api.adminMetrics(),
  adminLatency: () => api.adminLatency(),
  adminEval: () => api.adminEval(),
  adminErasure: () => api.adminErasure(),
  adminAuditEvents: () => api.adminAuditEvents(),
  adminErasurePurgeNow: () => api.adminErasurePurgeNow("req-1"),
  adminErasureRetry: () => api.adminErasureRetry("req-1"),
  adminEraseUser: () => api.adminEraseUser("new@example.test", "ERASE"),
  adminCreateUser: () => api.adminCreateUser("new@example.test"),
  adminCreateInvite: () => api.adminCreateInvite(72),
  adminListInvites: () => api.adminListInvites(),
  adminRevokeInvite: () => api.adminRevokeInvite("invite-1"),
  adminLabRun: () => api.adminLabRun(),
  adminLabRunProbe: () => api.adminLabRunProbe("sql-injection"),
  adminLabRuns: () => api.adminLabRuns(),
  // T15.14.2 (block 15-switches-fe): emergency switches + feature rollout.
  adminSwitchesList: () => api.adminSwitchesList(),
  adminSetSwitch: () =>
    api.adminSetSwitch({ switch_id: "chat:pause_all", category: "chat", mode: "on" }),
  adminClearSwitch: () => api.adminClearSwitch("chat:pause_all"),
  listConversations: () => api.listConversations(),
  getConversation: () => api.getConversation("conv-1"),
  renameConversation: () => api.renameConversation("conv-1", "new title"),
  deleteConversation: () => api.deleteConversation("conv-1"),
  streamChat: () => api.streamChat({ question: "hi" }, {}),
};

// api.ts exports that exist but never reach the BFF: a pure helper, the error class, and a
// plain string constant (the last would already be filtered out below by its runtime type,
// listed anyway for completeness).
const NON_ROUTE_EXPORTS = new Set([
  "readCookie",
  "ApiError",
  "CSRF_COOKIE_NAME",
  // T15.9.5: a pure classifier over an already-thrown ApiError -- never itself calls fetch.
  "isForcedPasswordChangeError",
  // T15.10.1 (DEC-076): the generic, parameterised primitive every call above actually goes
  // through -- exported so a future feature's OWN API-client file can reuse it, never
  // itself a "route" with a single representative call this guard could capture.
  "request",
]);

test("DEBT-073 guard, part 1: every callable api.ts export is accounted for (fail-closed)", () => {
  const callable = Object.keys(api).filter(
    (k) => typeof (api as unknown as Record<string, unknown>)[k] === "function",
  );
  for (const name of callable) {
    assert.ok(
      name in ROUTE_CALLS || NON_ROUTE_EXPORTS.has(name),
      `lib/api.ts exports a callable "${name}" this guard does not know about -- add it to ` +
        `ROUTE_CALLS (it calls the BFF) or NON_ROUTE_EXPORTS (it never does) in bffRoutes.test.ts`,
    );
  }
  // Non-vacuous: this suite must know about a real, non-trivial number of actual routes --
  // never pass by accident because ROUTE_CALLS silently became empty.
  assert.ok(Object.keys(ROUTE_CALLS).length >= 25, "ROUTE_CALLS looks suspiciously small");
});

test("DEBT-073 guard, part 2: every route lib/api.ts actually calls is on the BFF allow-list", async () => {
  const seen: string[] = [];
  for (const [name, invoke] of Object.entries(ROUTE_CALLS)) {
    const call = await captureRoute(invoke);
    seen.push(`${call.method} ${call.path}`);
    assert.ok(
      isAllowedUpstreamPath(call.method, call.path),
      `api.ts's ${name}() calls ${call.method} ${call.path}, which is NOT on bffRoutes.ts's allow-list`,
    );
  }
  // Non-vacuous + regression guard: the extracted list must be non-empty and include the
  // exact routes DEBT-073 was opened about, so a refactor that silently stopped calling any
  // of them (or a revert of this fix) cannot pass by accident.
  assert.ok(seen.length >= 25, "the extracted route list looks suspiciously small");
  assert.ok(seen.includes("GET /account/sessions"));
  assert.ok(seen.includes("POST /account/sessions/logout-everywhere"));
  assert.ok(seen.includes("GET /account/is-admin"));
  assert.ok(seen.includes("POST /admin/lab/run/sql-injection"));
  // T15.9.5: the access-modes routes this block added.
  assert.ok(seen.includes("POST /auth/change-password"));
  assert.ok(seen.includes("POST /admin/users"));
  assert.ok(seen.includes("POST /admin/invites"));
  assert.ok(seen.includes("GET /admin/invites"));
  assert.ok(seen.includes("POST /admin/invites/invite-1/revoke"));
  // T15.14.2: the switches routes this block added.
  assert.ok(seen.includes("GET /admin/switches"));
  assert.ok(seen.includes("POST /admin/switches"));
  assert.ok(seen.includes("DELETE /admin/switches/chat%3Apause_all"));
});

test("DEBT-073 guard, negative control: an unlisted path is refused (proves the guard above is not vacuous)", () => {
  // If isAllowedUpstreamPath always returned true, part 2 above would pass for the wrong
  // reason. This proves it genuinely discriminates.
  assert.equal(isAllowedUpstreamPath("GET", "/account/definitely-not-a-real-route"), false);
  // The dead code this same fix deleted (adminAlerts -> GET /admin/alerts) must never have
  // been, and still is not, allow-listed.
  assert.equal(isAllowedUpstreamPath("GET", "/admin/alerts"), false);
});

// --- DA-dsar-export-1: the same DEBT-073 guard, one file over ------------------------------
//
// `bffRoutesFeatures.ts`'s own header comment names a future feature's own
// `frontend/lib/api/<feature>.ts` client file as the exact pattern `frontend/lib/api/
// dataExport.ts` follows -- but the DEBT-073 guard above only ever introspects `api.ts`
// itself, so a later path/method typo in either `dataExport.ts` or its
// `DATA_EXPORT_ROUTES` fragment could silently 404 the feature once launched, with nothing
// here catching it. Same two-part shape as the guard above, scoped to this one feature file,
// run with `previewAll=true` since its routes are `stage: "dormant"` (fails on the old code:
// before this test existed, nothing tied the two files together at all).

const DATA_EXPORT_ROUTE_CALLS: Record<string, () => Promise<unknown>> = {
  requestDataExport: () => dataExportApi.requestDataExport(),
  dataExportStatus: () => dataExportApi.dataExportStatus(),
};

const DATA_EXPORT_NON_ROUTE_EXPORTS = new Set([
  // Builds a URL string for the browser's own navigation (a real file download) -- never
  // calls fetch itself; checked separately below instead of through captureRoute().
  "dataExportDownloadUrl",
]);

test("DA-dsar-export-1 guard, part 1: every callable dataExport.ts export is accounted for (fail-closed)", () => {
  const callable = Object.keys(dataExportApi).filter(
    (k) => typeof (dataExportApi as unknown as Record<string, unknown>)[k] === "function",
  );
  for (const name of callable) {
    assert.ok(
      name in DATA_EXPORT_ROUTE_CALLS || DATA_EXPORT_NON_ROUTE_EXPORTS.has(name),
      `lib/api/dataExport.ts exports a callable "${name}" this guard does not know about -- ` +
        "add it to DATA_EXPORT_ROUTE_CALLS (it calls the BFF) or DATA_EXPORT_NON_ROUTE_EXPORTS " +
        "(it never does) in bffRoutes.test.ts",
    );
  }
});

test(
  "DA-dsar-export-1 guard, part 2: every route lib/api/dataExport.ts actually calls is on " +
    "bffRoutesFeatures.ts's DATA_EXPORT_ROUTES allow-list (previewAll=true), and stays " +
    "refused while dormant (previewAll=false)",
  async () => {
    const seen: string[] = [];
    for (const [name, invoke] of Object.entries(DATA_EXPORT_ROUTE_CALLS)) {
      const call = await captureRoute(invoke);
      seen.push(`${call.method} ${call.path}`);
      assert.ok(
        isAllowedUpstreamPath(call.method, call.path, true),
        `dataExport.ts's ${name}() calls ${call.method} ${call.path}, which is NOT on ` +
          "bffRoutesFeatures.ts's DATA_EXPORT_ROUTES allow-list (previewAll=true)",
      );
      assert.equal(
        isAllowedUpstreamPath(call.method, call.path, false),
        false,
        `${name}()'s route must stay refused in the normal (non-preview) shape while dormant`,
      );
    }
    assert.ok(seen.length === 2, "DATA_EXPORT_ROUTE_CALLS looks suspiciously small/large");
    assert.ok(seen.includes("POST /account/export"));
    assert.ok(seen.includes("GET /account/export/status"));
  },
);

test(
  "DA-dsar-export-1 guard, part 3: dataExportDownloadUrl's own path is on the DATA_EXPORT_ROUTES " +
    "allow-list (previewAll=true), and stays refused while dormant (previewAll=false)",
  () => {
    const url = dataExportApi.dataExportDownloadUrl("a-token");
    const path = stripApiPrefix(url.split("?")[0]);
    assert.ok(
      isAllowedUpstreamPath("GET", path, true),
      `dataExportDownloadUrl()'s path "${path}" is NOT on bffRoutesFeatures.ts's ` +
        "DATA_EXPORT_ROUTES allow-list (previewAll=true)",
    );
    assert.equal(isAllowedUpstreamPath("GET", path, false), false);
  },
);

// --- T15.13.2 (block 15-stream-fe): the same DEBT-073-style guard, for lib/api/stream.ts ---
//
// Same reasoning as the dataExport guard above, scoped to streaming v2's three routes --
// `runStreamV2` is excluded from ROUTE_CALLS (it orchestrates a reconnect LOOP over
// `openStreamEvents`, never itself a single route call; same role `request` plays in the
// first guard above), but the three actual route-calling exports are each captured and
// checked against `bffRoutesFeatures.ts`'s `STREAM_V2_ROUTES` fragment.

const STREAM_V2_ROUTE_CALLS: Record<string, () => Promise<unknown>> = {
  startStreamChat: () => streamApi.startStreamChat({ question: "hi" }),
  stopStreamTask: () => streamApi.stopStreamTask("task-1"),
  openStreamEvents: () => streamApi.openStreamEvents("task-1", 0),
};

const STREAM_V2_NON_ROUTE_EXPORTS = new Set([
  // Orchestrates a reconnect loop over `openStreamEvents` -- not itself a single route call.
  "runStreamV2",
]);

test("T15.13.2 guard, part 1: every callable lib/api/stream.ts export is accounted for (fail-closed)", () => {
  const callable = Object.keys(streamApi).filter(
    (k) => typeof (streamApi as unknown as Record<string, unknown>)[k] === "function",
  );
  for (const name of callable) {
    assert.ok(
      name in STREAM_V2_ROUTE_CALLS || STREAM_V2_NON_ROUTE_EXPORTS.has(name),
      `lib/api/stream.ts exports a callable "${name}" this guard does not know about -- add ` +
        "it to STREAM_V2_ROUTE_CALLS (it calls the BFF) or STREAM_V2_NON_ROUTE_EXPORTS " +
        "(it never does) in bffRoutes.test.ts",
    );
  }
});

test(
  "T15.13.2 guard, part 2: every route lib/api/stream.ts actually calls is on " +
    "bffRoutesFeatures.ts's STREAM_V2_ROUTES allow-list (previewAll=true), and stays " +
    "refused while dormant (previewAll=false)",
  async () => {
    const seen: string[] = [];
    for (const [name, invoke] of Object.entries(STREAM_V2_ROUTE_CALLS)) {
      const call = await captureRoute(invoke);
      seen.push(`${call.method} ${call.path}`);
      assert.ok(
        isAllowedUpstreamPath(call.method, call.path, true),
        `stream.ts's ${name}() calls ${call.method} ${call.path}, which is NOT on ` +
          "bffRoutesFeatures.ts's STREAM_V2_ROUTES allow-list (previewAll=true)",
      );
      assert.equal(
        isAllowedUpstreamPath(call.method, call.path, false),
        false,
        `${name}()'s route must stay refused in the normal (non-preview) shape while dormant`,
      );
    }
    assert.ok(seen.length === 3, "STREAM_V2_ROUTE_CALLS looks suspiciously small/large");
    assert.ok(seen.includes("POST /stream/v2/chat"));
    assert.ok(seen.includes("POST /stream/v2/task-1/stop"));
    assert.ok(seen.includes("GET /stream/v2/task-1"));
  },
);

// --- T17.3b.6 (block docgen-bucket): the same DEBT-073-style guard, for lib/api/docBucket.ts
//
// Same reasoning as the dataExport/stream guards above, scoped to the two admin doc-bucket
// routes -- `previewAll=true` since they are `stage: "dormant"` (fails on the old code:
// before this test existed, nothing tied `docBucket.ts` to `bffRoutesFeatures.ts` at all).

const DOC_BUCKET_ROUTE_CALLS: Record<string, () => Promise<unknown>> = {
  adminDocBucketGet: () => docBucketApi.adminDocBucketGet("user-1"),
  adminDocBucketSet: () =>
    docBucketApi.adminDocBucketSet("user-1", "web", { capacity: 5, refill_seconds: 60 }),
};

test(
  "T17.3b.6 guard, part 1: every callable docBucket.ts export is accounted for (fail-closed)",
  () => {
    const callable = Object.keys(docBucketApi).filter(
      (k) => typeof (docBucketApi as unknown as Record<string, unknown>)[k] === "function",
    );
    for (const name of callable) {
      assert.ok(
        name in DOC_BUCKET_ROUTE_CALLS,
        `lib/api/docBucket.ts exports a callable "${name}" this guard does not know about -- ` +
          "add it to DOC_BUCKET_ROUTE_CALLS in bffRoutes.test.ts",
      );
    }
  },
);

test(
  "T17.3b.6 guard, part 2: every route lib/api/docBucket.ts actually calls is on " +
    "bffRoutesFeatures.ts's DOC_BUCKET_ROUTES allow-list (previewAll=true), and stays " +
    "refused while dormant (previewAll=false)",
  async () => {
    const seen: string[] = [];
    for (const [name, invoke] of Object.entries(DOC_BUCKET_ROUTE_CALLS)) {
      const call = await captureRoute(invoke);
      seen.push(`${call.method} ${call.path}`);
      assert.ok(
        isAllowedUpstreamPath(call.method, call.path, true),
        `docBucket.ts's ${name}() calls ${call.method} ${call.path}, which is NOT on ` +
          "bffRoutesFeatures.ts's DOC_BUCKET_ROUTES allow-list (previewAll=true)",
      );
      assert.equal(
        isAllowedUpstreamPath(call.method, call.path, false),
        false,
        `${name}()'s route must stay refused in the normal (non-preview) shape while dormant`,
      );
    }
    assert.ok(seen.length === 2, "DOC_BUCKET_ROUTE_CALLS looks suspiciously small/large");
    assert.ok(seen.includes("GET /admin/doc-bucket/user-1"));
    assert.ok(seen.includes("PUT /admin/doc-bucket/user-1/web"));
  },
);

// --- L2 (security review 2026-12-22): every allow-listed BFF route exists in the backend --
//
// The opposite direction of `backend/tests/security/test_bff_parity.py`'s own check (that
// file's header comment explains why this is two self-contained checks, one per language,
// rather than one shared fixture: CI runs the backend and frontend test jobs on SEPARATE
// runners with no shared filesystem). This file's own `ALLOWED_ROUTES`/`allowedFeatureRoutes`
// ARE the allow-list here, so this direction only needs a hand-kept mirror of the BACKEND's
// routes (every entry below exists today -- see the enumeration this block's senior ran
// against `create_app(preview_all=True)` with `LAB_ENABLED=true`, same widest shape as the
// Python side) to check against, never the reverse.

interface BackendRouteExample {
  method: string;
  path: string; // a concrete, slash-free path -- "{param}"-style segments already substituted
}

// Keep in sync with backend/tests/security/test_bff_parity.py's own
// `_user_reachable_backend_routes` (same widest shape: preview_all=True + LAB_ENABLED=true).
const BACKEND_ROUTES: readonly BackendRouteExample[] = [
  { method: "DELETE", path: "/account" },
  { method: "DELETE", path: "/admin/switches/chat:pause_all" },
  { method: "DELETE", path: "/conversations/conv-1" },
  { method: "GET", path: "/account/export/download" },
  { method: "GET", path: "/account/export/status" },
  { method: "GET", path: "/account/inactivity-notice" },
  { method: "GET", path: "/account/is-admin" },
  { method: "GET", path: "/account/sessions" },
  // GET /admin/alerts is NOT here on purpose -- see bffRoutes.ts's own L2 comment and the
  // negative control right below this table: it is excluded with a reason, not allow-listed.
  { method: "GET", path: "/admin/audit/events" },
  { method: "GET", path: "/admin/doc-bucket/user-1" },
  { method: "GET", path: "/admin/erasure" },
  { method: "GET", path: "/admin/eval" },
  { method: "GET", path: "/admin/features" },
  { method: "GET", path: "/admin/inactive/accounts" },
  { method: "GET", path: "/admin/invites" },
  { method: "GET", path: "/admin/lab/runs" },
  { method: "GET", path: "/admin/latency" },
  { method: "GET", path: "/admin/metrics" },
  { method: "GET", path: "/admin/ping" },
  { method: "GET", path: "/admin/requests" },
  { method: "GET", path: "/admin/stream" },
  { method: "GET", path: "/admin/switches" },
  { method: "GET", path: "/auth/me" },
  { method: "GET", path: "/conversations" },
  { method: "GET", path: "/conversations/conv-1" },
  { method: "GET", path: "/dummy-feature/ping" },
  { method: "GET", path: "/me/features" },
  { method: "GET", path: "/stream/v2/task-1" },
  // /health, /health/ready, /wake are NOT here either -- served by their own dedicated BFF
  // route files (app/api/health/route.ts, app/api/health/live/route.ts, app/api/wake/
  // route.ts), never through the generic catch-all this allow-list guards.
  { method: "PATCH", path: "/conversations/conv-1" },
  { method: "POST", path: "/account/export" },
  { method: "POST", path: "/account/mfa/confirm" },
  { method: "POST", path: "/account/mfa/enroll" },
  { method: "POST", path: "/account/mfa/step-up" },
  { method: "POST", path: "/account/sessions/logout-everywhere" },
  { method: "POST", path: "/admin/erasure/req-1/purge-now" },
  { method: "POST", path: "/admin/erasure/req-1/retry" },
  { method: "POST", path: "/admin/inactive/accounts/user-1/reactivate" },
  { method: "POST", path: "/admin/invites" },
  { method: "POST", path: "/admin/invites/invite-1/revoke" },
  { method: "POST", path: "/admin/lab/run" },
  { method: "POST", path: "/admin/lab/run/sql-injection" },
  { method: "POST", path: "/admin/requests/req-1/actions" },
  { method: "POST", path: "/admin/switches" },
  { method: "POST", path: "/admin/users" },
  { method: "POST", path: "/admin/users/erase" },
  { method: "POST", path: "/auth/change-password" },
  { method: "POST", path: "/auth/forgot-password" },
  { method: "POST", path: "/auth/login" },
  { method: "POST", path: "/auth/logout" },
  { method: "POST", path: "/auth/register" },
  { method: "POST", path: "/auth/resend-verification" },
  { method: "POST", path: "/auth/reset" },
  { method: "POST", path: "/auth/verify" },
  { method: "POST", path: "/chat/stream" },
  { method: "POST", path: "/csp-report" },
  { method: "POST", path: "/stream/v2/chat" },
  { method: "POST", path: "/stream/v2/task-1/stop" },
  { method: "PUT", path: "/admin/doc-bucket/user-1/web" },
];

test("L2: every allow-listed BFF route (ALLOWED_ROUTES + feature routes, previewAll=true) matches a real backend route", () => {
  // Non-vacuous floor, same style as the DEBT-073 guard above.
  assert.ok(BACKEND_ROUTES.length >= 50, "BACKEND_ROUTES looks suspiciously small");
  const uncovered: string[] = [];
  for (const route of ALLOWED_ROUTES) {
    const covered = BACKEND_ROUTES.some(
      (backend) => backend.method === route.method && route.pattern.test(backend.path),
    );
    if (!covered) uncovered.push(`${route.method} ${route.pattern}`);
  }
  for (const route of allowedFeatureRoutes(true)) {
    const covered = BACKEND_ROUTES.some(
      (backend) => backend.method === route.method && route.pattern.test(backend.path),
    );
    if (!covered) uncovered.push(`${route.method} ${route.pattern} (feature, stage=${route.stage})`);
  }
  assert.deepEqual(uncovered, [], "these BFF allow-list entries match no real backend route");
});

test("L2: a BFF entry with no matching backend route is caught (proves the guard above is not vacuous)", () => {
  const phantom: AllowedRoute = { method: "GET", pattern: /^\/this\/route\/does\/not\/exist$/ };
  const covered = BACKEND_ROUTES.some(
    (backend) => phantom.method === backend.method && phantom.pattern.test(backend.path),
  );
  assert.equal(covered, false);
});

test("L2: GET /admin/alerts stays deliberately excluded, not allow-listed (admin UI reads /admin/features instead)", () => {
  assert.equal(isAllowedUpstreamPath("GET", "/admin/alerts"), false);
  assert.equal(
    BACKEND_ROUTES.some((r) => r.method === "GET" && r.path === "/admin/alerts"),
    false,
    "BACKEND_ROUTES must not list /admin/alerts either -- it is excluded, not forgotten",
  );
});
