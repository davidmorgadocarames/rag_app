import assert from "node:assert/strict";
import { test } from "node:test";

import { isAllowedUpstreamPath } from "./bffRoutes.ts";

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
  // T13.2.9: the admin dashboard.
  assert.equal(isAllowedUpstreamPath("GET", "/admin/features"), true);
  assert.equal(isAllowedUpstreamPath("GET", "/admin/metrics"), true);
  assert.equal(isAllowedUpstreamPath("GET", "/admin/latency"), true);
  assert.equal(isAllowedUpstreamPath("GET", "/admin/eval"), true);
  assert.equal(isAllowedUpstreamPath("GET", "/admin/erasure"), true);
  assert.equal(isAllowedUpstreamPath("GET", "/admin/stream"), true);
  assert.equal(isAllowedUpstreamPath("POST", "/admin/erasure/abc-123/purge-now"), true);
  assert.equal(isAllowedUpstreamPath("POST", "/admin/erasure/abc-123/retry"), true);
  assert.equal(isAllowedUpstreamPath("POST", "/admin/users/erase"), true);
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
