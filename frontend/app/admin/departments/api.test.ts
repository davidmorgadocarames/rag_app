// Same DEBT-073 discipline as lib/bffRoutes.test.ts's "every route lib/api.ts actually
// calls is on the BFF allow-list" guard, scoped to this page's own api.ts (a SEPARATE file,
// T15.10.1 -- lib/bffRoutes.test.ts's own guard only ever walks lib/api.ts's exports, so it
// cannot see these).

import assert from "node:assert/strict";
import { test } from "node:test";

// Relative, not "@/..." -- these .test.ts files run through bare `node --test` (package.json
// "test" script), which does not resolve tsconfig path aliases (only Next.js's own bundler
// does); every OTHER *.test.ts in this repo already sticks to relative imports for the
// same reason.
import { isAllowedUpstreamPath } from "../../../lib/bffRoutes.ts";

import {
  adminApproveDepartment,
  adminAssignDepartment,
  adminListDepartments,
  adminListUsers,
  adminRemoveDepartment,
} from "./api.ts";

interface CapturedRoute {
  method: string;
  path: string;
}

async function captureRoute(invoke: () => Promise<unknown>): Promise<CapturedRoute> {
  const originalFetch = globalThis.fetch;
  let captured: CapturedRoute | null = null;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input.toString();
    captured = { method: (init?.method ?? "GET").toUpperCase(), path: url.replace(/^\/api/, "") };
    return new Response(JSON.stringify({}), { status: 200 });
  }) as typeof fetch;
  try {
    await invoke();
  } finally {
    globalThis.fetch = originalFetch;
  }
  assert.ok(captured, "the call never reached fetch at all");
  return captured as CapturedRoute;
}

const ROUTE_CALLS: Record<string, () => Promise<unknown>> = {
  adminListDepartments: () => adminListDepartments(),
  adminListUsers: () => adminListUsers(),
  adminAssignDepartment: () => adminAssignDepartment("user-1", "dept-1"),
  adminApproveDepartment: () => adminApproveDepartment("user-1", "dept-1"),
  adminRemoveDepartment: () => adminRemoveDepartment("user-1", "dept-1"),
};

test("every route this page's api.ts calls is on the BFF allow-list", async () => {
  const seen: string[] = [];
  for (const [name, invoke] of Object.entries(ROUTE_CALLS)) {
    const call = await captureRoute(invoke);
    seen.push(`${call.method} ${call.path}`);
    assert.ok(
      isAllowedUpstreamPath(call.method, call.path),
      `${name}() calls ${call.method} ${call.path}, which is NOT on bffRoutes.ts's allow-list`,
    );
  }
  assert.deepEqual(seen.sort(), [
    "DELETE /admin/users/user-1/departments/dept-1",
    "GET /admin/departments",
    "GET /admin/users",
    "POST /admin/users/user-1/departments",
    "POST /admin/users/user-1/departments/dept-1/approve",
  ]);
});
