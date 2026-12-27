// The BFF's explicit route allow-list (P12-D1, T12.1.5): today's backend routes only. Never
// /metrics, /docs, /redoc, /openapi.json -- anything not listed here is a 404, by
// construction (there is no catch-all "forward everything" branch).
//
// Plain TypeScript, no Next.js imports, so `node --test` can exercise it directly.
//
// T15.10.1 (DEC-076): `ALLOWED_ROUTES` below stays the fixed, always-on list of every
// CURRENTLY LAUNCHED route (unchanged by this block -- no behaviour change). A future
// feature's OWN BFF route fragment is a NEW entry in `./bffRoutesFeatures.ts` (imported
// once, below, for its registration side effect) rather than an edit here -- see that
// file's own header comment.

import { allowedFeatureRoutes } from "./bffRoutesFeatures.ts";
import { type Stage } from "./stage.ts";

// T15.11.3 (15-H-containers): server-only guard -- see bffConfig.ts's own comment for the
// full reasoning. This file's own allow-list is not itself a secret, but it is part of the
// BFF's trust boundary and must only ever run server-side like every other bff*.ts module.
if (typeof window !== "undefined") {
  throw new Error("bffRoutes.ts is server-only and must never run in the browser");
}

export interface AllowedRoute {
  method: string;
  pattern: RegExp;
}

export interface FeatureRoute extends AllowedRoute {
  stage: Stage;
}

export const ALLOWED_ROUTES: readonly AllowedRoute[] = [
  { method: "POST", pattern: /^\/auth\/register$/ },
  { method: "POST", pattern: /^\/auth\/login$/ },
  // T15.24.1 (ASVS V6.3.3, DEC-156 Q1): the second step of a login for an account that
  // already has MFA enabled -- reached only with the cookie /auth/login itself just set.
  { method: "POST", pattern: /^\/auth\/login\/mfa$/ },
  { method: "POST", pattern: /^\/auth\/logout$/ },
  { method: "GET", pattern: /^\/auth\/me$/ },
  // T12.4.5: POST now (body token), not a GET query param -- a mail scanner pre-fetching
  // the /verify?token=... page's own GET can never consume the token any more.
  { method: "POST", pattern: /^\/auth\/verify$/ },
  { method: "POST", pattern: /^\/auth\/resend-verification$/ },
  // T12.4.6 (12b-C): forgot-password request + the reset page's token+password submit.
  { method: "POST", pattern: /^\/auth\/forgot-password$/ },
  { method: "POST", pattern: /^\/auth\/reset$/ },
  // T15.9.2/T15.9.5: the authenticated counterpart of /auth/reset -- a forced-change session
  // uses this to unblock itself.
  { method: "POST", pattern: /^\/auth\/change-password$/ },
  { method: "DELETE", pattern: /^\/account$/ },
  { method: "POST", pattern: /^\/chat\/stream$/ },
  { method: "GET", pattern: /^\/conversations$/ },
  { method: "GET", pattern: /^\/conversations\/[^/]+$/ },
  { method: "PATCH", pattern: /^\/conversations\/[^/]+$/ },
  { method: "DELETE", pattern: /^\/conversations\/[^/]+$/ },
  // T12.2.2/E5: the CSP violation reporter -- unauthenticated, no session, explicitly
  // CSRF-exempt on the backend (rag_app.csp_report); still only ever POST.
  { method: "POST", pattern: /^\/csp-report$/ },
  // Admin MFA (T12.3.4/T12.3.5, code written in 12b-A -- frontend verification is Phase 2):
  // the backend itself still gates every one of these with rag_app.authz (permission map +
  // MFA step-up) -- the allow-list only decides what reaches the backend at all.
  { method: "POST", pattern: /^\/account\/mfa\/enroll$/ },
  { method: "POST", pattern: /^\/account\/mfa\/confirm$/ },
  { method: "POST", pattern: /^\/account\/mfa\/step-up$/ },
  // T15.2.1/T15.2.2/T15.2.10 (DEBT-073): the session-lifecycle + role-probe routes 15-B
  // added on the backend never made it into this allow-list -- the same class of gap this
  // file's own header comment warns about ("anything not listed here is a 404, by
  // construction").
  { method: "GET", pattern: /^\/account\/sessions$/ },
  { method: "POST", pattern: /^\/account\/sessions\/logout-everywhere$/ },
  { method: "GET", pattern: /^\/account\/is-admin$/ },
  { method: "GET", pattern: /^\/admin\/ping$/ },
  // T13.2.9: the admin dashboard -- `/admin/*` ONLY (never a wider prefix; each route is
  // still its own explicit entry here, matching this file's own rule that nothing reaches
  // the backend without being named). The backend gates every one of these with
  // require_permission_and_mfa (admin:read / admin:users) -- this allow-list only decides
  // what reaches it at all, same as the MFA routes above.
  { method: "GET", pattern: /^\/admin\/features$/ },
  { method: "GET", pattern: /^\/admin\/metrics$/ },
  { method: "GET", pattern: /^\/admin\/latency$/ },
  { method: "GET", pattern: /^\/admin\/eval$/ },
  { method: "GET", pattern: /^\/admin\/erasure$/ },
  { method: "GET", pattern: /^\/admin\/stream$/ },
  // T15.3.6 (15-C-fix): the audit panel's own read.
  { method: "GET", pattern: /^\/admin\/audit\/events$/ },
  // L2 (security review 2026-12-22): `GET /admin/alerts` exists on the backend but is
  // DELIBERATELY not allow-listed here -- the admin dashboard reads alerts via
  // `GET /admin/features` instead (`rag_app.api.admin.admin_alerts`'s own docstring,
  // DA-13-E-2), so this route is kept as a stand-alone API/CLI-only read. See
  // `backend/tests/security/test_bff_parity.py`'s `EXCLUDED_BACKEND_ROUTES` for the
  // parity check this explicit exclusion satisfies, and the negative-control assertion
  // already in `bffRoutes.test.ts` just below.
  { method: "POST", pattern: /^\/admin\/erasure\/[^/]+\/purge-now$/ },
  { method: "POST", pattern: /^\/admin\/erasure\/[^/]+\/retry$/ },
  { method: "POST", pattern: /^\/admin\/users\/erase$/ },
  // T15.9.2/T15.9.4/T15.9.5 (DEC-072 = E1 + D1): admin-created accounts + one-time invite
  // links -- each still its own explicit entry here, same discipline as every other admin
  // route (the backend gates every one of these with admin:users + step-up + CSRF; this
  // allow-list only decides what reaches it at all).
  { method: "POST", pattern: /^\/admin\/users$/ },
  { method: "POST", pattern: /^\/admin\/invites$/ },
  { method: "GET", pattern: /^\/admin\/invites$/ },
  { method: "POST", pattern: /^\/admin\/invites\/[^/]+\/revoke$/ },
  // T13.3.5 (13-D, local only -- DEC-028): the defence lab's routes exist on the backend
  // only when LAB_ENABLED is on; this allow-list entry just decides what COULD reach the
  // backend -- the backend itself is a 404 when the lab is off, same as everything else.
  { method: "POST", pattern: /^\/admin\/lab\/run$/ },
  // DEBT-073: the per-probe "Run probe" button (adminLabRunProbe) calls this -- missing
  // before, 404 in local (the lab is off in Azure, LAB_ENABLED, so this never surfaced there).
  { method: "POST", pattern: /^\/admin\/lab\/run\/[^/]+$/ },
  { method: "GET", pattern: /^\/admin\/lab\/runs$/ },
  // T15.14.2 (block 15-switches-fe; backend T15.14.1): emergency switches + feature rollout
  // -- the backend gates every one of these with require_permission_and_mfa + CSRF, same
  // discipline as every other admin route; this allow-list only decides what reaches it.
  { method: "GET", pattern: /^\/admin\/switches$/ },
  { method: "POST", pattern: /^\/admin\/switches$/ },
  { method: "DELETE", pattern: /^\/admin\/switches\/[^/]+$/ },
  // T21.1.1/T21.1.3 (block 21-B): departments + the "Users & departments" admin page --
  // same discipline as every other admin route above (require_permission[_and_mfa] + CSRF
  // on the backend; this allow-list only decides what reaches it at all).
  { method: "GET", pattern: /^\/admin\/departments$/ },
  { method: "GET", pattern: /^\/admin\/users$/ },
  { method: "POST", pattern: /^\/admin\/users\/[^/]+\/departments$/ },
  { method: "POST", pattern: /^\/admin\/users\/[^/]+\/departments\/[^/]+\/approve$/ },
  { method: "DELETE", pattern: /^\/admin\/users\/[^/]+\/departments\/[^/]+$/ },
];

/** Whether ``method path`` (upstream path, no "/api" prefix) is on the allow-list.
 *
 * T15.10.1: `previewAll` (review/testing only, never read from a real request) also admits
 * a `stage: "dormant"` feature-route fragment -- in the normal (`previewAll=false`) shape, a
 * dormant feature's path is refused exactly like any other unlisted one (a 404, never
 * forwarded), matching the backend's own "does not exist" guarantee for the same feature. */
export function isAllowedUpstreamPath(method: string, path: string, previewAll = false): boolean {
  if (ALLOWED_ROUTES.some((route) => route.method === method && route.pattern.test(path))) {
    return true;
  }
  return allowedFeatureRoutes(previewAll).some(
    (route) => route.method === method && route.pattern.test(path),
  );
}
