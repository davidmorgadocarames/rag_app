// Per-feature BFF route fragments (T15.10.1, DEC-076): a future feature's NEW allow-list
// entries are added HERE, as their own small, explicit array (never a wildcard/prefix --
// same discipline as `bffRoutes.ts`'s own `ALLOWED_ROUTES`) -- `bffRoutes.ts` itself never
// needs another edit for a feature's own routes.
//
// **Known boundary (self-reported):** unlike the backend's `rag_app.api.features` package
// (auto-discovered via `pkgutil`), there is no equivalent zero-edit filesystem discovery for
// a Next.js/bundler-built frontend without extra build tooling -- a new fragment is still
// ONE new array literal added to `FEATURE_ROUTES` below (not scattered across `bffRoutes.ts`/
// `api.ts`/`AdminDashboard.tsx` the way it was before this block). A manifest-generation
// step that removes even this one-line edit is a reasonable follow-up, not built here (see
// this block's ADR section).
//
// Plain TypeScript, no Next.js imports, so `node --test` can exercise it directly.

import { type FeatureRoute } from "./bffRoutes.ts";
import { isMounted } from "./stage.ts";

// T15.11.3 (15-H-containers): server-only guard -- see bffConfig.ts's own comment for the
// full reasoning; same trust-boundary role as bffRoutes.ts above.
if (typeof window !== "undefined") {
  throw new Error("bffRoutesFeatures.ts is server-only and must never run in the browser");
}

// T15.10.1: the dummy feature's own fragment -- `stage: "dormant"` forever (see
// `backend/src/rag_app/api/features/dummy_feature.py`'s docstring; this is its frontend/BFF
// counterpart, never actually called by any real UI). Proves a feature's BFF fragment is
// filtered the same way its backend router is.
const DUMMY_FEATURE_ROUTES: readonly FeatureRoute[] = [
  { method: "GET", pattern: /^\/dummy-feature\/ping$/, stage: "dormant" },
];

// T15.10.6 (DEC-076): `/me/features` -- always `stage: "launched"` (this endpoint is the
// dormant-code mechanism's own "what can I see" surface, never itself dormant; the backend
// mounts it with `security_control=True`, bypassing `stage` entirely -- "launched" here is
// just the honest, always-true value for the frontend's own filter, same reasoning as the
// backend side's own comment).
const ME_FEATURES_ROUTES: readonly FeatureRoute[] = [
  { method: "GET", pattern: /^\/me\/features$/, stage: "launched" },
];

// T15.19.1 (block dsar-export): "export my data" -- `stage: "dormant"` until a reviewed
// promotion flips `backend/src/rag_app/api/features/data_export.py`'s own registration to
// `"launched"` (see `backend/src/rag_app/features.py`'s `launch_target` convention); same
// "does not exist" guarantee in the normal shape as the dummy feature's own fragment above.
const DATA_EXPORT_ROUTES: readonly FeatureRoute[] = [
  { method: "POST", pattern: /^\/account\/export$/, stage: "dormant" },
  { method: "GET", pattern: /^\/account\/export\/status$/, stage: "dormant" },
  { method: "GET", pattern: /^\/account\/export\/download$/, stage: "dormant" },
];

// T15.13.2 (block 15-stream-fe; backend T15.13.1, block 15-stream-be): streaming v2's three
// routes -- `stage: "dormant"` until DEC-125's launch flips the backend registration (which
// replaces v1's `/chat/stream` entirely, not listed here, unchanged). The GET route needs the
// BFF to forward the `Last-Event-ID` request header for a reconnect to replay correctly (see
// `bffProxy.ts`'s `FORWARDED_REQUEST_HEADERS` -- added alongside this fragment, outside this
// file, so the header reaches the backend even before this feature ever launches).
const STREAM_V2_ROUTES: readonly FeatureRoute[] = [
  { method: "POST", pattern: /^\/stream\/v2\/chat$/, stage: "dormant" },
  { method: "GET", pattern: /^\/stream\/v2\/[^/]+$/, stage: "dormant" },
  { method: "POST", pattern: /^\/stream\/v2\/[^/]+\/stop$/, stage: "dormant" },
];

// T15.19.2 (block inactive-accounts, fix round 1): the self-service notice + the admin
// "expiring accounts" list/reactivate action -- `stage: "launched"` (the feature is fully
// live, not gated behind a promotion, same as `ME_FEATURES_ROUTES` above). Moved here from
// `bffRoutes.ts` per that file's own header comment once `dsar-export` (which owned this file
// while running) merged into `next`.
const INACTIVE_ACCOUNTS_ROUTES: readonly FeatureRoute[] = [
  { method: "GET", pattern: /^\/account\/inactivity-notice$/, stage: "launched" },
  { method: "GET", pattern: /^\/admin\/inactive\/accounts$/, stage: "launched" },
  { method: "POST", pattern: /^\/admin\/inactive\/accounts\/[^/]+\/reactivate$/, stage: "launched" },
];

// T15.15.2 (block 15-reqpanel-fe; backend T15.15.1/15-reqpanel-be): the metadata-only live
// request log's filtered list + its one action route -- `stage: "launched"` (the feature is
// fully live, not gated behind a promotion, same as `INACTIVE_ACCOUNTS_ROUTES` above). The
// backend gates every one of these with `require_permission_and_mfa` + CSRF on the mutating
// route, same discipline as every other admin route; this allow-list only decides what
// reaches it at all.
const REQUESTS_ROUTES: readonly FeatureRoute[] = [
  { method: "GET", pattern: /^\/admin\/requests$/, stage: "launched" },
  { method: "POST", pattern: /^\/admin\/requests\/[^/]+\/actions$/, stage: "launched" },
];

// T17.3b.6 (block docgen-bucket, dormant/X13): admin view/edit of ANY account's
// document-request token bucket (web/mcp, independent) -- `stage: "dormant"` until a
// document-generation consumer exists (17-doc-gen/17-mcp-docgen) and a promotion flips
// `backend/src/rag_app/api/features/doc_bucket.py`'s own registration to `"launched"`; same
// "does not exist" guarantee in the normal shape as the data-export/stream-v2 fragments
// above.
const DOC_BUCKET_ROUTES: readonly FeatureRoute[] = [
  { method: "GET", pattern: /^\/admin\/doc-bucket\/[^/]+$/, stage: "dormant" },
  { method: "PUT", pattern: /^\/admin\/doc-bucket\/[^/]+\/[^/]+$/, stage: "dormant" },
];

// Optional generic OIDC SSO, off by default -- `stage: "dormant"`
// until a reviewed promotion flips `backend/src/rag_app/api/features/sso.py`'s own
// registration to `"launched"`. `/auth/sso/login` and `/auth/sso/callback` are the IdP
// redirect round trip itself (unauthenticated, same shape as `/auth/login`); the
// `/admin/sso/group-map` routes are the admin-managed claim->department mapping table,
// gated the same way every other admin route is on the backend (this allow-list only
// decides what reaches it at all).
const SSO_ROUTES: readonly FeatureRoute[] = [
  { method: "GET", pattern: /^\/auth\/sso\/login$/, stage: "dormant" },
  { method: "GET", pattern: /^\/auth\/sso\/callback$/, stage: "dormant" },
  { method: "GET", pattern: /^\/admin\/sso\/group-map$/, stage: "dormant" },
  { method: "POST", pattern: /^\/admin\/sso\/group-map$/, stage: "dormant" },
  { method: "DELETE", pattern: /^\/admin\/sso\/group-map\/[^/]+$/, stage: "dormant" },
];

// The model catalogue list + the per-conversation model choice -- `stage: "dormant"` until
// a promotion flips the backend router's own registration to `"launched"`; same "does not
// exist" guarantee in the normal shape as the fragments above. The chat picker and the
// admin Models list both call these; neither is reachable (nor rendered, since both
// self-gate on a failed call) outside a shape where these routes actually exist.
const MODELS_ROUTES: readonly FeatureRoute[] = [
  { method: "GET", pattern: /^\/models$/, stage: "dormant" },
  { method: "GET", pattern: /^\/conversations\/[^/]+\/model$/, stage: "dormant" },
  { method: "PATCH", pattern: /^\/conversations\/[^/]+\/model$/, stage: "dormant" },
];

const FEATURE_ROUTES: readonly FeatureRoute[] = [
  ...DUMMY_FEATURE_ROUTES,
  ...ME_FEATURES_ROUTES,
  ...DATA_EXPORT_ROUTES,
  ...STREAM_V2_ROUTES,
  ...INACTIVE_ACCOUNTS_ROUTES,
  ...REQUESTS_ROUTES,
  ...DOC_BUCKET_ROUTES,
  ...SSO_ROUTES,
  ...MODELS_ROUTES,
];

/** Every feature-route fragment that should be allowed right now, in the given shape --
 * same ``previewAll``/``stage`` contract as the backend's ``mounted_routers``. */
export function allowedFeatureRoutes(previewAll = false): readonly FeatureRoute[] {
  return FEATURE_ROUTES.filter((route) => isMounted(route.stage, previewAll));
}
