// T15.15.2 (block 15-reqpanel-fe): pure, testable logic behind the admin "Requests" panel --
// same C5 extraction pattern as adminSwitches.ts/adminAccounts.ts/adminAudit.ts etc. (this
// repo's only unit-test convention, `node --test lib/*.test.ts`, no component-rendering
// harness exists). The real rendering/clicking/SSE wiring is proven by the real browser in
// e2e/requests-panel.spec.ts.

import type { FeatureStatusKey } from "./adminTriage.ts";
import type { RequestLogFilters } from "./api/requests.ts";

/** Builds `GET /admin/requests`'s own query string -- a blank/falsy filter is simply
 * omitted (never sent as an empty-string param the backend would have to special-case). */
export function filtersToQuery(filters: RequestLogFilters): string {
  const params = new URLSearchParams();
  if (filters.kind) params.set("kind", filters.kind);
  if (filters.result) params.set("result", filters.result);
  if (filters.user_id) params.set("user_id", filters.user_id);
  if (filters.suspicious_only) params.set("suspicious_only", "true");
  if (filters.since) params.set("since", filters.since);
  if (filters.until) params.set("until", filters.until);
  if (filters.limit != null) params.set("limit", String(filters.limit));
  if (filters.offset != null) params.set("offset", String(filters.offset));
  const qs = params.toString();
  return qs ? `?${qs}` : "";
}

/** Honest tone for one row's `result` (StatusBadge's shared tone tokens) -- never masks a
 * flagged row: any row with a `suspicion_reason` is always "crit", whatever its `result`
 * text says, exactly like SwitchesPanel.tsx's own `enforced` flag is read verbatim rather
 * than re-derived. A plain "success"/"ok" result is "ok"; every other (non-suspicious)
 * outcome -- a wrong password, a locked account, a refused/interrupted chat turn -- is
 * "warn", never hidden as if nothing happened. */
export function resultTone(result: string, suspicionReason: string | null): FeatureStatusKey {
  if (suspicionReason) return "crit";
  if (result === "success" || result === "ok") return "ok";
  return "warn";
}

// --- live refresh (DEC-123: SSE only, no Azure-polling fallback) --------------------------
//
// RequestsPanel.tsx reuses the SAME generic `/admin/stream` SSE connection
// AdminDashboard.tsx already opens (rag_app.api.admin.admin_stream) as a liveness "tick" --
// there is no request-log-specific SSE endpoint on the backend (self-reported boundary: out
// of this block's declared, frontend-only touches), so a snapshot/heartbeat frame just
// triggers a fresh `GET /admin/requests`, never a `setInterval` poll. On a dropped/closed
// connection, the component reconnects with this explicit, increasing backoff (never the
// browser's constant ~3s default retry), so a genuinely lost session/role/MFA step-up can
// never hammer the backend with constant reconnect attempts.
export const RECONNECT_BACKOFF_MS = [1000, 2000, 5000, 10000, 15000] as const;

export function reconnectDelayMs(attempt: number): number {
  const i = Math.max(0, Math.min(attempt, RECONNECT_BACKOFF_MS.length - 1));
  return RECONNECT_BACKOFF_MS[i];
}
