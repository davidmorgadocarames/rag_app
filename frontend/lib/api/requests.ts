// Requests panel API client (T15.15.2, block 15-reqpanel-fe; backend T15.15.1/
// 15-reqpanel-be): its own small API-client file, on the same request()/CSRF/same-origin-
// cookie machinery as every call in lib/api.ts, rather than growing that shared module --
// same precedent as lib/api/inactiveAccounts.ts's own header comment. Every field below
// mirrors rag_app.api.admin_requests's own Pydantic models EXACTLY (RequestLogOut/
// RequestLogListResponse/RequestActionRequest/RequestActionResponse) -- metadata-only by
// construction (no content field exists anywhere in that contract to accidentally surface
// here either).
//
// Network-only wiring, same as lib/api/inactiveAccounts.ts/stream.ts -- no pure logic here
// to unit-test (the `test` script's `node --test lib/*.test.ts` glob is non-recursive and
// never reaches this directory anyway). The genuinely pure, testable logic built on top of
// these types (query building, tone mapping, the SSE reconnect backoff) lives in
// lib/adminRequests.ts, the SAME C5 extraction pattern as adminSwitches.ts/adminAccounts.ts.

import { request, type WakeHooks } from "@/lib/api";

export interface RequestLogOut {
  id: string;
  created_at: string;
  user_id: string | null;
  kind: string;
  result: string;
  latency_ms: number | null;
  tokens: number | null;
  suspicion_reason: string | null;
  ip_hmac: string | null;
}

export interface RequestLogListResponse {
  requests: RequestLogOut[];
  limit: number;
  offset: number;
}

export interface RequestLogFilters {
  kind?: string;
  result?: string;
  user_id?: string;
  suspicious_only?: boolean;
  since?: string | null;
  until?: string | null;
  limit?: number;
  offset?: number;
}

export function adminRequestsList(
  query: string,
  wake: WakeHooks = {},
): Promise<RequestLogListResponse> {
  return request(`/admin/requests${query}`, {}, wake);
}

export type RequestAction = "suspend_user" | "block_ip" | "switch_off_feature";

export interface RequestActionBody {
  action: RequestAction;
  feature_id?: string | null;
  reason?: string | null;
  expires_at?: string | null;
}

export interface RequestActionResponse {
  detail: string;
  switch_id: string;
}

export function adminRequestAction(
  requestId: string,
  body: RequestActionBody,
): Promise<RequestActionResponse> {
  return request(`/admin/requests/${encodeURIComponent(requestId)}/actions`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}
