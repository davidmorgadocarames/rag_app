// "Export my data" (T15.19.1, block dsar-export; hardened by block sec-dsar-export, P10):
// dormant until a reviewed promotion flips the backend's own registration to "launched" --
// see bffRoutesFeatures.ts. Built on api.ts's own exported `request()` helper (same CSRF/
// wake-retry/same-origin-cookie machinery every other call in this codebase uses) instead of
// editing api.ts itself -- the same "a future feature's own API-client file" pattern that
// module's header comment names explicitly, and the one `frontend/lib/api/*.ts` files for
// other dormant features already follow.

import { ApiError, CSRF_COOKIE_NAME, readCookie, request } from "../api.ts";

export interface DataExportOut {
  id: string;
  status: "pending" | "running" | "done" | "failed";
  requested_at: string;
  completed_at: string | null;
  expires_at: string | null;
  error: string | null;
}

export function requestDataExport(): Promise<DataExportOut> {
  return request("/account/export", { method: "POST" });
}

export function dataExportStatus(): Promise<DataExportOut> {
  return request("/account/export/status");
}

/** P10 part 1: no more a query-string URL -- a real `POST` with the export id + a fresh one-time
 * code in a JSON body, same CSRF header every other state-changing call here sends. Not
 * `request()`-based (that helper always parses JSON): the response body here is the ZIP
 * itself, so this reads `document.cookie` directly (the exact same cookie `request()`'s own
 * `doRequest` reads) and returns the raw `Blob` for the caller to save. Throws `ApiError` on
 * any non-2xx response, same `detail` parsing as `doRequest`. */
export async function downloadDataExport(exportId: string, code: string): Promise<Blob> {
  const csrf = typeof document !== "undefined" ? readCookie(document.cookie, CSRF_COOKIE_NAME) : null;
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (csrf) headers["X-CSRF-Token"] = csrf;
  let response: Response;
  try {
    response = await fetch("/api/account/export/download", {
      method: "POST",
      headers,
      credentials: "same-origin",
      body: JSON.stringify({ export_id: exportId, code }),
    });
  } catch {
    throw new ApiError("The server cannot be reached. Please try again.", undefined);
  }
  if (!response.ok) {
    let detail = `request failed (${response.status})`;
    try {
      const body = await response.json();
      if (typeof body?.detail === "string") detail = body.detail;
    } catch {
      // keep the default message
    }
    throw new ApiError(detail, response.status);
  }
  return response.blob();
}
