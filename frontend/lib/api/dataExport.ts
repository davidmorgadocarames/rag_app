// "Export my data" (T15.19.1, block dsar-export, dormant until a reviewed promotion flips the
// backend's own registration to "launched" -- see bffRoutesFeatures.ts). Built on api.ts's own
// exported `request()` helper (same CSRF/wake-retry/same-origin-cookie machinery every other
// call in this codebase uses) instead of editing api.ts itself -- the same "a future feature's
// own API-client file" pattern that module's header comment names explicitly, and the one
// `frontend/lib/api/*.ts` files for other dormant features already follow.

import { request } from "../api.ts";

export interface DataExportOut {
  id: string;
  status: "pending" | "running" | "done" | "failed";
  requested_at: string;
  completed_at: string | null;
  expires_at: string | null;
  error: string | null;
  // Only present while the export is done, unclaimed and not yet expired.
  download_token: string | null;
}

export function requestDataExport(): Promise<DataExportOut> {
  return request("/account/export", { method: "POST" });
}

export function dataExportStatus(): Promise<DataExportOut> {
  return request("/account/export/status");
}

/** Not `request()`-based: this is a real file download (binary body, not JSON), so the
 * browser's own navigation handles it -- the caller just builds the URL. */
export function dataExportDownloadUrl(token: string): string {
  return `/api/account/export/download?token=${encodeURIComponent(token)}`;
}
