// Per-account document-request token bucket admin API (T17.3b.6, block docgen-bucket,
// dormant until a reviewed promotion flips the backend's own registration to "launched" --
// see bffRoutesFeatures.ts). Built on api.ts's own exported `request()` helper (same
// CSRF/wake-retry/same-origin-cookie machinery every other call in this codebase uses)
// instead of editing api.ts itself -- the same `frontend/lib/api/*.ts` per-feature file
// pattern `dataExport.ts`/`inactiveAccounts.ts`/`stream.ts` already follow.

import { request } from "../api.ts";

export type DocBucketChannel = "web" | "mcp";

export interface DocBucketOut {
  channel: DocBucketChannel;
  capacity: number;
  refill_seconds: number;
  tokens_available: number;
  exists: boolean;
  next_token_at: string | null;
}

export interface DocBucketsResponse {
  user_id: string;
  buckets: DocBucketOut[];
}

export interface SetDocBucketResponse {
  detail: string;
  bucket: DocBucketOut;
}

export function adminDocBucketGet(userId: string): Promise<DocBucketsResponse> {
  return request(`/admin/doc-bucket/${encodeURIComponent(userId)}`);
}

export function adminDocBucketSet(
  userId: string,
  channel: DocBucketChannel,
  body: { capacity: number; refill_seconds: number },
): Promise<SetDocBucketResponse> {
  return request(
    `/admin/doc-bucket/${encodeURIComponent(userId)}/${encodeURIComponent(channel)}`,
    { method: "PUT", body: JSON.stringify(body) },
  );
}
