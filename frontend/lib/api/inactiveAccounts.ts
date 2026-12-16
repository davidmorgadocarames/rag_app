// Inactive accounts (T15.19.2, block inactive-accounts) -- its own small API-client file, on
// the same CSRF/wake-retry/same-origin-cookie machinery as every call in lib/api.ts (that
// file's own `request` export is written for exactly this -- see its own comment), rather
// than growing the shared lib/api.ts module itself (owned by a concurrently-running block at
// the time this was written -- the orchestration rules' Concurrency C4).

import { request, type WakeHooks } from "@/lib/api";

export interface InactivityNoticeResponse {
  notice: string | null;
}

export type ExpiringAccountStatus = "warn" | "deactivated";

export interface ExpiringAccountOut {
  id: string;
  email: string | null;
  role: string;
  status: ExpiringAccountStatus;
  days_inactive: number;
  last_login_at: string | null;
}

export interface ExpiringAccountsResponse {
  accounts: ExpiringAccountOut[];
}

export interface ReactivateAccountResponse {
  detail: string;
}

export function accountInactivityNotice(
  wake: WakeHooks = {},
): Promise<InactivityNoticeResponse> {
  return request("/account/inactivity-notice", {}, wake);
}

export function adminInactiveAccounts(
  wake: WakeHooks = {},
): Promise<ExpiringAccountsResponse> {
  return request("/admin/inactive/accounts", {}, wake);
}

export function adminReactivateInactiveAccount(
  userId: string,
): Promise<ReactivateAccountResponse> {
  return request(`/admin/inactive/accounts/${userId}/reactivate`, { method: "POST" });
}
