// T21.1.1/T21.1.3 (block 21-B): the "Users & departments" admin page's own typed API-client
// functions -- a NEW feature file built on lib/api.ts's exported `request` (T15.10.1,
// DEC-076), rather than growing that shared file for a feature scoped to this one page.

// Relative, not "@/..." -- same convention as lib/api/docBucket.ts etc. (this module is
// loaded directly by `node --test` via its own api.test.ts, no alias resolution there).
import { request } from "../../../lib/api.ts";

export interface DepartmentOut {
  id: string;
  code: string;
  name: string;
  is_demo: boolean;
  requires_approval: boolean;
}

export interface AdminDepartmentsResponse {
  departments: DepartmentOut[];
}

export interface AdminPendingGrantOut {
  department_id: string;
  department_code: string;
  requested_by_admin_id: string;
  requested_at: string;
}

export interface AdminUserOut {
  id: string;
  email: string | null;
  role: string;
  departments: DepartmentOut[];
  pending_grants: AdminPendingGrantOut[];
  // ASVS V6.4.4: this account's own open MFA-reset request --
  // status ("awaiting_approval"/"waiting") and its id (needed by the approve button), or
  // both null when it has no open request.
  mfa_reset_pending: string | null;
  mfa_reset_request_id: string | null;
}

// ASVS V6.4.4: request/approve an admin-assisted MFA reset.
export interface MfaResetRequestOut {
  request_id: string;
  status: string;
  detail: string;
}

// DA-21-B-9: GET /admin/users is paginated (newest first); `total` counts every live
// account so the page can offer previous/next.
export interface AdminUsersResponse {
  users: AdminUserOut[];
  total: number;
  limit: number;
  offset: number;
}

export const ADMIN_USERS_PAGE_SIZE = 100;

export interface AdminDepartmentChangeResponse {
  detail: string;
  active: boolean;
}

export function adminListDepartments(): Promise<AdminDepartmentsResponse> {
  return request("/admin/departments");
}

export function adminListUsers(offset = 0): Promise<AdminUsersResponse> {
  return request(`/admin/users?limit=${ADMIN_USERS_PAGE_SIZE}&offset=${offset}`);
}

export function adminAssignDepartment(
  userId: string,
  departmentId: string,
): Promise<AdminDepartmentChangeResponse> {
  return request(`/admin/users/${userId}/departments`, {
    method: "POST",
    body: JSON.stringify({ department_id: departmentId }),
  });
}

export function adminApproveDepartment(
  userId: string,
  departmentId: string,
): Promise<AdminDepartmentChangeResponse> {
  return request(`/admin/users/${userId}/departments/${departmentId}/approve`, {
    method: "POST",
  });
}

export function adminRemoveDepartment(
  userId: string,
  departmentId: string,
): Promise<{ detail: string }> {
  return request(`/admin/users/${userId}/departments/${departmentId}`, { method: "DELETE" });
}

export function adminRequestMfaReset(userId: string): Promise<MfaResetRequestOut> {
  return request(`/admin/users/${userId}/mfa-reset/request`, { method: "POST" });
}

export function adminApproveMfaReset(
  userId: string,
  requestId: string,
): Promise<MfaResetRequestOut> {
  return request(`/admin/users/${userId}/mfa-reset/${requestId}/approve`, { method: "POST" });
}

export function adminCancelMfaReset(
  userId: string,
  requestId: string,
): Promise<MfaResetRequestOut> {
  return request(`/admin/users/${userId}/mfa-reset/${requestId}/cancel`, { method: "POST" });
}
