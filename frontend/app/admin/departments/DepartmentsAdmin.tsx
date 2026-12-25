"use client";

// T21.1.3: the "Users & departments" admin page's CSR table -- SSR already proved the
// caller is an admin with a fresh step-up (page.tsx); every mutation below still goes
// through the backend's own require_permission_and_mfa + CSRF check (the frontend never
// decides authorisation, same rule every other admin panel in this codebase follows) -- a
// refused action (no self-assignment, self-approval) surfaces as the backend's own error
// message, never a client-side pre-filter pretending to know who the caller is.

import { useState } from "react";

import { ApiError } from "@/lib/api";

import {
  ADMIN_USERS_PAGE_SIZE,
  type AdminUserOut,
  type DepartmentOut,
  adminApproveDepartment,
  adminApproveMfaReset,
  adminAssignDepartment,
  adminCancelMfaReset,
  adminListUsers,
  adminRemoveDepartment,
  adminRequestMfaReset,
} from "./api";

function Th({ children }: { children: React.ReactNode }) {
  return (
    <th
      scope="col"
      className="border-b border-vault-line px-1.5 py-2 text-left text-xs font-medium uppercase tracking-[0.06em] text-vault-text-muted"
    >
      {children}
    </th>
  );
}

function DepartmentChip({ label, pending }: { label: string; pending?: boolean }) {
  return (
    <span
      className={`mr-1 inline-flex items-center rounded-full border px-2 py-0.5 text-xs ${
        pending
          ? "border-vault-amber text-vault-amber-bright"
          : "border-vault-steel-dark text-vault-steel-light"
      }`}
    >
      {label}
      {pending ? " (pending)" : ""}
    </span>
  );
}

function UserRow({
  user,
  departments,
  onChanged,
}: {
  user: AdminUserOut;
  departments: DepartmentOut[];
  onChanged: () => void;
}) {
  const assigned = new Set(user.departments.map((d) => d.id));
  const pendingIds = new Set(user.pending_grants.map((g) => g.department_id));
  const assignable = departments.filter((d) => !assigned.has(d.id) && !pendingIds.has(d.id));
  const [selected, setSelected] = useState(assignable[0]?.id ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function run(action: () => Promise<unknown>) {
    setError(null);
    setBusy(true);
    try {
      await action();
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Something went wrong.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <tr className="border-b border-vault-line align-top">
      <td className="px-1.5 py-2 text-xs text-vault-steel-light">{user.email ?? "(erased)"}</td>
      <td className="px-1.5 py-2 text-xs text-vault-steel-light">{user.role}</td>
      <td className="px-1.5 py-2">
        {user.departments.map((d) => (
          <span key={d.id} className="inline-flex items-center">
            <DepartmentChip label={d.code} />
            <button
              type="button"
              disabled={busy}
              onClick={() => run(() => adminRemoveDepartment(user.id, d.id))}
              className="mr-2 cursor-pointer text-xs text-vault-danger-text underline disabled:opacity-50"
            >
              remove
            </button>
          </span>
        ))}
        {user.pending_grants.map((g) => (
          <span key={g.department_id} className="inline-flex items-center">
            <DepartmentChip label={g.department_code} pending />
            <button
              type="button"
              disabled={busy}
              onClick={() => run(() => adminApproveDepartment(user.id, g.department_id))}
              className="mr-1 cursor-pointer text-xs text-vault-amber-bright underline disabled:opacity-50"
            >
              approve
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => run(() => adminRemoveDepartment(user.id, g.department_id))}
              className="mr-2 cursor-pointer text-xs text-vault-danger-text underline disabled:opacity-50"
            >
              cancel
            </button>
          </span>
        ))}
        {assignable.length > 0 && (
          <div className="mt-1 flex items-center gap-1.5">
            <select
              value={selected}
              onChange={(e) => setSelected(e.target.value)}
              className="border border-vault-steel-dark bg-transparent px-1 py-0.5 text-xs text-vault-steel-light"
            >
              {assignable.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.name}
                  {d.requires_approval ? " (needs approval)" : ""}
                </option>
              ))}
            </select>
            <button
              type="button"
              disabled={busy || !selected}
              onClick={() => run(() => adminAssignDepartment(user.id, selected))}
              className="cursor-pointer border border-vault-amber px-2 py-0.5 text-xs tracking-[0.08em] text-vault-amber disabled:opacity-50"
            >
              Add
            </button>
          </div>
        )}
        {error && <p className="mt-1 text-xs text-vault-danger-text">{error}</p>}
      </td>
      <td className="px-1.5 py-2 text-xs">
        {user.mfa_reset_pending === "awaiting_approval" && user.mfa_reset_request_id ? (
          <span className="inline-flex items-center gap-1.5">
            <span className="text-vault-amber-bright">awaiting a second admin</span>
            <button
              type="button"
              disabled={busy}
              onClick={() =>
                run(() => adminApproveMfaReset(user.id, user.mfa_reset_request_id as string))
              }
              className="cursor-pointer text-vault-amber-bright underline disabled:opacity-50"
            >
              approve
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() =>
                run(() => adminCancelMfaReset(user.id, user.mfa_reset_request_id as string))
              }
              className="cursor-pointer text-vault-danger-text underline disabled:opacity-50"
            >
              cancel
            </button>
          </span>
        ) : user.mfa_reset_pending === "waiting" && user.mfa_reset_request_id ? (
          <span className="inline-flex items-center gap-1.5">
            <span className="text-vault-text-muted">reset scheduled</span>
            <button
              type="button"
              disabled={busy}
              onClick={() =>
                run(() => adminCancelMfaReset(user.id, user.mfa_reset_request_id as string))
              }
              className="cursor-pointer text-vault-danger-text underline disabled:opacity-50"
            >
              cancel
            </button>
          </span>
        ) : (
          <button
            type="button"
            disabled={busy}
            onClick={() => run(() => adminRequestMfaReset(user.id))}
            className="cursor-pointer text-vault-danger-text underline disabled:opacity-50"
          >
            Reset MFA
          </button>
        )}
      </td>
    </tr>
  );
}

export default function DepartmentsAdmin({
  initialUsers,
  initialTotal,
  initialDepartments,
}: {
  initialUsers: AdminUserOut[];
  initialTotal: number;
  initialDepartments: DepartmentOut[];
}) {
  const [users, setUsers] = useState(initialUsers);
  const [total, setTotal] = useState(initialTotal);
  const [offset, setOffset] = useState(0);
  const [refreshError, setRefreshError] = useState<string | null>(null);

  async function load(nextOffset: number) {
    try {
      const res = await adminListUsers(nextOffset);
      setUsers(res.users);
      setTotal(res.total);
      setOffset(res.offset);
      setRefreshError(null);
    } catch (err) {
      setRefreshError(err instanceof ApiError ? err.message : "Could not refresh the list.");
    }
  }

  const hasPrevious = offset > 0;
  const hasNext = offset + users.length < total;

  return (
    <main className="mx-auto flex min-h-screen max-w-4xl flex-col gap-4 px-6 py-8">
      <h1 className="text-2xl font-bold tracking-[0.12em] text-vault-steel-light">
        Users &amp; departments
      </h1>
      <p className="text-xs text-vault-text-muted">
        A department (&quot;hr&quot; in this demo needs a second admin&apos;s approval) controls
        which company documents and tools an account may use. An admin may not change their own
        department.
      </p>
      {refreshError && <p className="text-xs text-vault-danger-text">{refreshError}</p>}
      <table className="w-full border-collapse">
        <thead>
          <tr>
            <Th>Email</Th>
            <Th>Role</Th>
            <Th>Departments</Th>
            <Th>MFA reset</Th>
          </tr>
        </thead>
        <tbody>
          {users.map((u) => (
            <UserRow
              key={u.id}
              user={u}
              departments={initialDepartments}
              onChanged={() => load(offset)}
            />
          ))}
        </tbody>
      </table>
      {(hasPrevious || hasNext) && (
        <nav className="flex items-center gap-3 text-xs text-vault-text-muted">
          <span>
            {offset + 1}-{offset + users.length} of {total}
          </span>
          <button
            type="button"
            disabled={!hasPrevious}
            onClick={() => load(Math.max(0, offset - ADMIN_USERS_PAGE_SIZE))}
            className="cursor-pointer border border-vault-steel-dark px-2 py-0.5 text-vault-steel-light disabled:opacity-50"
          >
            Previous
          </button>
          <button
            type="button"
            disabled={!hasNext}
            onClick={() => load(offset + ADMIN_USERS_PAGE_SIZE)}
            className="cursor-pointer border border-vault-steel-dark px-2 py-0.5 text-vault-steel-light disabled:opacity-50"
          >
            Next
          </button>
        </nav>
      )}
    </main>
  );
}
