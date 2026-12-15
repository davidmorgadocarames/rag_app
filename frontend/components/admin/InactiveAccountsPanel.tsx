"use client";

// T15.19.2 (block inactive-accounts): the admin "expiring accounts" list -- every live
// account currently warned or deactivated for inactivity, with a "Reactivate" action for a
// deactivated one (clears the suspend switch + this feature's own warn marker; 404 if the
// account was not actually deactivated). No mockup exists for this page (it is not in the
// approved admin mockup) -- same "existing style" precedent as the Accounts/Audit sections
// (ErasurePanel/AccountsPanel's own table/button conventions, reused here rather than
// invented fresh).

import { useCallback, useEffect, useState } from "react";

import { ApiError } from "@/lib/api";
import {
  adminInactiveAccounts,
  adminReactivateInactiveAccount,
  type ExpiringAccountOut,
  type ExpiringAccountsResponse,
} from "@/lib/api/inactiveAccounts";

function Th({ children, right }: { children: React.ReactNode; right?: boolean }) {
  return (
    <th
      scope="col"
      className={`border-b border-vault-line px-1.5 py-2 text-xs font-medium uppercase tracking-[0.06em] text-vault-text-muted ${
        right ? "text-right" : "text-left"
      }`}
    >
      {children}
    </th>
  );
}

function statusLabel(status: ExpiringAccountOut["status"]): string {
  return status === "deactivated" ? "Deactivated" : "Warned";
}

function statusClass(status: ExpiringAccountOut["status"]): string {
  return status === "deactivated" ? "text-vault-danger-text" : "text-vault-warn";
}

export default function InactiveAccountsPanel() {
  const [data, setData] = useState<ExpiringAccountsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [confirmingId, setConfirmingId] = useState<string | null>(null);

  const refresh = useCallback(() => {
    adminInactiveAccounts()
      .then(setData)
      .catch((err) => setError(err instanceof Error ? err.message : "Something went wrong."));
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  async function reactivate(id: string) {
    setConfirmingId(null);
    setActionError(null);
    try {
      const res = await adminReactivateInactiveAccount(id);
      setActionMessage(res.detail);
      refresh();
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        setActionError("That account is not deactivated.");
      } else {
        setActionError(err instanceof Error ? err.message : "Something went wrong.");
      }
    }
  }

  return (
    <section
      data-testid="admin-inactive-accounts-panel"
      className="flex flex-col gap-3.5 rounded-admin-card border border-vault-line bg-vault-surface p-[18px]"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="text-sm tracking-[0.18em] text-vault-text-strong">
          EXPIRING ACCOUNTS &middot; INACTIVITY
        </h2>
      </div>

      {error && <p className="text-xs text-vault-danger-text">{error}</p>}
      {actionMessage && <p className="text-xs text-vault-amber-bright">{actionMessage}</p>}
      {actionError && <p className="text-xs text-vault-danger-text">{actionError}</p>}

      <div className="overflow-x-auto">
        <table className="w-full min-w-[640px] border-collapse text-left text-sm">
          <thead>
            <tr>
              <Th>Account</Th>
              <Th>Role</Th>
              <Th>Status</Th>
              <Th right>Days inactive</Th>
              <th scope="col" className="border-b border-vault-line px-1.5 py-2">
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {(data?.accounts ?? []).map((row) => (
              <tr key={row.id} data-testid={`inactive-account-row-${row.id}`}>
                <td className="border-b border-vault-row-divider px-1.5 py-2.5 text-vault-text-strong">
                  {row.email ?? row.id.slice(0, 8)}
                </td>
                <td className="border-b border-vault-row-divider px-1.5 py-2.5 font-mono text-vault-text-strong">
                  {row.role}
                </td>
                <td
                  className={`border-b border-vault-row-divider px-1.5 py-2.5 font-semibold ${statusClass(row.status)}`}
                >
                  {statusLabel(row.status)}
                </td>
                <td className="border-b border-vault-row-divider px-1.5 py-2.5 text-right font-mono text-vault-text-strong">
                  {row.days_inactive}
                </td>
                <td className="border-b border-vault-row-divider px-1.5 py-2.5 text-right">
                  {row.status === "deactivated" ? (
                    confirmingId === row.id ? (
                      <span className="flex justify-end gap-2">
                        <button
                          type="button"
                          onClick={() => reactivate(row.id)}
                          className="cursor-pointer border border-vault-danger px-2 py-1 text-vault-danger-text"
                        >
                          Confirm reactivate?
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmingId(null)}
                          className="cursor-pointer border border-vault-steel-dark px-2 py-1"
                        >
                          Cancel
                        </button>
                      </span>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setConfirmingId(row.id)}
                        className="min-h-9 cursor-pointer rounded-admin-btn border border-vault-steel-dark px-3 py-1.5 text-vault-amber-bright hover:border-vault-steel"
                      >
                        Reactivate
                      </button>
                    )
                  ) : (
                    <span className="text-xs text-vault-text-muted">nothing to do</span>
                  )}
                </td>
              </tr>
            ))}
            {(data?.accounts ?? []).length === 0 && (
              <tr>
                <td colSpan={5} className="px-1.5 py-2 text-vault-text-muted">
                  No accounts are currently warned or deactivated for inactivity.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      <p className="text-xs text-vault-text-muted">
        Reactivating only clears the suspend switch -- the account must still log in before
        the next hourly cycle or it is deactivated again.
      </p>
    </section>
  );
}
