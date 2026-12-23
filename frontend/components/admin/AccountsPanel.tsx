"use client";

// T15.9.2/T15.9.4/T15.9.5 (DEC-072 = E1 + D1): the admin "Accounts" section -- create an
// admin-managed user, create/copy/revoke one-time invite links, and the invite list. No
// mockup exists for this section (follow-mockup-exactly rule: a screen with no mockup keeps
// the existing app style) -- reuses ErasurePanel.tsx's card/table/confirm-button shapes
// exactly, same precedent AuditPanel.tsx already set for its own no-mockup section.
//
// The one-time link (set-password or register) is held in React state ONLY, for this one
// render, with a visible copy button and the ONE_TIME_LINK_NOTE warning right next to it
// (lib/adminAccounts.ts) -- never written to localStorage/sessionStorage, never passed to
// console.* anywhere in this file (changes-since-plan item (b)).

import { useEffect, useState } from "react";

import {
  type AdminInvitesResponse,
  ApiError,
  adminCreateInvite,
  adminCreateUser,
  adminListInvites,
  adminRevokeInvite,
} from "@/lib/api";
import {
  formatInviteDepartment,
  formatInviteExpiresAt,
  inviteIsRevocable,
  inviteStatusLabel,
  inviteStatusTone,
  ONE_TIME_LINK_NOTE,
} from "@/lib/adminAccounts";
// T21.1.4 (block 21-B): department is mandatory on every admin-created account -- the list
// comes from the SAME "Users & departments" feature file (app/admin/departments/api.ts,
// T15.10.1) that page itself uses, never a second, independently-maintained copy.
import { type DepartmentOut, adminListDepartments } from "@/app/admin/departments/api";

import StatusBadge from "./StatusBadge";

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

/** A one-time link shown exactly once, with a copy button and the "you will not see it
 * again" note -- shared shape for both the admin-create-user link and the invite link. */
function OneTimeLink({ label, link }: { label: string; link: string }) {
  const [copied, setCopied] = useState(false);

  async function onCopy() {
    try {
      await navigator.clipboard.writeText(link);
      setCopied(true);
    } catch {
      // Clipboard access can be refused by the browser (no permission, insecure context);
      // the link stays visible/selectable either way -- there is nothing else to recover.
    }
  }

  return (
    <div className="flex flex-col gap-1.5 border border-vault-amber bg-vault-amber-wash-12 p-3">
      <p className="text-xs tracking-[0.1em] text-vault-text-strong">{label}</p>
      <p className="break-all font-mono text-xs text-vault-steel-light" data-testid="one-time-link">
        {link}
      </p>
      <div className="flex flex-wrap items-center gap-3">
        <button
          type="button"
          onClick={onCopy}
          className="min-h-9 w-fit cursor-pointer rounded-admin-btn border border-vault-steel-dark px-3 py-1.5 text-xs tracking-[0.1em] text-vault-amber-bright hover:border-vault-steel"
        >
          {copied ? "Copied" : "Copy link"}
        </button>
        <span className="text-xs text-vault-danger-text">{ONE_TIME_LINK_NOTE}</span>
      </div>
    </div>
  );
}

function CreateUserForm() {
  const [email, setEmail] = useState("");
  // T21.1.4 (block 21-B): department is mandatory on the backend -- a `requires_approval`
  // department (``hr`` in this demo) is filtered out here, same rule the backend itself
  // enforces (400): create the account with another department first, then request it on
  // the "Users & departments" page's own four-eyes flow.
  const [departments, setDepartments] = useState<DepartmentOut[]>([]);
  const [departmentId, setDepartmentId] = useState("");
  const [departmentsError, setDepartmentsError] = useState<string | null>(null);
  const [link, setLink] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    let cancelled = false;
    adminListDepartments()
      .then((res) => {
        if (cancelled) return;
        const assignable = res.departments.filter((d) => !d.requires_approval);
        setDepartments(assignable);
        setDepartmentId(assignable[0]?.id ?? "");
      })
      .catch((err) => {
        if (!cancelled) {
          setDepartmentsError(err instanceof ApiError ? err.message : "Could not load departments.");
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLink(null);
    setMessage(null);
    setSubmitting(true);
    try {
      const res = await adminCreateUser(email, departmentId);
      setMessage(res.detail);
      setLink(res.set_password_link);
      setEmail("");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Something went wrong.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <form
      data-testid="create-user-form"
      onSubmit={onSubmit}
      className="flex flex-col gap-2 border-t border-vault-line pt-4"
    >
      <h3 className="text-xs tracking-[0.14em] text-vault-text-strong">CREATE A USER</h3>
      <label className="text-xs text-vault-text-muted">
        Account email
        <input
          type="email"
          required
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          className="mt-1 w-full border border-vault-steel-dark bg-transparent px-2 py-1 text-vault-steel-light"
        />
      </label>
      <label className="text-xs text-vault-text-muted">
        Department
        <select
          required
          value={departmentId}
          onChange={(e) => setDepartmentId(e.target.value)}
          className="mt-1 w-full border border-vault-steel-dark bg-transparent px-2 py-1 text-vault-steel-light"
        >
          {departments.map((d) => (
            <option key={d.id} value={d.id}>
              {d.name}
            </option>
          ))}
        </select>
      </label>
      {departmentsError && <p className="text-xs text-vault-danger-text">{departmentsError}</p>}
      <button
        type="submit"
        disabled={submitting || !departmentId}
        className="w-fit cursor-pointer border border-vault-amber px-3 py-1 text-xs tracking-[0.1em] text-vault-amber disabled:opacity-50"
      >
        Create user
      </button>
      {message && <p className="text-xs text-vault-amber-bright">{message}</p>}
      {/* `set_password_link` is only ever populated when no e-mail could be sent (no SMTP
          configured) -- otherwise the link travels by e-mail only (T12.1.11 discipline). */}
      {link && <OneTimeLink label="SET-PASSWORD LINK (e-mail not configured)" link={link} />}
      {error && <p className="text-xs text-vault-danger-text">{error}</p>}
    </form>
  );
}

function CreateInviteForm({ onCreated }: { onCreated: () => void }) {
  // department is mandatory on the backend -- whoever redeems the invite ends up in it, so a
  // `requires_approval` department (`hr` in this demo) is filtered out here too, same rule the
  // backend itself enforces (400): the invite can never pre-grant an approval-gated department.
  const [departments, setDepartments] = useState<DepartmentOut[]>([]);
  const [departmentId, setDepartmentId] = useState("");
  const [departmentsError, setDepartmentsError] = useState<string | null>(null);
  const [link, setLink] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    let cancelled = false;
    adminListDepartments()
      .then((res) => {
        if (cancelled) return;
        const assignable = res.departments.filter((d) => !d.requires_approval);
        setDepartments(assignable);
        setDepartmentId(assignable[0]?.id ?? "");
      })
      .catch((err) => {
        if (!cancelled) {
          setDepartmentsError(err instanceof ApiError ? err.message : "Could not load departments.");
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  async function onCreate() {
    setError(null);
    setLink(null);
    setSubmitting(true);
    try {
      const res = await adminCreateInvite(departmentId);
      setLink(res.register_link);
      onCreated();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Something went wrong.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div data-testid="create-invite-form" className="flex flex-col gap-2 border-t border-vault-line pt-4">
      <h3 className="text-xs tracking-[0.14em] text-vault-text-strong">CREATE AN INVITE LINK</h3>
      <p className="text-xs text-vault-text-muted">
        Default 72 hours, maximum 7 days. The link can be used exactly once.
      </p>
      <label className="text-xs text-vault-text-muted">
        Department
        <select
          required
          value={departmentId}
          onChange={(e) => setDepartmentId(e.target.value)}
          className="mt-1 w-full border border-vault-steel-dark bg-transparent px-2 py-1 text-vault-steel-light"
        >
          {departments.map((d) => (
            <option key={d.id} value={d.id}>
              {d.name}
            </option>
          ))}
        </select>
      </label>
      {departmentsError && <p className="text-xs text-vault-danger-text">{departmentsError}</p>}
      <button
        type="button"
        onClick={onCreate}
        disabled={submitting || !departmentId}
        className="w-fit cursor-pointer border border-vault-amber px-3 py-1 text-xs tracking-[0.1em] text-vault-amber disabled:opacity-50"
      >
        Create invite
      </button>
      {link && <OneTimeLink label="REGISTER LINK" link={link} />}
      {error && <p className="text-xs text-vault-danger-text">{error}</p>}
    </div>
  );
}

function InvitesTable({
  invites,
  onChanged,
}: {
  invites: AdminInvitesResponse | null;
  onChanged: () => void;
}) {
  const [revoking, setRevoking] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function onRevoke(id: string) {
    setError(null);
    try {
      await adminRevokeInvite(id);
      onChanged();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Something went wrong.");
    } finally {
      setRevoking(null);
    }
  }

  const rows = invites?.invites ?? [];

  return (
    <div className="flex flex-col gap-2">
      {error && <p className="text-xs text-vault-danger-text">{error}</p>}
      <div className="overflow-x-auto">
        <table className="w-full min-w-[520px] border-collapse text-left text-sm">
          <thead>
            <tr>
              <Th>Invite</Th>
              <Th>Status</Th>
              <Th>Department</Th>
              <Th>Expires</Th>
              <th scope="col" className="border-b border-vault-line px-1.5 py-2">
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.id} data-testid={`invite-row-${row.id}`}>
                <td className="border-b border-vault-row-divider px-1.5 py-2.5 font-mono text-vault-text-strong">
                  {row.id.slice(0, 8)}
                </td>
                <td className="border-b border-vault-row-divider px-1.5 py-2.5">
                  <StatusBadge
                    tone={inviteStatusTone(row.status)}
                    label={inviteStatusLabel(row.status)}
                  />
                </td>
                <td className="border-b border-vault-row-divider px-1.5 py-2.5 text-vault-text-muted">
                  {formatInviteDepartment(row.department_name)}
                </td>
                <td className="border-b border-vault-row-divider px-1.5 py-2.5 font-mono text-vault-text-muted">
                  {formatInviteExpiresAt(row.expires_at)}
                </td>
                <td className="border-b border-vault-row-divider px-1.5 py-2.5 text-right">
                  {inviteIsRevocable(row.status) ? (
                    revoking === row.id ? (
                      <span className="flex justify-end gap-2">
                        <button
                          type="button"
                          onClick={() => onRevoke(row.id)}
                          className="cursor-pointer border border-vault-danger px-2 py-1 text-vault-danger-text"
                        >
                          Confirm revoke?
                        </button>
                        <button
                          type="button"
                          onClick={() => setRevoking(null)}
                          className="cursor-pointer border border-vault-steel-dark px-2 py-1"
                        >
                          Cancel
                        </button>
                      </span>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setRevoking(row.id)}
                        className="min-h-9 cursor-pointer rounded-admin-btn border border-vault-steel-dark px-3 py-1.5 text-vault-amber-bright hover:border-vault-steel"
                      >
                        Revoke
                      </button>
                    )
                  ) : (
                    <span className="text-xs text-vault-text-muted">nothing to do</span>
                  )}
                </td>
              </tr>
            ))}
            {rows.length === 0 && (
              <tr>
                <td colSpan={5} className="px-1.5 py-2 text-vault-text-muted">
                  No invites created yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default function AccountsPanel() {
  const [invites, setInvites] = useState<AdminInvitesResponse | null>(null);
  const [loading, setLoading] = useState(false);

  async function refreshInvites() {
    setLoading(true);
    try {
      setInvites(await adminListInvites());
    } finally {
      setLoading(false);
    }
  }

  return (
    <section
      data-testid="admin-accounts-panel"
      className="flex flex-col gap-3.5 rounded-admin-card border border-vault-line bg-vault-surface p-[18px]"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="text-sm tracking-[0.18em] text-vault-text-strong">ACCOUNTS</h2>
        <span className="text-xs text-vault-text-muted">
          No open public signup &mdash; accounts are created or invited here only
        </span>
      </div>

      <div className="flex flex-wrap items-baseline justify-between gap-2 border-t border-vault-line pt-3">
        <h3 className="text-xs tracking-[0.14em] text-vault-text-strong">INVITES</h3>
        <button
          type="button"
          data-testid="invites-refresh"
          onClick={() => void refreshInvites()}
          disabled={loading}
          className="min-h-9 w-fit cursor-pointer rounded-admin-btn border border-vault-steel-dark px-3 py-1.5 text-xs tracking-[0.1em] text-vault-amber-bright hover:border-vault-steel disabled:opacity-50"
        >
          {loading ? "Refreshing…" : invites === null ? "Load invites" : "Refresh"}
        </button>
      </div>
      {invites !== null && <InvitesTable invites={invites} onChanged={() => void refreshInvites()} />}

      <CreateUserForm />
      <CreateInviteForm onCreated={() => void refreshInvites()} />
    </section>
  );
}
