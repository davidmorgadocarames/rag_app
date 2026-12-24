"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { type FormEvent, useEffect, useState } from "react";

import {
  ApiError,
  deleteAccount,
  isForcedPasswordChangeError,
  isMfaEnrollmentRequiredError,
  logout,
  me,
  resendVerification,
  type UserInfo,
} from "@/lib/api";
import { accountInactivityNotice } from "@/lib/api/inactiveAccounts";

export default function AccountPage() {
  const router = useRouter();
  const [user, setUser] = useState<UserInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [confirming, setConfirming] = useState(false);
  // Security review 2026-12-22 M1: the dialog proves the account's current password AND a
  // one-time TOTP/recovery code (FE-L6: a `submitting` guard, same shape as
  // components/admin/SwitchesPanel.tsx's SetSwitchForm -- a 2nd click while in flight must
  // never send a 2nd DELETE).
  const [currentPassword, setCurrentPassword] = useState("");
  const [deleteCode, setDeleteCode] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [verifyMsg, setVerifyMsg] = useState<string | null>(null);
  // The server's 202 message after an erasure (it states the purge and backup deadlines).
  const [deleted, setDeleted] = useState<string | null>(null);
  // T15.19.2 (block inactive-accounts): the "notice on next login" requirement -- null
  // whenever this account is not currently in its own inactivity warn window; best-effort
  // (a failed fetch never blocks the rest of this page, same reasoning as onResend's own
  // error handling).
  const [inactivityNotice, setInactivityNotice] = useState<string | null>(null);

  async function onResend() {
    setVerifyMsg(null);
    if (!user?.email) return; // the button only renders once `user` is loaded (below)
    try {
      const res = await resendVerification(user.email);
      setVerifyMsg(res.detail);
    } catch (err) {
      setVerifyMsg(err instanceof Error ? err.message : "Something went wrong");
    }
  }

  useEffect(() => {
    // T12.1.8/T12.1.9: the middleware already redirects a visitor with no session cookie at
    // all; this call is what catches a present-but-invalid/forged/expired cookie (it still
    // passes the middleware's UX-only guard) -- the backend's own 401 is the real check.
    me()
      .then(setUser)
      .catch((err) => {
        // T15.9.5: a forced-change session goes to /change-password, never /login.
        // T15.24.1: an unenrolled session goes to the forced enrolment flow instead.
        if (isForcedPasswordChangeError(err)) {
          router.replace("/change-password");
        } else if (isMfaEnrollmentRequiredError(err)) {
          router.replace("/account/security");
        } else {
          router.replace("/login");
        }
      });
    accountInactivityNotice()
      .then((res) => setInactivityNotice(res.notice))
      .catch(() => {
        // Best-effort: never blocks the rest of this page (see this state's own comment).
      });
  }, [router]);

  async function signOut() {
    try {
      await logout();
    } catch {
      // the cookie is cleared server-side either way when the call succeeds; on failure the
      // user still leaves this page -- there is nothing client-side left to clear.
    }
    router.push("/login");
  }

  async function onDelete(e: FormEvent) {
    e.preventDefault();
    if (submitting) return; // FE-L6: a 2nd click while in flight sends no 2nd request
    setError(null);
    setSubmitting(true);
    try {
      const res = await deleteAccount(currentPassword, deleteCode);
      setDeleted(res.detail);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        router.replace("/login");
        return;
      }
      if (err instanceof ApiError && err.status === 403) {
        // FE-L6: the backend's generic "re-authentication required" detail is deliberately
        // the SAME for a wrong password, a wrong code and a replayed code (no oracle) --
        // shown without leaving the page, same as the backend's own non-committal body.
        setError("Password or code is wrong.");
      } else {
        setError(err instanceof Error ? err.message : "Something went wrong");
      }
      setDeleteCode("");
    } finally {
      setSubmitting(false);
    }
  }

  if (deleted) {
    return (
      <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center gap-6 px-6">
        <h1 className="text-2xl font-bold tracking-[0.12em] text-vault-steel-light">
          Account deleted
        </h1>
        <p className="text-sm text-vault-steel-light" role="status">
          {deleted}
        </p>
        <button
          type="button"
          onClick={() => router.push("/")}
          className="w-fit cursor-pointer border border-vault-steel-dark px-4 py-2 text-sm tracking-[0.1em] text-vault-steel transition-colors hover:border-vault-steel hover:text-vault-steel-light"
        >
          Back to the home page
        </button>
      </main>
    );
  }

  return (
    <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center gap-6 px-6">
      <h1 className="text-2xl font-bold tracking-[0.12em] text-vault-steel-light">Account</h1>
      {user ? (
        <div className="flex flex-col gap-1">
          <p className="text-vault-steel-light">{user.email}</p>
          <p className="text-sm text-vault-steel">
            Email verified: {user.email_verified ? "yes" : "no"}
          </p>
        </div>
      ) : (
        <p className="text-sm text-vault-steel">Loading…</p>
      )}

      {inactivityNotice && (
        <div
          data-testid="inactivity-notice"
          className="border border-vault-amber p-4 text-sm text-vault-amber-bright"
        >
          {inactivityNotice}
        </div>
      )}

      {user && !user.email_verified && (
        <div className="border border-vault-steel-dark p-4">
          <p className="text-sm text-vault-steel-light">Your email isn&apos;t verified yet.</p>
          <button
            type="button"
            onClick={onResend}
            className="mt-3 cursor-pointer border border-vault-amber px-4 py-2 text-xs tracking-[0.18em] text-vault-amber transition-colors hover:text-vault-amber-bright"
          >
            RESEND VERIFICATION
          </button>
          {verifyMsg && <p className="mt-3 text-sm text-vault-steel">{verifyMsg}</p>}
        </div>
      )}

      <button
        type="button"
        onClick={signOut}
        className="w-fit cursor-pointer border border-vault-steel-dark px-4 py-2 text-sm tracking-[0.1em] text-vault-steel transition-colors hover:border-vault-steel hover:text-vault-steel-light"
      >
        Sign out
      </button>

      {/* T15.2.1: no mockup exists for this screen -- kept in the existing account-page
          style (plain link, same border/tracking convention as the buttons around it). */}
      <Link
        href="/account/sessions"
        className="w-fit text-sm text-vault-steel transition-colors hover:text-vault-steel-light"
      >
        Active sessions →
      </Link>

      <div className="mt-4 border border-vault-danger p-4">
        <p className="font-medium tracking-[0.06em] text-vault-danger-text">Delete my data</p>
        <p className="mt-1 text-sm text-vault-steel">
          Erases your account and all associated data. This is irreversible. Your data in the
          live service becomes unreadable immediately and you are signed out; the remaining
          encrypted records are removed within 24 hours. Encrypted backup copies still hold
          your encrypted data, its wrapped key and your email address until they are deleted,
          within 14 days. A minimal erasure record (a random id, dates and a status; no email
          or content) is kept so that a restore cannot bring the account back; its exported
          copies are kept for 30 days.
        </p>
        {error && <p className="mt-2 text-sm text-vault-danger-text">{error}</p>}
        {confirming ? (
          // Security review 2026-12-22 M1: no mockup exists for this dialog -- same
          // password/code input style as app/account/security/page.tsx's re-enrolment form.
          <form onSubmit={onDelete} className="mt-3 flex flex-col gap-3">
            <label className="text-sm text-vault-steel-light">
              Current password:
              <input
                type="password"
                autoComplete="current-password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                className="mt-1 w-full border border-vault-steel-dark bg-transparent px-3 py-2 text-vault-steel-light"
              />
            </label>
            <label className="text-sm text-vault-steel-light">
              6-digit code or a recovery code:
              <input
                value={deleteCode}
                onChange={(e) => setDeleteCode(e.target.value)}
                className="mt-1 w-full border border-vault-steel-dark bg-transparent px-3 py-2 text-vault-steel-light"
              />
            </label>
            <div className="flex gap-2">
              <button
                type="submit"
                disabled={submitting}
                className="cursor-pointer border border-vault-danger bg-transparent px-4 py-2 text-sm tracking-[0.1em] text-vault-danger-text transition-colors hover:bg-vault-danger hover:text-vault-bg disabled:cursor-not-allowed disabled:opacity-50"
              >
                Confirm deletion
              </button>
              <button
                type="button"
                disabled={submitting}
                onClick={() => {
                  setConfirming(false);
                  setCurrentPassword("");
                  setDeleteCode("");
                  setError(null);
                }}
                className="cursor-pointer border border-vault-steel-dark px-4 py-2 text-sm text-vault-steel transition-colors hover:text-vault-steel-light disabled:cursor-not-allowed disabled:opacity-50"
              >
                Cancel
              </button>
            </div>
          </form>
        ) : (
          <button
            type="button"
            onClick={() => setConfirming(true)}
            className="mt-3 cursor-pointer border border-vault-danger bg-transparent px-4 py-2 text-sm tracking-[0.1em] text-vault-danger-text transition-colors hover:bg-vault-danger hover:text-vault-bg"
          >
            Delete my data
          </button>
        )}
      </div>
    </main>
  );
}
