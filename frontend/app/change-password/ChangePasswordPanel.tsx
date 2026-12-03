"use client";

// T15.9.2/T15.9.5: no mockup exists for this screen (follow-mockup-exactly rule: a screen
// with no mockup keeps the existing account-page style) -- same border/tracking conventions
// as app/reset/ResetPanel.tsx. No old password is asked for (the session cookie + CSRF
// header are the proof, same discipline as /account/mfa/enroll's first-time path). Success
// ends every session (backend "logout everywhere" semantics) and clears the cookies, so the
// only thing left to do is send the visitor back to /login.
import { useRouter } from "next/navigation";
import { useState } from "react";

import { ApiError, changePassword, logout } from "@/lib/api";

export default function ChangePasswordPanel() {
  const router = useRouter();
  const [password, setPassword] = useState("");
  const [status, setStatus] = useState<"idle" | "busy" | "done" | "error">("idle");
  const [message, setMessage] = useState<string | null>(null);

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setStatus("busy");
    setMessage(null);
    try {
      const res = await changePassword(password);
      // The backend already revoked every session (including this one) and cleared both
      // cookies -- nothing client-side left to clear.
      setMessage(res.detail);
      setStatus("done");
    } catch (err) {
      setMessage(err instanceof ApiError ? err.message : "Something went wrong");
      setStatus("error");
    }
  }

  // T15.9.5 (changes-since-plan item (d)): "logout still works" -- a forced-change session
  // that would rather just sign out (e.g. the wrong account) is never trapped on this page.
  async function onSignOut() {
    try {
      await logout();
    } catch {
      // the cookie is cleared server-side either way when the call succeeds; on failure the
      // visitor still leaves this page -- there is nothing client-side left to clear.
    }
    router.push("/login");
  }

  if (status === "done") {
    return (
      <div className="flex flex-col gap-4">
        <p className="text-sm text-vault-steel-light" role="status">
          {message}
        </p>
        <a
          href="/login"
          className="w-fit text-xs tracking-[0.1em] text-vault-steel-dark transition-colors hover:text-vault-steel"
        >
          Go to sign in
        </a>
      </div>
    );
  }

  return (
    <form onSubmit={onSubmit} className="flex flex-col gap-4">
      <input
        type="password"
        required
        minLength={12}
        placeholder="new password (min 12 characters)"
        autoComplete="new-password"
        value={password}
        onChange={(e) => setPassword(e.target.value)}
        className="border-0 border-b border-vault-steel-dark bg-transparent px-0.5 py-2 text-vault-steel-light outline-none placeholder:text-vault-steel-dark focus:border-vault-amber"
      />
      {message && (
        <p className="text-sm text-vault-danger-text" role="alert">
          {message}
        </p>
      )}
      <button
        type="submit"
        disabled={status === "busy"}
        className="w-fit cursor-pointer border border-vault-amber bg-transparent px-4 py-2.5 text-xs tracking-[0.18em] text-vault-amber transition-colors hover:text-vault-amber-bright disabled:opacity-40"
      >
        {status === "busy" ? "…" : "SET NEW PASSWORD"}
      </button>
      <button
        type="button"
        onClick={onSignOut}
        className="w-fit cursor-pointer text-xs tracking-[0.1em] text-vault-steel-dark transition-colors hover:text-vault-steel"
      >
        Sign out instead
      </button>
    </form>
  );
}
