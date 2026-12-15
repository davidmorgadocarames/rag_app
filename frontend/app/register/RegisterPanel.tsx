"use client";

// T15.9.4/T15.9.5 (DEC-072 = D1): no mockup exists for this screen -- kept in the existing
// /login and /reset form style (border-bottom inputs, amber submit, muted secondary link).
// Changes-since-plan item (c): with no `invite` in the URL this shows a neutral
// "registration is by invitation" message and renders NO form at all -- there is nothing
// here for a visitor to distinguish "enterprise mode" from "invite mode with no link yet"
// (no oracle about modes). `register()`'s own response is the SAME generic message
// whatever the real outcome (new account, already-registered address, or a closed/expired/
// reused/wrong-mode invite) -- see lib/api.ts's own comment on GENERIC_REGISTER_MESSAGE.
import { useState } from "react";

import { ApiError, register } from "@/lib/api";

export default function RegisterPanel({ invite }: { invite: string }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [status, setStatus] = useState<"idle" | "busy" | "done" | "error">("idle");
  const [message, setMessage] = useState<string | null>(null);

  async function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setStatus("busy");
    setMessage(null);
    try {
      const res = await register(email, password, invite);
      setMessage(res.detail);
      setStatus("done");
    } catch (err) {
      setMessage(err instanceof ApiError ? err.message : "Something went wrong");
      setStatus("error");
    }
  }

  if (!invite) {
    return (
      <p className="text-sm text-vault-steel" data-testid="register-no-invite">
        Registration is by invitation. Ask an administrator for an invite link.
      </p>
    );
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
        type="email"
        required
        placeholder="email"
        autoComplete="username"
        value={email}
        onChange={(e) => setEmail(e.target.value)}
        className="border-0 border-b border-vault-steel-dark bg-transparent px-0.5 py-2 text-vault-steel-light outline-none placeholder:text-vault-steel-dark focus:border-vault-amber"
      />
      <input
        type="password"
        required
        minLength={12}
        placeholder="password (min 12 characters)"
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
        className="mt-2 cursor-pointer border border-vault-amber bg-transparent px-4 py-2.5 text-xs tracking-[0.18em] text-vault-amber transition-colors hover:text-vault-amber-bright disabled:opacity-40"
      >
        {status === "busy" ? "…" : "REGISTER"}
      </button>
      <a
        href="/login"
        className="text-xs tracking-[0.1em] text-vault-steel-dark transition-colors hover:text-vault-steel"
      >
        Have access? Sign in
      </a>
    </form>
  );
}
