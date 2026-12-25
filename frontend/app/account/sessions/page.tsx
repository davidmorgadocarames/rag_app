"use client";

// T15.2.1/T15.2.2: active-sessions list + "log out everywhere". No mockup exists for this
// screen (follow-mockup-exactly rule: "if a screen has no mockup, keep the existing
// account-page style and say so") -- kept in the SAME CSR-after-middleware-guard convention
// and vault-steel/border styling as /account and /account/security.
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";

import {
  type AccountSession,
  ApiError,
  isForcedPasswordChangeError,
  isMfaEnrollmentRequiredError,
  isMfaVerificationRequiredError,
  listSessions,
  logoutEverywhere,
} from "@/lib/api";

function formatTimestamp(iso: string): string {
  // No extra date library -- the same plain `Date` formatting the rest of the app relies on
  // (no other page in this codebase pulls one in either).
  return new Date(iso).toLocaleString();
}

export default function AccountSessionsPage() {
  const router = useRouter();
  const [sessions, setSessions] = useState<AccountSession[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loggedOutEverywhere, setLoggedOutEverywhere] = useState(false);
  // ASVS V7.1.2 (block asvs-auth-recovery): "an older session was signed out because you
  // reached the session limit" -- shown once, from the backend's own one-time flag.
  const [sessionCapNotice, setSessionCapNotice] = useState(false);

  function handleError(err: unknown) {
    // T15.9.5: a forced-change session goes to /change-password, never /login.
    if (isForcedPasswordChangeError(err)) {
      router.replace("/change-password");
      return;
    }
    // T15.24.1: an unenrolled session goes to the forced enrolment flow; one that has not
    // yet verified THIS login goes back to /login.
    if (isMfaEnrollmentRequiredError(err)) {
      router.replace("/account/security");
      return;
    }
    if (isMfaVerificationRequiredError(err)) {
      router.replace("/login");
      return;
    }
    if (err instanceof ApiError && err.status === 401) {
      router.replace("/login");
      return;
    }
    setError(err instanceof Error ? err.message : "Something went wrong");
  }

  useEffect(() => {
    // Same "CSR re-check" pattern as /account (T12.1.9): the middleware already redirected
    // a visitor with no session cookie at all before this ever renders.
    listSessions()
      .then((res) => {
        setSessions(res.sessions);
        setSessionCapNotice(res.session_cap_notice);
      })
      .catch(handleError);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- handleError is stable enough here
  }, [router]);

  async function onLogoutEverywhere() {
    setError(null);
    try {
      await logoutEverywhere();
      setLoggedOutEverywhere(true);
    } catch (err) {
      handleError(err);
    }
  }

  if (loggedOutEverywhere) {
    return (
      <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center gap-6 px-6">
        <h1 className="text-2xl font-bold tracking-[0.12em] text-vault-steel-light">
          Signed out everywhere
        </h1>
        <p className="text-sm text-vault-steel-light" role="status">
          Every session on this account, including this one, has been signed out.
        </p>
        <button
          type="button"
          onClick={() => router.push("/login")}
          className="w-fit cursor-pointer border border-vault-steel-dark px-4 py-2 text-sm tracking-[0.1em] text-vault-steel transition-colors hover:border-vault-steel hover:text-vault-steel-light"
        >
          Back to login
        </button>
      </main>
    );
  }

  return (
    <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center gap-6 px-6">
      <h1 className="text-2xl font-bold tracking-[0.12em] text-vault-steel-light">
        Active sessions
      </h1>

      {error && <p className="text-sm text-vault-danger-text">{error}</p>}

      {sessionCapNotice && (
        <p className="text-sm text-vault-amber" role="status" data-testid="session-cap-notice">
          An older session was signed out because you reached the session limit.
        </p>
      )}

      {sessions === null && <p className="text-sm text-vault-steel">Loading…</p>}

      {sessions !== null && (
        <ul className="flex flex-col gap-3" data-testid="session-list">
          {sessions.map((s) => (
            <li
              key={s.id}
              data-testid="session-row"
              className={`border p-3 ${
                s.current ? "border-vault-amber" : "border-vault-steel-dark"
              }`}
            >
              <p className="text-sm text-vault-steel-light">
                {s.device_hint ?? "Unknown device"}
                {s.current && (
                  <span className="ml-2 text-xs tracking-[0.1em] text-vault-amber">
                    THIS DEVICE
                  </span>
                )}
              </p>
              <p className="mt-1 text-xs text-vault-steel">
                Created {formatTimestamp(s.created_at)} · Last seen{" "}
                {formatTimestamp(s.last_seen_at)}
              </p>
            </li>
          ))}
        </ul>
      )}

      <div className="mt-2 border border-vault-danger p-4">
        <p className="text-sm text-vault-danger-text">
          Signs every device out, including this one — use this if you suspect another
          device is signed in without your knowledge.
        </p>
        <button
          type="button"
          onClick={onLogoutEverywhere}
          className="mt-3 w-fit cursor-pointer border border-vault-danger bg-transparent px-4 py-2 text-sm tracking-[0.1em] text-vault-danger-text transition-colors hover:bg-vault-danger hover:text-vault-bg"
        >
          Log out everywhere
        </button>
      </div>
    </main>
  );
}
