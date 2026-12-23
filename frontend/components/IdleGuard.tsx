"use client";

// T15.2.9 (DEBT-055d): 15-minute idle timeout for EVERY account (matches the backend's now-
// unified `rag_app.sessions.IDLE_TIMEOUT_MINUTES`). Thin wrapper only (proxy.ts's own
// convention): the real logic is the Next.js-import-free `lib/idleTimer.ts`, tested there --
// this file is wiring (DOM activity listeners, the `logout()` call, the modal), never unit-
// tested directly.
//
// On expiry the CURRENT PAGE stays visible under a modal (text + ONE button -> /login) --
// no silent redirect, per the plan's exact wording. The modal appears on every protected
// path (`lib/authGuard.ts`'s own PROTECTED_PATHS, the same list the middleware's UX-only
// guard already uses) and nowhere else (there is no session to expire on /login itself).
//
// The actual security boundary is still the SERVER's own idle_expires_at (sessions.py) --
// this timer is a client-side UX convenience that happens to line up with it; a client that
// never fires it (clock skew, a backgrounded tab the browser throttled) is still rejected by
// the backend on its very next call, same as any other idle-expired session.
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";

import { isProtectedPath } from "@/lib/authGuard";
import { createCrossTabActivity } from "@/lib/crossTabActivity";
import { createIdleWatch, type IdleWatch } from "@/lib/idleTimer";
import { logout } from "@/lib/api";

const IDLE_TIMEOUT_MINUTES = 15;
const ACTIVITY_EVENTS = ["mousedown", "keydown", "scroll", "touchstart"] as const;

export default function IdleGuard({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const [expired, setExpired] = useState(false);
  const watchRef = useRef<IdleWatch | null>(null);

  useEffect(() => {
    // T15.5.2 (Next 16 upgrade, eslint-plugin-react-hooks v7): deliberate reset of the expired
    // modal whenever the path changes (new protected page after a redirect) -- the new
    // `set-state-in-effect` rule prefers deriving this via a `key` prop, but `pathname` already
    // drives the rest of this effect's own watcher re-arm below; splitting the reset into a
    // second effect would not change behaviour, only add an extra render. Accepted pattern.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setExpired(false);
    if (!isProtectedPath(pathname)) return;

    const watch = createIdleWatch({
      timeoutMs: IDLE_TIMEOUT_MINUTES * 60_000,
      onExpire: () => {
        setExpired(true);
        // Best-effort: the server's own idle_expires_at already governs the real boundary
        // even if this call fails (offline, already expired server-side, etc).
        logout().catch(() => {});
      },
    });
    watchRef.current = watch;

    // FE-M5 (bugs-now, 2026-12-23): without this, each tab's watch was fed ONLY by that
    // tab's own activity events -- an idle tab (e.g. this chat page, left open in the
    // background while the user works in an admin tab) still called `logout()` after 15
    // minutes and killed the session both tabs shared. `null` (neither `BroadcastChannel`
    // nor the `localStorage` fallback usable in this runtime) means there are no other tabs
    // to coordinate with: falls back to the local-only behaviour above, never less safe
    // than before this fix.
    const crossTab = createCrossTabActivity();
    const unsubscribeCrossTab = crossTab?.subscribe(() => watch.touch());

    const touch = () => {
      watch.touch();
      crossTab?.notify();
    };
    for (const evt of ACTIVITY_EVENTS) {
      window.addEventListener(evt, touch, { passive: true });
    }
    return () => {
      watch.stop();
      for (const evt of ACTIVITY_EVENTS) {
        window.removeEventListener(evt, touch);
      }
      unsubscribeCrossTab?.();
      crossTab?.close();
    };
  }, [pathname]);

  return (
    <>
      {children}
      {expired && (
        <div
          role="dialog"
          aria-modal="true"
          data-testid="idle-timeout-modal"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 px-6"
        >
          <div className="max-w-sm border border-vault-steel-dark bg-vault-bg p-6 text-center">
            <p className="text-sm text-vault-steel-light">
              You have been signed out after {IDLE_TIMEOUT_MINUTES} minutes of inactivity.
            </p>
            <button
              type="button"
              onClick={() => router.push("/login")}
              className="mt-4 w-fit cursor-pointer border border-vault-steel-dark px-4 py-2 text-sm tracking-[0.1em] text-vault-steel transition-colors hover:border-vault-steel hover:text-vault-steel-light"
            >
              Back to login
            </button>
          </div>
        </div>
      )}
    </>
  );
}
