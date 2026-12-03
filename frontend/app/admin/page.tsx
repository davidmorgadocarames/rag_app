// Admin dashboard shell (T13.2.1): a server-side role + MFA check BEFORE anything
// admin-shaped is ever rendered -- never a client-side decision (T12.3.6 case 5). Reuses the
// exact same BFF proxy logic (`lib/bffProxy.ts`) every other route uses, so this check is
// not a second, possibly-drifting implementation of "is this user an admin" -- and doubles
// as the dashboard's own "first data load" (T13.2 rendering rule: SSR shell + server-side
// role/MFA check + first data load; everything live after that is CSR, see
// components/admin/AdminDashboard.tsx).

import { headers } from "next/headers";
import { redirect } from "next/navigation";

import { bffConfig } from "@/lib/bffConfig";
import { proxyToBackend } from "@/lib/bffProxy";
import { loadAdminFeatures } from "@/lib/adminLoadFeatures";
import AdminDashboard from "@/components/admin/AdminDashboard";
import WakeBanner from "@/components/WakeBanner";

export const dynamic = "force-dynamic"; // never statically generated (D12.2) -- a fresh check every time

// 15-F-fix3 (DA re-check on c73f835): the actual decision logic (a BFF config error vs. a
// real cold start vs. a real 4xx) lives in lib/adminLoadFeatures.ts, where `node --test` can
// exercise it directly against an injected config loader/backend call. This wrapper only
// supplies the two Next.js-dependent pieces (`headers()`, `bffConfig()`/`proxyToBackend()`)
// -- same thin-wrapper-around-a-pure-module pattern as middleware.ts.
async function loadFeatures() {
  // next/headers' ReadonlyHeaders only differs from DOM Headers in being read-only --
  // proxyToBackend only ever calls .get() on it, so this cast is structurally safe.
  const incoming = (await headers()) as unknown as Headers;
  return loadAdminFeatures(
    () => bffConfig(),
    (config) =>
      proxyToBackend(
        {
          method: "GET",
          path: "/admin/features",
          search: "",
          headers: incoming,
          body: null,
        },
        config,
      ),
  );
}

export default async function AdminPage() {
  const result = await loadFeatures();

  // T15.9.5 (SSR guard): a forced-change session is authenticated but blocked everywhere
  // except FORCED_CHANGE_ALLOWED_ROUTES on the backend -- redirect server-side rather than
  // ever render the "you do not have access" message below for an account that is actually
  // admin-eligible, just not unblocked yet.
  if (!result.ok && result.forcedChangeRequired) {
    redirect("/change-password");
  }

  if (!result.ok && result.waking) {
    return (
      <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center gap-4 px-6">
        <h1 className="text-2xl font-bold tracking-[0.12em] text-vault-steel-light">Admin</h1>
        <WakeBanner state="waking" />
        <p className="text-sm text-vault-steel">
          <a href="/admin" className="underline">
            Reload this page
          </a>{" "}
          in a little while.
        </p>
      </main>
    );
  }

  if (!result.ok) {
    return (
      <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center gap-4 px-6">
        <h1 className="text-2xl font-bold tracking-[0.12em] text-vault-steel-light">Admin</h1>
        <p className="text-sm text-vault-steel">
          You do not have access to this page. Admin routes require the admin role and a
          fresh two-factor step-up (see{" "}
          <a href="/account/security" className="underline">
            Account security
          </a>
          ).
        </p>
      </main>
    );
  }

  return <AdminDashboard initial={result.data} />;
}
