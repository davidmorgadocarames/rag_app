// Admin "expiring accounts" page (T15.19.2, block inactive-accounts): same SSR shell as
// app/admin/page.tsx -- a server-side role + MFA check BEFORE anything admin-shaped is ever
// rendered (T12.3.6 case 5), reusing the exact same `/admin/features` gate + BFF proxy logic
// every other admin page uses (this is not a second, possibly-drifting "is this user an
// admin" check). The actual expiring-accounts data is fetched client-side by
// InactiveAccountsPanel, same split as the main dashboard's own sections.

import { headers } from "next/headers";
import { redirect } from "next/navigation";

import { bffConfig } from "@/lib/bffConfig";
import { proxyToBackend } from "@/lib/bffProxy";
import { loadAdminFeatures } from "@/lib/adminLoadFeatures";
import InactiveAccountsPanel from "@/components/admin/InactiveAccountsPanel";
import WakeBanner from "@/components/WakeBanner";

export const dynamic = "force-dynamic"; // never statically generated (D12.2) -- a fresh check every time

async function loadGate() {
  const incoming = (await headers()) as unknown as Headers;
  return loadAdminFeatures(
    () => bffConfig(),
    (config) =>
      proxyToBackend(
        { method: "GET", path: "/admin/features", search: "", headers: incoming, body: null },
        config,
      ),
  );
}

export default async function AdminInactiveAccountsPage() {
  const result = await loadGate();

  if (!result.ok && result.forcedChangeRequired) {
    redirect("/change-password");
  }

  if (!result.ok && result.waking) {
    return (
      <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center gap-4 px-6">
        <h1 className="text-2xl font-bold tracking-[0.12em] text-vault-steel-light">
          Inactive accounts
        </h1>
        <WakeBanner state="waking" />
        <p className="text-sm text-vault-steel">
          <a href="/admin/inactive" className="underline">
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
        <h1 className="text-2xl font-bold tracking-[0.12em] text-vault-steel-light">
          Inactive accounts
        </h1>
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

  return (
    <main className="mx-auto flex min-h-screen max-w-3xl flex-col gap-6 px-6 py-10">
      <div className="flex items-baseline justify-between gap-2">
        <h1 className="text-2xl font-bold tracking-[0.12em] text-vault-steel-light">
          Inactive accounts
        </h1>
        <a href="/admin" className="text-xs text-vault-text-muted underline">
          Back to admin dashboard
        </a>
      </div>
      <InactiveAccountsPanel />
    </main>
  );
}
