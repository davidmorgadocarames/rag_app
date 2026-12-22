// "Users & departments" admin page (T21.1.3): a server-side role + MFA check BEFORE
// anything admin-shaped is ever rendered -- same SSR-guard-then-CSR shape as app/admin/
// page.tsx (T13.2 rendering rule). No mockup exists for this section (follow-mockup-exactly
// rule: a screen with no mockup keeps the existing app style) -- reuses the Accounts/Erasure
// panels' card/table shapes.

import { headers } from "next/headers";
import { redirect } from "next/navigation";

import { bffConfig } from "@/lib/bffConfig";
import { proxyToBackend } from "@/lib/bffProxy";
import WakeBanner from "@/components/WakeBanner";

import type { AdminDepartmentsResponse, AdminUsersResponse, DepartmentOut } from "./api";
import DepartmentsAdmin from "./DepartmentsAdmin";
import { loadAdminJson } from "./loadAdminJson";

export const dynamic = "force-dynamic"; // never statically generated -- a fresh check every time

async function loadPage() {
  const incoming = (await headers()) as unknown as Headers;
  const config = bffConfig();
  const call = (path: string) =>
    proxyToBackend({ method: "GET", path, search: "", headers: incoming, body: null }, config);

  const usersResult = await loadAdminJson<typeof config, AdminUsersResponse>(
    () => config,
    () => call("/admin/users"), // first page (backend default size == ADMIN_USERS_PAGE_SIZE)
  );
  if (!usersResult.ok) {
    return { usersResult, departments: [] as DepartmentOut[] };
  }
  const departmentsResult = await loadAdminJson<typeof config, AdminDepartmentsResponse>(
    () => config,
    () => call("/admin/departments"),
  );
  return {
    usersResult,
    departments: departmentsResult.ok ? departmentsResult.data.departments : [],
  };
}

export default async function DepartmentsPage() {
  const { usersResult, departments } = await loadPage();

  // T15.9.5 (SSR guard): same discipline as app/admin/page.tsx.
  if (!usersResult.ok && usersResult.forcedChangeRequired) {
    redirect("/change-password");
  }

  if (!usersResult.ok && usersResult.waking) {
    return (
      <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center gap-4 px-6">
        <h1 className="text-2xl font-bold tracking-[0.12em] text-vault-steel-light">
          Users &amp; departments
        </h1>
        <WakeBanner state="waking" />
        <p className="text-sm text-vault-steel">
          <a href="/admin/departments" className="underline">
            Reload this page
          </a>{" "}
          in a little while.
        </p>
      </main>
    );
  }

  if (!usersResult.ok) {
    return (
      <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center gap-4 px-6">
        <h1 className="text-2xl font-bold tracking-[0.12em] text-vault-steel-light">
          Users &amp; departments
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
    <DepartmentsAdmin
      initialUsers={usersResult.data.users}
      initialTotal={usersResult.data.total}
      initialDepartments={departments}
    />
  );
}
