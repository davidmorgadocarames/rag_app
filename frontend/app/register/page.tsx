// T15.9.4/T15.9.5 (DEC-072 = D1): SSR shell (this file, same pattern as app/reset/page.tsx)
// + CSR form (RegisterPanel). `invite` is read server-side from the URL the admin's
// "create invite" response returned (`register_link`, lib/api.ts's AdminCreateInviteResponse)
// -- changes-since-plan item (c): with no invite in the URL this shows a neutral
// "registration is by invitation" message, never a form, so there is no open, always-visible
// self-service signup anywhere in the UI (closed signup in both AUTH_MODE values, T15.9.1).
import RegisterPanel from "./RegisterPanel";

export default async function RegisterPage({
  searchParams,
}: {
  searchParams: Promise<{ invite?: string }>;
}) {
  const { invite } = await searchParams;
  return (
    <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center gap-6 px-6">
      <h1 className="text-2xl font-bold tracking-[0.12em] text-vault-steel-light">
        Create access
      </h1>
      <RegisterPanel invite={invite ?? ""} />
    </main>
  );
}
