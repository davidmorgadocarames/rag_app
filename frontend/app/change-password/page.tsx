// T15.9.2 (backend route) / T15.9.5 (this shell): SSR shell (this file, same pattern as
// app/reset/page.tsx and app/login/page.tsx -- the background reaches the browser in the
// server-rendered HTML) + CSR form (ChangePasswordPanel). Reached either directly by an
// authenticated-but-forced-change session (every other protected page's own guard redirects
// here, see lib/authGuard.ts/app/admin/page.tsx/app/account/page.tsx etc.) or by a visitor
// who simply typed the URL -- the panel itself only ever needs the session cookie + CSRF
// header, never a token from the query string (unlike /reset, which consumes an
// unauthenticated one-time token).
import ChangePasswordPanel from "./ChangePasswordPanel";

export default function ChangePasswordPage() {
  return (
    <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center gap-6 px-6">
      <h1 className="text-2xl font-bold tracking-[0.12em] text-vault-steel-light">
        Change your password
      </h1>
      <p className="text-sm text-vault-steel">
        Your account requires a password change before you can continue.
      </p>
      <ChangePasswordPanel />
    </main>
  );
}
