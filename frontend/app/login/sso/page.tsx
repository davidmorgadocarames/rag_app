// Optional single sign-on entry point (dormant/X13 until a reviewed promotion launches the
// backend feature -- see docs/SSO.md). A server component: a plain top-level link starts
// the authorization-code redirect through the BFF (`/api/auth/sso/login`), no client JS
// needed. While the feature is dormant the backend route does not exist, so this link's
// target 404s -- the same "behaves as if it does not exist" contract every dormant feature
// gets, nothing special-cased here.
export default function SsoLoginPage() {
  return (
    <main className="relative flex min-h-screen flex-col items-center justify-center bg-vault-bg px-4">
      <div className="max-w-sm text-center text-vault-text">
        <h1 className="mb-4 text-xl">Sign in with your organisation</h1>
        <a
          href="/api/auth/sso/login"
          className="inline-block rounded border border-vault-text px-4 py-2 hover:bg-vault-text/10"
        >
          Continue
        </a>
      </div>
    </main>
  );
}
