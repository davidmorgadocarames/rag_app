# Optional single sign-on (generic OIDC)

SecRAG can authenticate accounts through any self-hosted OpenID Connect identity provider,
instead of (or alongside) the built-in email/password login. The feature is **off by
default** on every deployment target: its routes are not even mounted until an operator
deliberately turns it on, and an unconfigured deployment behaves exactly as if the feature
did not exist.

## What it does

- Authorization-code flow with PKCE (RFC 7636) — no implicit flow, no bearer token ever
  handed to the browser.
- The ID token's signature is verified against the identity provider's own published JSON
  Web Key Set, with a fixed algorithm allow-list (no `none` algorithm, no client-supplied
  key).
- On first login, a local account is created automatically — no local password is ever set
  for it. A stable `(issuer, subject)` identity is what links subsequent logins back to the
  same account (never the email address alone): an email that already belongs to an
  existing local-password or admin-invited account is refused rather than silently adopted.
- A configurable ID-token claim (`groups` by default) is resolved through an admin-managed
  mapping table to a department. A group with no mapping, or a claim the identity provider
  does not send at all, falls back to the built-in placeholder "demo" department — never an
  error, and never a default role with standing access to company documents or tools.
- Nothing in the login path ever reads a role/admin-shaped claim from the identity provider.
  A brand-new account is always created with the ordinary user role; the only way an
  account ever becomes an administrator is the existing offline bootstrap command, which
  this feature does not touch. At least one such local administrator account (its own
  password and multi-factor enrolment, created the same way as today) should always exist
  as an emergency access path, independent of whichever identity provider is configured.
- An optional "require identity-provider MFA" setting refuses a login whose ID token does
  not report a multi-factor authentication method. When satisfied, it also satisfies this
  app's own step-up multi-factor requirement for that session, exactly like completing the
  app's own one-time code would — an operator who leaves the option off instead relies on
  the app's own authenticator-app step-up.

## Configuring it

Set the identity provider's issuer URL, client id, client secret and the redirect URL
registered with it. The redirect URL must point back at this application's own callback
route through its usual public entry point (not directly at the backend). Leaving any of
these unset keeps the feature unreachable even once its routes are mounted.

The claim name used for group membership, and whether an identity-provider-reported MFA
factor is required, are both separate settings with safe defaults (`groups`, and off).

Group-to-department mappings are managed from the admin panel, the same way departments
themselves are — a brand-new identity-provider group is one admin-created row, never a
code change.

## Testing locally with a throwaway identity provider

[Dex](https://dexidp.io/) is a small, open-source OpenID Connect provider well suited to
local testing: a static user list and a static client registration are enough to exercise
the whole flow end to end without any real external account. It is wired as an optional
service in the local compose stack, started only on demand, never as part of the default
stack a developer brings up for ordinary work.

## Self-reported boundaries

- The identity-provider link table relies on its foreign key's cascading delete alone when
  an account is permanently removed; it does not yet have the same explicit, defence-in-depth
  purge step the department-membership tables added for themselves. The cascade already
  makes a stray row impossible — the gap is only that extra belt, not correctness.
- The same-origin reverse-proxy layer in front of this application needed one small fix to
  stop it from silently following a redirect itself instead of handing it to the browser —
  every other route in this application returns a direct JSON response, so this had never
  come up before.
- A Kubernetes-specific profile for the local test identity provider (mirroring the
  Docker-only one this block ships) is not built yet; the compose-only profile is a
  deliberately scoped first step, not a parity gap in the product itself (the test provider
  is tooling, not a deployed feature).
