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
  for it, and neither forgotten-password nor a local password login ever work for it
  afterwards (its only way in is this identity provider). A stable `(issuer, subject)`
  identity is what links subsequent logins back to the same account (never the email
  address alone, compared case-insensitively): an email that already belongs to an
  existing local-password or admin-invited account is refused rather than silently
  adopted. The identity provider's own `email_verified` claim is honoured — an email it
  does not assert as verified is never used to link or create an account; the login still
  succeeds, just with no email stored.
- A configurable ID-token claim (`groups` by default) is resolved through an admin-managed
  mapping table to a department, re-resolved on EVERY login (not just the first) — a group
  removed at the identity provider removes the department here too. A group with no
  mapping, or a claim the identity provider does not send at all, falls back to the
  built-in placeholder "demo" department — never an error, and never a default role with
  standing access to company documents or tools.
- Nothing in the login path ever reads a role/admin-shaped claim from the identity provider.
  A brand-new account is always created with the ordinary user role; the only way an
  account ever becomes an administrator is the existing offline bootstrap command, which
  this feature does not touch. At least one such local administrator account (its own
  password and multi-factor enrolment, created the same way as today) should always exist
  as an emergency access path, independent of whichever identity provider is configured.
- An optional "require identity-provider MFA" setting refuses a login whose ID token does
  not report a multi-factor authentication method — read from the standard `amr`/`acr`
  claims, restricted to values that actually represent a second factor used alongside
  something else (a bare biometric or possession claim with nothing else present does not
  count, nor does a general trust/assurance-level string). When satisfied, it also
  satisfies this app's own step-up multi-factor requirement for that session, exactly like
  completing the app's own one-time code would — an operator who leaves the option off
  instead relies on the app's own authenticator-app step-up, which still applies to every
  identity-provider login the same way it applies to a local one.
- The local, break-glass administrator account's own password-and-one-time-code login is
  completely unaffected by whether or how this feature is configured — it is a separate
  code path this feature never touches.

## Configuring it

Set the identity provider's issuer URL, client id, client secret and the redirect URL
registered with it. The redirect URL must point back at this application's own callback
route through its usual public entry point (not directly at the backend). Leaving any of
these unset keeps the feature unreachable even once its routes are mounted.

The claim name used for group membership, and whether an identity-provider-reported MFA
factor is required, are both separate settings with safe defaults (`groups`, and off).

Group-to-department mappings are managed through a dedicated set of admin API endpoints
(`GET`/`POST /admin/sso/group-map`, `DELETE /admin/sso/group-map/{id}`), the same
permission and step-up discipline as every other admin action — a brand-new
identity-provider group is one admin-created row, never a code change. There is no
dedicated admin-panel screen for it yet; an admin configures it directly against the API
until a follow-up adds one.

## Testing locally with a throwaway identity provider

[Dex](https://dexidp.io/) is a small, open-source OpenID Connect provider well suited to
local testing: a static user list and a static client registration are enough to exercise
the whole flow end to end without any real external account. It is wired as an optional
service in the local compose stack, started only on demand, never as part of the default
stack a developer brings up for ordinary work. An automated gate step runs the full login
flow against a real, disposable instance of it (discovery, the authorization-code exchange
and the ID token's signature verification all go over the network, never mocked) — see
`docs/DEPLOYMENT_TARGETS.md`'s X12 exception for why this is Docker-only today.

## Self-reported boundaries

- A Kubernetes-specific profile for the local test identity provider (mirroring the
  Docker-only one this block ships) is not built yet; the compose-only profile is a
  deliberately scoped first step, not a parity gap in the product itself (the test provider
  is tooling, not a deployed feature) — see `docs/DEPLOYMENT_TARGETS.md`'s X12 exception.
- There is no explicit requirement that the issuer URL use `https://` outside local
  development — a common OpenID Connect hardening step this feature does not add yet (the
  discovery document's own asserted issuer IS compared against the configured one).
- With the "require identity-provider MFA" setting left off and no multi-factor claim
  present, a session relies on this application's own authenticator-app step-up for
  anything that needs it — exactly the same reliance an ordinary local login already has
  today (neither path enforces a one-time code at the login step itself yet). A later
  change that adds that enforcement everywhere needs to cover this login path too.

## Launch dependency

This feature stays dormant — not launched on any deployment — until login-time
multi-factor enforcement covers the single sign-on callback the same way it will cover a
local login (an identity-provider-reported factor satisfying it, as above, or the
application's own one-time code otherwise). This is not a setting a deployment can flip on
its own: a dormant feature's routes are only ever mounted by a reviewed promotion
("preview everything" is test-only and never applied to a real deployment), so that
promotion review is where this dependency is checked — the feature cannot reach a real
user before it is satisfied.
