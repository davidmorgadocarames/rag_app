// Shared helpers for the Playwright specs under this directory (T12.1.10, T12.2.3/T12.2.5).
// Each spec is started by its own `scripts/gate.sh` step against the SAME native
// backend+frontend pair (`step_e2e`/`step_security-headers`/`step_zap-baseline` all reuse
// `e2e_start_backend`/`e2e_start_frontend`) -- never run concurrently, so sharing these pure
// UI-driving helpers across spec files is safe.
import { expect, type Page } from "@playwright/test";

import { previousTotpCode, totpCode, waitForFreshTotpStep } from "./totp.ts";

export function uniqueEmail(prefix = "e2e"): string {
  return `${prefix}-${Date.now()}-${Math.random().toString(16).slice(2)}@example.test`;
}

export async function openVaultDoor(page: Page): Promise<void> {
  // `reducedMotion: "reduce"` (playwright.config.ts) makes VaultDoor skip straight to the
  // open state synchronously, so the panel's `pointer-events` switches to `auto` right
  // away -- `.click()` (not `.waitFor("visible")`, which Playwright considers true even
  // while `pointer-events: none`/`opacity-0`, proven wrong the hard way: a real run got
  // stuck here for the full 60s test timeout before this fix) actually waits for that.
  await page.getByRole("button", { name: "ABRIR" }).click();
  await page.getByPlaceholder("email").click();
}

export async function registerAndReachChat(
  page: Page,
  email: string,
  password: string,
): Promise<void> {
  // T15.9.1/T15.9.5 (DEC-072, closed signup): LoginPanel's old "Need access? Register"
  // inline form is gone -- the real UI path now needs an admin-generated invite link (its
  // own coverage: access-modes.spec.ts, which intercepts the request instead of spending a
  // real registration here -- see that file's own DA-14-D2-2 budget comment). Every caller
  // of this shared helper just wants a LOGGED-IN ordinary user, so this registers the one
  // fresh account directly against the BFF (still a real POST /auth/register, still counted
  // by e2eSignupBudget.test.ts's ALLOWED_FILES/CALL_RE, same accounting as before this
  // change) and reaches chat through the real UI exactly as before (ENV=dev:
  // REQUIRE_EMAIL_VERIFICATION defaults to false, so an unverified account can still log in
  // -- the dedicated Mailpit verification flow is exercised by auth.spec.ts's own test, not
  // every caller here).
  const response = await page.request.post("/api/auth/register", {
    data: { email, password },
  });
  if (!response.ok()) {
    throw new Error(
      `registerAndReachChat: POST /auth/register failed (${response.status()})`,
    );
  }
  await page.goto("/login");
  await openVaultDoor(page);
  await page.getByPlaceholder("email").fill(email);
  await page.getByPlaceholder(/password/).fill(password);
  await page.getByRole("button", { name: "ENTER" }).click();
  // T15.24.1 (ASVS V6.3.3, DEC-156 Q1): a brand-new account has no enabled UserMfa record,
  // so login() routes it to the forced enrolment screen (/account/security) instead of
  // /chat -- this function deliberately keeps that PRE-BLOCK-SHAPED behaviour (register/log
  // in through the UI, nothing more) rather than auto-completing enrolment itself:
  // `mfa.spec.ts` needs THIS exact call to land on /account/security with MFA still
  // untouched (it tests the enrolment UI itself next) -- a FIRST ATTEMPT at a one-size-
  // fits-all auto-MFA inside this function broke that spec for real while drafting the
  // original block. A caller that wants an ordinary /chat session instead calls the
  // dedicated `completeForcedEnrollment` helper below right after this one (T15.24.1 fix
  // round 1: admin.spec.ts, security-headers.spec.ts's own inline register).
}

/** Logs in an ALREADY-EXISTING account (T13.2.10: the e2e admin, seeded directly in the
 * database by `scripts/gate.sh`'s `e2e_seed_admin` -- never through a route, T12.3.3) --
 * `registerAndReachChat` above always registers a brand new one first.
 *
 * T15.24.1 fix round 1 (ASVS V6.3.3, DEC-156 Q1): login() now forces EVERY account through
 * an MFA step. Two shapes the seeded account can be in, both handled here so every EXISTING
 * caller keeps reaching /chat without its own edit (the DA review's own recommendation --
 * fixing it once here is far cheaper than auditing every spec by hand):
 *   - seeded `--with-mfa` (`scripts/gate.sh`'s `E2E_TOTP_SECRET`, shared by every such
 *     account): the password step swaps the SAME `/login` page to a "VERIFY IDENTITY" code
 *     form (`LoginPanel.tsx`) instead of navigating anywhere -- completed below with
 *     `mfaSecret` (an explicit override, for an account this suite enrolled itself with its
 *     OWN random secret -- e.g. a second `loginAndReachChat` call reusing `adminSecret` from
 *     an earlier `enrolAndStepUpMfa`) or, by default, the shared `E2E_TOTP_SECRET`.
 *   - still genuinely unenrolled (the default -- most seeded admins are deliberately left
 *     this way so their OWN spec can do a REAL first-time enrolment through the UI,
 *     DEBT-051/DEC-041's precedent): the backend redirects straight to `/account/security`;
 *     nothing to complete here, the caller's own `enrolAndStepUpMfa` picks it up from there,
 *     exactly as before this fix. */
export async function loginAndReachChat(
  page: Page,
  email: string,
  password: string,
  mfaSecret?: string,
): Promise<void> {
  await page.goto("/login");
  await openVaultDoor(page);
  await page.getByPlaceholder("email").fill(email);
  await page.getByPlaceholder(/password/).fill(password);
  await page.getByRole("button", { name: "ENTER" }).click();

  const codeInput = page.getByPlaceholder("code");
  const mfaCodeStepShown = await codeInput
    .waitFor({ state: "visible", timeout: 3_000 })
    .then(() => true)
    .catch(() => false);
  if (!mfaCodeStepShown) return;

  const secret = mfaSecret ?? process.env.E2E_TOTP_SECRET;
  if (!secret) {
    throw new Error(
      "loginAndReachChat: the account already has MFA enabled but no secret was given " +
        "(pass mfaSecret explicitly, or set E2E_TOTP_SECRET for a --with-mfa seeded account)",
    );
  }
  await waitForFreshTotpStep();
  await codeInput.fill(totpCode(secret));
  await page.getByRole("button", { name: "VERIFY" }).click();
}

/** T15.24.1 fix round 1 (DEC-156 Q1): completes the forced FIRST-login enrolment screen
 * (`registerAndReachChat` always lands a brand-new account here, never on /chat) for a
 * caller that just wants an ordinary logged-in session and does not itself test the
 * enrolment UI -- `mfa.spec.ts` deliberately does NOT call this (it tests that screen next,
 * right after a bare `registerAndReachChat`). Confirming a brand-new secret already
 * satisfies this session's own login-MFA proof (`rag_app.api.admin.mfa_confirm`), so unlike
 * `enrolAndStepUpMfa` (which re-enrols an ALREADY-authenticated session and needs a
 * separate step-up call after), one confirm is enough here -- the page's own "Continue to
 * the app" link (DEC-157) is the real exit, never a raw `page.goto`. */
export async function completeForcedEnrollment(page: Page, password: string): Promise<string> {
  await expect(page).toHaveURL(/\/account\/security$/);
  await page.getByLabel(/Confirm your current password/).fill(password);
  await page.getByRole("button", { name: "Start enrolment" }).click();

  const secretText = await page.getByText(/^Secret: /).textContent();
  const secret = secretText?.replace("Secret: ", "").trim();
  if (!secret) throw new Error("MFA secret was not rendered");

  await waitForFreshTotpStep();
  await page.getByLabel(/6-digit code your app shows/).fill(totpCode(secret));
  await page.getByRole("button", { name: "CONFIRM" }).click();
  await expect(page.getByText("Two-factor authentication is enabled.")).toBeVisible();

  await page.getByRole("link", { name: "Continue to the app" }).click();
  await expect(page).toHaveURL(/\/chat$/);
  return secret;
}

/** T13.2.10: enrol + confirm + step up MFA for real through the UI (a real TOTP code
 * from the real backend-issued secret, `e2e/totp.ts`). Shared by admin-dashboard.spec.ts
 * and security-headers.spec.ts's `/admin` walk (DEC-036). Returns the raw TOTP secret
 * (T13.7.5/DEBT-051) so a caller can later prove a step-up-only session with
 * `stepUpOnlyMfa` below, without ever re-enrolling.
 *
 * T15.2.12/DEBT-052: the backend's TOTP anti-replay now refuses the exact same time-step
 * twice, so the CONFIRM code below is `previousTotpCode` and the step-up code is the
 * genuinely current `totpCode` -- never the same code twice, and never a code for a step
 * real wall-clock time has not reached yet either (an earlier version of this fix advanced
 * the STEP-UP call instead, which claims a step ahead of real time: `stepUpOnlyMfa`,
 * re-using this same secret in a LATER, separate test, then computes the genuinely current
 * code and gets refused because real time had not yet caught up to the already-claimed
 * future step -- found failing for real in `admin-dashboard.spec.ts`). Advancing the
 * EARLIER call backwards instead keeps every claim at or behind real time. */
export async function enrolAndStepUpMfa(page: Page, password: string): Promise<string> {
  // T15.24.2 (ASVS V7.5.1, require_fresh_reauth): the account's own current password is
  // now required before enrolling at all -- the SAME field the UI reuses for the
  // re-enrolment form (`stepUpOnlyMfa`'s own screen never shows "Start enrolment" at all,
  // so it needs no password fill here).
  await page.goto("/account/security");
  await page.getByLabel(/Confirm your current password/).fill(password);
  await page.getByRole("button", { name: "Start enrolment" }).click();

  const secretText = await page.getByText(/^Secret: /).textContent();
  const secret = secretText?.replace("Secret: ", "").trim();
  if (!secret) throw new Error("MFA secret was not rendered");

  // T15.14.2 fix round 4: `previousTotpCode` deliberately uses the step BEFORE "now"
  // (`k = c - 1`, see that function's own comment) so this call's code never collides with
  // the step-up call's `totpCode` below. That backward shift, combined with
  // `verify_totp_code_with_step`'s `valid_window=1` (accepts server-step-1..server-step+1,
  // `rag_app/mfa.py`), means this code is ONLY still acceptable while the server's own
  // current step has not yet advanced past the step it was generated for -- i.e. whatever
  // real time remains in step `c` when the code is computed, with NO slack at all once that
  // step rolls over. Under heavy host load (confirmed: concurrent `gate.sh` runs pushed load
  // average past 30, this block's own fix round 1-3 logs), the real round trip for
  // `/account/mfa/confirm` (network + backend processing, itself contended for CPU) can
  // legitimately take long enough to cross that boundary -- found as the real cause of
  // access-modes.spec.ts:53/128/146, admin-dashboard.spec.ts:44/219/272 and
  // switches.spec.ts:64 all failing at THIS exact line across three different seeded admin
  // accounts in the same gate run (never the same account -- ruling out a replay/lockout
  // collision between them), all failing only at CONFIRM, never at the unshifted step-up
  // code below (which keeps up to a full extra step of slack, `c` in {s-1,s,s+1} vs this
  // call's {s,s+1,s+2} with s>=c always -- i.e. only s==c actually passes). Waiting for a
  // FRESH step boundary right before computing this code (the same primitive
  // `stepUpOnlyMfa` already uses for its own, unrelated race -- DEBT-052) maximises the real
  // time available before the step rolls over, up to a near-full 30s of margin instead of an
  // arbitrary, possibly near-zero one -- it does not touch the backend's anti-replay/lockout,
  // widen its window, or raise any test timeout (DEC-100).
  await waitForFreshTotpStep();
  await page.getByLabel(/6-digit code your app shows/).fill(previousTotpCode(secret));
  await page.getByRole("button", { name: "CONFIRM" }).click();
  await expect(page.getByText("Two-factor authentication is enabled.")).toBeVisible();

  await page.getByLabel(/Step up this session now/).fill(totpCode(secret));
  await page.getByRole("button", { name: "Step up" }).click();
  await expect(page.getByText("MFA verified.")).toBeVisible();
  return secret;
}

/** T13.7.5/DEBT-051: steps up a session for an account that ALREADY has MFA enabled
 * (`secret` from an earlier `enrolAndStepUpMfa` call, possibly in a different session/
 * browser context) -- never touches enrolment. Proves `/account/security` shows only the
 * step-up form for a returning account (no "Start enrolment"/QR code) and that pressing
 * Enter in the code field submits it (no button click).
 *
 * T15.2.12/DEBT-052: `secret` is one `enrolAndStepUpMfa` already stepped up with, possibly
 * moments ago in an earlier test -- headless Playwright can run fast enough that the
 * "genuinely current" code would be the EXACT SAME one already claimed for that step-up,
 * which the backend correctly refuses as a replay (found failing for real). Waits for a
 * fresh TOTP step first, rather than guessing an offset, so the code computed here was
 * never possibly used by anything earlier. */
export async function stepUpOnlyMfa(page: Page, secret: string): Promise<void> {
  await page.goto("/account/security");
  await expect(page.getByRole("button", { name: "Start enrolment" })).toHaveCount(0);
  await expect(page.getByTestId("mfa-qr-code")).toHaveCount(0);

  await waitForFreshTotpStep();
  const codeInput = page.getByLabel(/Step up this session now/);
  await codeInput.fill(totpCode(secret));
  await codeInput.press("Enter");
  await expect(page.getByText("MFA verified.")).toBeVisible();
}
