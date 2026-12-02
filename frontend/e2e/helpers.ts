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
  invite?: string,
): Promise<void> {
  // T15.9.1/T15.9.5 (DEC-072, closed signup): LoginPanel's old "Need access? Register"
  // inline form is gone -- the real UI path now needs an admin-generated invite link.
  // Every caller of this shared helper just wants a LOGGED-IN ordinary user, so this
  // registers the one fresh account directly against the BFF (still a real
  // POST /auth/register, still counted by e2eSignupBudget.test.ts's ALLOWED_FILES/CALL_RE,
  // same accounting as before this change) and reaches chat through the real UI exactly as
  // before (ENV=dev: REQUIRE_EMAIL_VERIFICATION defaults to false, so an unverified account
  // can still log in -- the dedicated Mailpit verification flow is exercised by
  // auth.spec.ts's own test, not every caller here). `invite` (T15.9.5,
  // access-modes.spec.ts's own caller) is passed through unchanged -- this e2e stack runs
  // with AUTH_ALLOW_OPEN_SIGNUP=true (e2e_start_backend), so the backend accepts the
  // registration regardless of the token's real validity; this still proves the FRONTEND's
  // own invite-passing wiring, never the backend's mode/invite enforcement (that is proven
  // by backend/tests/security/test_invites.py and test_auth_modes.py instead, already in
  // the gate's security-suite).
  const response = await page.request.post("/api/auth/register", {
    data: invite ? { email, password, invite } : { email, password },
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
}

/** Logs in an ALREADY-EXISTING account (T13.2.10: the e2e admin, seeded directly in the
 * database by `scripts/gate.sh`'s `e2e_seed_admin` -- never through a route, T12.3.3) --
 * `registerAndReachChat` above always registers a brand new one first. */
export async function loginAndReachChat(
  page: Page,
  email: string,
  password: string,
): Promise<void> {
  await page.goto("/login");
  await openVaultDoor(page);
  await page.getByPlaceholder("email").fill(email);
  await page.getByPlaceholder(/password/).fill(password);
  await page.getByRole("button", { name: "ENTER" }).click();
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
export async function enrolAndStepUpMfa(page: Page): Promise<string> {
  await page.goto("/account/security");
  await page.getByRole("button", { name: "Start enrolment" }).click();

  const secretText = await page.getByText(/^Secret: /).textContent();
  const secret = secretText?.replace("Secret: ", "").trim();
  if (!secret) throw new Error("MFA secret was not rendered");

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
