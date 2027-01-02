// Security review 2026-12-22 M1 + frontend review 2026-12-23: DELETE /account end to end --
// the dialog now proves the current password AND a one-time TOTP/recovery code in one call.
// A wrong proof shows an error without signing the user out; the right proofs erase the
// account; a double click while the request is in flight sends exactly one DELETE.
//
// E2E_ERASURE_EMAIL: a DEDICATED seeded account (never `registerAndReachChat`/a real
// `/auth/register` call) -- `lib/e2eSignupBudget.test.ts`'s own tally shows
// `step_e2e`'s shared backend process already sits exactly AT `rag_app.risk.SignupTracker`'s
// 5-signups/hour/IP ceiling (admin.spec.ts x2 + mfa.spec.ts x1 + auth.spec.ts x2 direct); a
// 6th real registration here would retrip the same budget a previous fix already had to
// resolve once (plan-panel.spec.ts's own history). `E2E_ERASE_TARGET_EMAIL` already exists but is
// admin-dashboard.spec.ts's own erasure target (consumed there) and cannot be shared. This
// spec gets its OWN seeded, --with-mfa-free account (same `e2e_seed_admin --role user`
// shape as `E2E_ERASE_TARGET_EMAIL`, reusing `E2E_ADMIN_PASSWORD`), wired into
// `scripts/gate.sh`'s `step_e2e` seed list/exported env and its explicit Playwright spec
// list -- `test.skip` below stays as a defensive guard for anyone running this file outside
// that step (X13: a test that correctly skips on a missing prerequisite, never a silent
// extra real registration).
import { expect, test } from "@playwright/test";

import { enrolAndStepUpMfa, loginAndReachChat } from "./helpers.ts";
import { totpCode, waitForFreshTotpStep } from "./totp.ts";

const ERASURE_EMAIL = process.env.E2E_ERASURE_EMAIL;
const ERASURE_PASSWORD = process.env.E2E_ADMIN_PASSWORD;

test.skip(
  !ERASURE_EMAIL || !ERASURE_PASSWORD,
  "E2E_ERASURE_EMAIL/E2E_ADMIN_PASSWORD not set -- only scripts/gate.sh's step_e2e sets these" +
    " (a dedicated seeded account still needs wiring, see this file's own header comment)",
);

test("wrong password or code shows an error without signing out; right proofs erase the account; a double click sends one request", async ({
  page,
}) => {
  await loginAndReachChat(page, ERASURE_EMAIL as string, ERASURE_PASSWORD as string);
  const secret = await enrolAndStepUpMfa(page, ERASURE_PASSWORD as string);

  await page.goto("/account");
  await page.getByRole("button", { name: "Delete my data" }).click();
  await page.getByLabel("Current password:").fill("wrong password");
  await waitForFreshTotpStep();
  await page.getByLabel(/6-digit code or a recovery code/).fill(totpCode(secret));
  await page.getByRole("button", { name: "Confirm deletion" }).click();

  await expect(page.getByText("Password or code is wrong.")).toBeVisible();
  // Never left the page (no 401/redirect) and the dialog is still open, not collapsed back to
  // the plain "Delete my data" button.
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByRole("button", { name: "Delete my data" })).toHaveCount(0);

  // The OTHER half of the same check: the right password with a wrong code is rejected the
  // same generic way (never reveals which of the two proofs was wrong), still without
  // signing out or collapsing the dialog.
  await page.getByLabel("Current password:").fill(ERASURE_PASSWORD as string);
  await waitForFreshTotpStep();
  await page.getByLabel(/6-digit code or a recovery code/).fill("000000");
  await page.getByRole("button", { name: "Confirm deletion" }).click();

  await expect(page.getByText("Password or code is wrong.")).toBeVisible();
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByRole("button", { name: "Delete my data" })).toHaveCount(0);

  let deleteRequests = 0;
  await page.route("**/api/account", async (route) => {
    if (route.request().method() === "DELETE") deleteRequests++;
    await route.continue();
  });

  await page.getByLabel("Current password:").fill(ERASURE_PASSWORD as string);
  await waitForFreshTotpStep();
  await page.getByLabel(/6-digit code or a recovery code/).fill(totpCode(secret));
  const confirmButton = page.getByRole("button", { name: "Confirm deletion" });
  // The `submitting` guard disables the button while the first request is in flight --
  // settled (not awaited together), since a near-simultaneous 2nd click can legitimately fail
  // once the button disables or the page navigates to the "Account deleted" screen.
  await Promise.allSettled([confirmButton.click(), confirmButton.click()]);

  await expect(page.getByText("Account deleted")).toBeVisible();
  expect(deleteRequests).toBe(1);
});
