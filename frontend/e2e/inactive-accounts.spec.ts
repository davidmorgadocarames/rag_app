// T15.19.2 fix round 1 (DA finding 1): the admin "Inactive accounts" nav tab, end to end --
// the panel used to only be reachable through a standalone `/admin/inactive` route (no link
// anywhere in the real admin UI, see the ADR's "Fix round 1" note); this spec proves the tab
// now exists inside `AdminDashboard.tsx` and renders real warned/deactivated rows, and that
// "Reactivate" actually clears the suspend switch.
//
// Never `registerAndReachChat` -- the admin and both inactive-accounts fixtures are seeded
// directly by `scripts/gate.sh` (`e2e_seed_admin`/`e2e_seed_inactive_accounts`, same
// DA-13-C-1/e2eSignupBudget.test.ts discipline as every other spec here that needs an
// account not counted against the real `/auth/register` signup-velocity budget).
import { expect, test } from "@playwright/test";

import { enrolAndStepUpMfa, loginAndReachChat } from "./helpers.ts";

const ADMIN_EMAIL = process.env.E2E_INACTIVE_ADMIN_EMAIL;
const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD;
const WARN_EMAIL = process.env.E2E_INACTIVE_WARN_EMAIL;
const DEACTIVATED_EMAIL = process.env.E2E_INACTIVE_DEACTIVATED_EMAIL;

test.skip(
  !ADMIN_EMAIL || !ADMIN_PASSWORD || !WARN_EMAIL || !DEACTIVATED_EMAIL,
  "E2E_INACTIVE_ADMIN_EMAIL/E2E_ADMIN_PASSWORD/E2E_INACTIVE_WARN_EMAIL/" +
    "E2E_INACTIVE_DEACTIVATED_EMAIL not set -- only scripts/gate.sh's step_e2e sets these",
);

test("the Inactive accounts tab is reachable from the admin nav and shows the seeded warned/deactivated rows, and Reactivate clears a deactivated one", async ({
  page,
}) => {
  // T15.24.1 fix round 1 (ASVS V6.3.3, DEC-156 Q1): un-enrolled on purpose (its own real
  // first-time enrolment below), so the forced-login gate lands it on /account/security.
  await loginAndReachChat(page, ADMIN_EMAIL as string, ADMIN_PASSWORD as string);
  await expect(page).toHaveURL(/\/account\/security$/);
  await enrolAndStepUpMfa(page, ADMIN_PASSWORD as string);

  await page.goto("/admin");
  // DA finding 1: the tab must exist in the real nav, not only as a standalone URL.
  const navTab = page.getByTestId("admin-nav-inactive");
  await expect(navTab).toBeVisible();
  await navTab.click();

  const panel = page.getByTestId("admin-inactive-accounts-panel");
  await expect(panel).toBeVisible();

  const rows = panel.locator("tbody tr");
  const warnRow = rows.filter({ hasText: WARN_EMAIL as string });
  const deactivatedRow = rows.filter({ hasText: DEACTIVATED_EMAIL as string });

  // Fix round 3 (root cause of the orchestrator's empty 01 screenshot at 43c8f11): the
  // panel's own <section> is visible on mount, well before its `useEffect` fetch to
  // `GET /admin/inactive/accounts` resolves -- a real DB round trip serialized behind every
  // OTHER e2e worker's concurrent admin/MFA traffic against the SAME native backend. The old
  // code screenshotted right after `toBeVisible()`, racing ahead of that fetch and capturing
  // "No accounts are currently warned or deactivated for inactivity." even though the admin
  // API itself was correct -- the test still reported PASS because its own row assertions,
  // several lines below the screenshot, retried until the data actually landed. Asserting
  // every seeded field (account, role, status, days inactive) for BOTH rows here, before
  // either screenshot, forces the wait the screenshot itself needs.
  await expect(warnRow.locator("td").nth(0)).toHaveText(WARN_EMAIL as string);
  await expect(warnRow.locator("td").nth(1)).toHaveText("user");
  await expect(warnRow.locator("td").nth(2)).toHaveText("Warned");
  await expect(warnRow.locator("td").nth(3)).toHaveText(/^\d+$/);
  await expect(deactivatedRow.locator("td").nth(0)).toHaveText(DEACTIVATED_EMAIL as string);
  await expect(deactivatedRow.locator("td").nth(1)).toHaveText("user");
  await expect(deactivatedRow.locator("td").nth(2)).toHaveText("Deactivated");
  await expect(deactivatedRow.locator("td").nth(3)).toHaveText(/^\d+$/);

  await page.screenshot({
    path: "test-results/inactive-accounts-screens/01-warned-and-deactivated.png",
    fullPage: true,
  });

  await deactivatedRow.getByRole("button", { name: "Reactivate" }).click();
  await deactivatedRow.getByRole("button", { name: "Confirm reactivate?" }).click();
  await expect(panel).toContainText("reactivated", { ignoreCase: true });

  // The reactivated row no longer shows "Deactivated" (either gone from the list entirely,
  // since its age alone is below the warn threshold after the switch clears, or at worst
  // "Warned" -- never still "Deactivated") -- asserted, and so already true, BEFORE the
  // second screenshot, not after it.
  await expect(rows.filter({ hasText: DEACTIVATED_EMAIL as string })).not.toContainText(
    "Deactivated",
  );

  await page.screenshot({
    path: "test-results/inactive-accounts-screens/02-after-reactivate.png",
    fullPage: true,
  });
});
