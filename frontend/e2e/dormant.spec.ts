// T15.10.6 (DEC-076, block 15-dormant): the dormant-code mechanism, end to end.
//
// (1) `/me/features` (an ordinary logged-in user, no MFA needed): only LAUNCHED features are
//     listed -- `rag-answer-cache` (dormant today) never appears.
// (2) The admin Triage panel shows the "Dormant" badge for `rag-answer-cache`, never
//     "Critical"/"Off here" -- the real admin-panel half of "dormant means not mounted yet,
//     never mistaken for down" (docs/DORMANT_FEATURES.md).
//
// Never uses `registerAndReachChat` (both accounts are seeded directly by
// `scripts/gate.sh`'s `e2e_seed_admin`, same DA-13-C-1/e2eSignupBudget.test.ts discipline as
// every other spec here that needs an account not counted against the real
// `/auth/register` signup-velocity budget).
import { expect, test } from "@playwright/test";

import { enrolAndStepUpMfa, loginAndReachChat } from "./helpers.ts";

const ADMIN_EMAIL = process.env.E2E_DORMANT_ADMIN_EMAIL;
const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD;
const PLAIN_USER_EMAIL = process.env.E2E_PLAIN_USER_EMAIL;

test.skip(
  !ADMIN_EMAIL || !ADMIN_PASSWORD || !PLAIN_USER_EMAIL,
  "E2E_DORMANT_ADMIN_EMAIL/E2E_ADMIN_PASSWORD/E2E_PLAIN_USER_EMAIL not set -- only" +
    " scripts/gate.sh's step_e2e sets these",
);

test("GET /me/features lists only launched features -- rag-answer-cache never appears", async ({
  page,
}) => {
  await loginAndReachChat(page, PLAIN_USER_EMAIL as string, ADMIN_PASSWORD as string);
  await expect(page).toHaveURL(/\/chat$/);

  const response = await page.request.get("/api/me/features");
  expect(response.status()).toBe(200);
  const body = (await response.json()) as {
    features: { id: string; rollout: string; enabled_for_me: boolean }[];
  };

  const ids = body.features.map((f) => f.id);
  expect(ids.length).toBeGreaterThan(0);
  expect(ids).not.toContain("rag-answer-cache");
  for (const feature of body.features) {
    expect(["off", "percentage", "groups", "on"]).toContain(feature.rollout);
    // Every real launched feature today is
    // non-switchable (test_rollout_never_switchable.py's own pinned contract) --
    // `is_enabled_for` always reads `True` for one of those, whatever `rollout` says.
    expect(typeof feature.enabled_for_me).toBe("boolean");
    expect(feature.enabled_for_me).toBe(true);
  }
});

test("GET /me/features is refused without a session", async ({ page }) => {
  const response = await page.request.get("/api/me/features");
  expect(response.status()).toBe(401);
});

test("the admin Triage panel shows 'Dormant' for rag-answer-cache, never 'Critical'/'Off here'", async ({
  page,
}) => {
  // T15.24.1 fix round 1: this seeded admin is deliberately left un-enrolled (DEBT-051/
  // DEC-041 precedent -- `enrolAndStepUpMfa` right below does a REAL first-time enrolment
  // through the UI), so the forced-login gate lands it on /account/security, never /chat.
  await loginAndReachChat(page, ADMIN_EMAIL as string, ADMIN_PASSWORD as string);
  await expect(page).toHaveURL(/\/account\/security$/);
  await enrolAndStepUpMfa(page, ADMIN_PASSWORD as string);

  await page.goto("/admin");
  await expect(page.getByTestId("admin-triage-panel")).toBeVisible();

  const row = page.getByTestId("triage-row-rag-answer-cache");
  await expect(row).toBeVisible();
  await expect(row).toContainText("Dormant");
  await expect(row).not.toContainText("Critical");
  await expect(row).not.toContainText("Off here");

  // The "Dormant" filter chip actually narrows to this row (proves the filter, not just the
  // label, is wired to the new status key).
  await page.getByTestId("triage-filter-dormant").click();
  await expect(row).toBeVisible();
  await expect(page.getByTestId("triage-row-admin-api")).not.toBeVisible();
});
