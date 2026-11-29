// T15.2.9 (idle-timeout modal, fake clock) + T15.2.10 (Admin button, non-admin negative
// control). Same gate/env conventions as the other specs in this directory (never run
// outside `scripts/gate.sh`'s `e2e` step -- see playwright.config.ts).
import { expect, test } from "@playwright/test";

import { loginAndReachChat, registerAndReachChat, uniqueEmail } from "./helpers.ts";

// T13.2.10-style seeded accounts (scripts/gate.sh's `e2e_seed_admin`) -- same env-var
// convention admin-dashboard.spec.ts/security-headers.spec.ts already use. This spec's
// admin case is read-only (no MFA enrolment/erasure/role writes), so it reuses
// E2E_ADMIN_EMAIL/E2E_ADMIN_PASSWORD rather than needing its own dedicated account.
const ADMIN_EMAIL = process.env.E2E_ADMIN_EMAIL;
const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD;

test.describe("T15.2.10: the /chat Admin button", () => {
  test("is never shown to an ordinary user (non-admin negative control)", async ({ page }) => {
    const email = uniqueEmail("sessions-plain");
    await registerAndReachChat(page, email, "correct-horse-battery-staple");
    await expect(page).toHaveURL(/\/chat$/);

    // Give the /account/is-admin probe a moment to resolve either way, then assert it never
    // renders -- never a race where the test merely ran before the probe returned.
    await page.waitForLoadState("networkidle");
    await expect(page.getByRole("link", { name: "Admin" })).toHaveCount(0);
  });

  test("is shown to a real admin, before any MFA step-up", async ({ page }) => {
    test.skip(
      !ADMIN_EMAIL || !ADMIN_PASSWORD,
      "E2E_ADMIN_EMAIL/E2E_ADMIN_PASSWORD not set -- only scripts/gate.sh's e2e step seeds them",
    );
    await loginAndReachChat(page, ADMIN_EMAIL as string, ADMIN_PASSWORD as string);
    await expect(page).toHaveURL(/\/chat$/);

    const adminLink = page.getByRole("link", { name: "Admin" });
    await expect(adminLink).toBeVisible();
    // Clicking it leads to the step-up screen, never straight to /admin (T15.2.10's own
    // "-> MFA step-up -> /admin" Done-when) -- this admin has not stepped up this session.
    await adminLink.click();
    await expect(page).toHaveURL(/\/account\/security$/);
  });
});

test.describe("T15.2.9: 15-minute idle timeout", () => {
  test("shows the modal on the SAME page after 15 idle minutes, no silent redirect", async ({
    page,
  }) => {
    // Installed BEFORE navigation: the clock must already be virtual when /chat's own
    // `createIdleWatch` call schedules its first timer, or that real setTimeout would still
    // be running on the real clock underneath the fake one.
    await page.clock.install();

    const email = uniqueEmail("sessions-idle");
    await registerAndReachChat(page, email, "correct-horse-battery-staple");
    await expect(page).toHaveURL(/\/chat$/);

    // No modal yet, well before the timeout.
    await page.clock.fastForward("10:00");
    await expect(page.getByTestId("idle-timeout-modal")).toHaveCount(0);
    // The chat page itself is still the one visible underneath -- no redirect has happened.
    await expect(page).toHaveURL(/\/chat$/);

    // Past the 15-minute timeout, with no activity in between.
    await page.clock.fastForward("06:00");
    const modal = page.getByTestId("idle-timeout-modal");
    await expect(modal).toBeVisible();
    // Still on /chat underneath the modal overlay -- the Done-when's literal "the current
    // page stays visible", never a silent client-side redirect.
    await expect(page).toHaveURL(/\/chat$/);

    await modal.getByRole("button", { name: "Back to login" }).click();
    await expect(page).toHaveURL(/\/login$/);
  });

  test("activity (a click) defers the timeout instead of letting it fire on schedule", async ({
    page,
  }) => {
    await page.clock.install();

    const email = uniqueEmail("sessions-idle-active");
    await registerAndReachChat(page, email, "correct-horse-battery-staple");
    await expect(page).toHaveURL(/\/chat$/);

    await page.clock.fastForward("14:00"); // 1 minute short of the 15-minute timeout
    await page.getByRole("link", { name: "Account" }).click(); // real user activity (mousedown)
    await expect(page).toHaveURL(/\/account$/);

    // The original 15-minute deadline (which would have landed here) was pushed back by
    // the click above -- no modal yet.
    await page.clock.fastForward("01:30");
    await expect(page.getByTestId("idle-timeout-modal")).toHaveCount(0);
  });
});
