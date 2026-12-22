// T15.2.9 (idle-timeout modal, fake clock) + T15.2.10 (Admin button, non-admin negative
// control). Same gate/env conventions as the other specs in this directory (never run
// outside `scripts/gate.sh`'s `e2e` step -- see playwright.config.ts).
//
// E2E_SESSIONS_EMAIL (scripts/gate.sh's own e2e_seed_admin): seeded directly, never
// registered through the UI (same DA-14-D2-2/14-D2-fix reasoning as plan-panel.spec.ts's
// own E2E_PLAN_PANEL_EMAIL) -- this spec's own intent is the Admin button visibility and
// the idle-timeout modal, not registration itself (already proven by auth.spec.ts). The
// original version called `registerAndReachChat` three times (once per test below), which
// would have spent 3 more of `rag_app.risk.SignupTracker`'s 5/hour/IP signup-velocity
// budget inside `scripts/gate.sh`'s ONE shared backend process for this step (caught by
// `lib/e2eSignupBudget.test.ts`, DA-14-D2-2, before this spec ever ran for real).
//
// A single DEDICATED account (never shared with another spec, e.g. E2E_WAKEUP_EMAIL) --
// but SAFE to reuse across this spec's own 3 tests below, each of which gets its own
// Playwright browser context/cookies (an independent server-side session per test): the
// idle-timeout tests' own "Back to login" path calls `logout()` (`POST /auth/logout`,
// `lib/api.ts`), which revokes only the CURRENT session -- never `logoutEverywhere()`
// (`POST /account/sessions/logout-everywhere`), which this spec never calls. No risk of one
// test's idle-expiry silently invalidating another test's still-open session on the same
// account.
import { expect, test } from "@playwright/test";

import { loginAndReachChat } from "./helpers.ts";

// T13.2.10-style seeded accounts (scripts/gate.sh's `e2e_seed_admin`) -- same env-var
// convention admin-dashboard.spec.ts/security-headers.spec.ts already use.
//
// T15.24.1 fix round 1 (ASVS V6.3.3, DEC-156 Q1): this test used to reuse E2E_ADMIN_EMAIL
// (read-only here, no MFA enrolment/erasure/role writes of its own), but that account must
// now stay genuinely UN-enrolled for admin-dashboard.spec.ts's own real first-time
// enrolment proof -- and `playwright.config.ts`'s `workers` > 1 means the two spec FILES
// can run concurrently, so sharing one account between a "stays un-enrolled" spec and a
// "needs a bare login to reach /chat" spec is a real race, not just a style choice. A
// dedicated account, seeded `--with-mfa` (`scripts/gate.sh`), removes it.
const ADMIN_EMAIL = process.env.E2E_SESSIONS_ADMIN_EMAIL;
const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD;
const SESSIONS_EMAIL = process.env.E2E_SESSIONS_EMAIL;
const SESSIONS_PASSWORD = process.env.E2E_ADMIN_PASSWORD;

test.skip(
  !SESSIONS_EMAIL || !SESSIONS_PASSWORD,
  "E2E_SESSIONS_EMAIL/E2E_ADMIN_PASSWORD not set -- only scripts/gate.sh's step_e2e sets these",
);

test.describe("T15.2.10: the /chat Admin button", () => {
  test("is never shown to an ordinary user (non-admin negative control)", async ({ page }) => {
    await loginAndReachChat(page, SESSIONS_EMAIL as string, SESSIONS_PASSWORD as string);
    await expect(page).toHaveURL(/\/chat$/);

    // Give the /account/is-admin probe a moment to resolve either way, then assert it never
    // renders -- never a race where the test merely ran before the probe returned.
    await page.waitForLoadState("networkidle");
    await expect(page.getByRole("link", { name: "Admin" })).toHaveCount(0);
  });

  test("is shown to a real admin, before any MFA step-up", async ({ page }) => {
    test.skip(
      !ADMIN_EMAIL || !ADMIN_PASSWORD,
      "E2E_SESSIONS_ADMIN_EMAIL/E2E_ADMIN_PASSWORD not set -- only scripts/gate.sh's e2e step" +
        " seeds them",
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

test.describe("BFF regression (15-B-fix4, DA-15-B-verify-1): user-agent reaches device_hint_from_user_agent", () => {
  test("the sessions page shows a real device hint, not 'Unknown device', for a real browser", async ({
    page,
  }) => {
    // Playwright's own browser sends a real User-Agent header -- before the BFF fix this
    // always rendered "Unknown device" because the header never reached the backend at all
    // (frontend/lib/bffProxy.ts's FORWARDED_REQUEST_HEADERS omitted "user-agent").
    await loginAndReachChat(page, SESSIONS_EMAIL as string, SESSIONS_PASSWORD as string);
    await expect(page).toHaveURL(/\/chat$/);
    await page.goto("/account/sessions");
    await expect(page.getByTestId("session-list")).toBeVisible();

    const row = page.getByTestId("session-row").first();
    await expect(row).toBeVisible();
    await expect(row).not.toContainText("Unknown device");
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

    await loginAndReachChat(page, SESSIONS_EMAIL as string, SESSIONS_PASSWORD as string);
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

    await loginAndReachChat(page, SESSIONS_EMAIL as string, SESSIONS_PASSWORD as string);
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
