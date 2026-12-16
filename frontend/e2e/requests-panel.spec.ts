// T15.15.2 (block 15-reqpanel-fe; backend T15.15.1/15-reqpanel-be, wiring T15.15.3/
// reqpanel-wire): the admin "Requests" section, end to end -- login as the e2e-seeded admin
// (scripts/gate.sh's own E2E_REQPANEL_ADMIN_EMAIL, never shared with another spec's own real
// MFA enrolment, same DEBT-051/DEC-041 reasoning as every other admin spec), enrol + step up
// MFA for real through the UI, filter the live request log by user id, by since/until and by
// kind+result, and apply all three real actions the backend exposes (suspend user, block
// IP, switch off a feature) -- against the real backend, no mocked routes.
//
// Fix round 1 (DA-15-reqpanel-fe-1/2): `since`/`until` now have real form inputs (were
// documented but not actually wired to any field) -- asserted below to really narrow the
// table, not just be accepted silently; "Block IP" now shows an honest "not yet enforced"
// note (DEBT-104) in both the confirm step and after a successful call, asserted below too.
//
// Seed data (E2E_REQPANEL_USER_EMAIL, its own throwaway account): one real successful login
// (to learn its own user id via /auth/me, then logged out again) followed by 5 wrong
// passwords (free, under LOCKOUT_THRESHOLD=5) and a 6th that trips the lock -- driven
// directly against the real `/auth/login` route via `page.request`, never through the UI and
// never `registerAndReachChat` (DA-14-D2-2's signup-velocity budget), exactly the real
// traffic shape `rag_app.api.auth.login`'s own `request_log` writes are built for.
import { expect, test, type Page } from "@playwright/test";

import { enrolAndStepUpMfa, loginAndReachChat } from "./helpers.ts";

const ADMIN_EMAIL = process.env.E2E_REQPANEL_ADMIN_EMAIL;
const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD;
const USER_EMAIL = process.env.E2E_REQPANEL_USER_EMAIL;

test.skip(
  !ADMIN_EMAIL || !ADMIN_PASSWORD || !USER_EMAIL,
  "E2E_REQPANEL_ADMIN_EMAIL/E2E_ADMIN_PASSWORD/E2E_REQPANEL_USER_EMAIL not set -- only" +
    " scripts/gate.sh's step_e2e sets these",
);

const WRONG_PASSWORD = `${ADMIN_PASSWORD}-wrong`;
const CSRF_COOKIE_NAME = "__Host-secrag_csrf"; // must stay in sync with lib/api.ts

// A real, launched, non-dev_only, rollout-eligible feature id -- DISTINCT from
// switches.spec.ts's own "admin-api" target, so the two specs' rollout mutations can never
// collide when Playwright runs them concurrently against the same shared e2e backend.
const SWITCH_OFF_FEATURE_ID = "abuse-rate-limiting";
const ROLLOUT_SWITCH_ID = `rollout:${SWITCH_OFF_FEATURE_ID}`;

async function attemptLogin(page: Page, email: string, password: string) {
  return page.request.post("/api/auth/login", { data: { email, password } });
}

/** `datetime-local`'s own value shape (local time, no seconds/offset) -- matches
 * lib/adminSwitches.ts's own `isoToExpiryInput` format exactly. */
function toDatetimeLocal(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return (
    `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}` +
    `T${pad(date.getHours())}:${pad(date.getMinutes())}`
  );
}

async function csrfToken(page: Page): Promise<string | null> {
  const cookies = await page.context().cookies();
  return cookies.find((c) => c.name === CSRF_COOKIE_NAME)?.value ?? null;
}

/** Best-effort teardown mirroring switches.spec.ts's own resetRolloutSwitch -- clears the
 * rollout switch this spec sets via "Switch off feature" so a re-run never sees it left
 * disabled. Swallows its own errors (must never mask the test's real failure, if any). */
async function resetSwitchOffFeature(page: Page): Promise<void> {
  try {
    const csrf = await csrfToken(page);
    if (!csrf) return;
    await page.request.delete(`/api/admin/switches/${encodeURIComponent(ROLLOUT_SWITCH_ID)}`, {
      headers: { "X-CSRF-Token": csrf },
    });
  } catch {
    // best-effort only
  }
}

test("an admin filters the live request log and applies suspend/block/switch-off actions", async ({
  page,
}) => {
  // One real success first (learns the throwaway user's own id, and guarantees a clean
  // lockout counter beforehand via rag_app.lockout.clear_lockout's own success-path call).
  const successResp = await attemptLogin(page, USER_EMAIL as string, ADMIN_PASSWORD as string);
  expect(successResp.ok()).toBe(true);
  const meResp = await page.request.get("/api/auth/me");
  expect(meResp.ok()).toBe(true);
  const userId = ((await meResp.json()) as { id: string }).id;
  const logoutCsrf = await csrfToken(page);
  await page.request.post("/api/auth/logout", {
    headers: { "X-CSRF-Token": logoutCsrf ?? "" },
  });

  // 5 free failures, then a 6th that trips the lock -- `locked`'s own request_log row never
  // carries a user_id (rag_app.api.auth.login's locked branch never looks the user up).
  for (let i = 0; i < 5; i++) {
    const resp = await attemptLogin(page, USER_EMAIL as string, WRONG_PASSWORD);
    expect(resp.status()).toBe(401);
  }
  const lockedResp = await attemptLogin(page, USER_EMAIL as string, WRONG_PASSWORD);
  expect(lockedResp.status()).toBe(429);

  await loginAndReachChat(page, ADMIN_EMAIL as string, ADMIN_PASSWORD as string);
  await expect(page).toHaveURL(/\/chat$/);
  await enrolAndStepUpMfa(page);

  try {
    await page.goto("/admin");
    await page.getByTestId("admin-nav-requests").click();
    const panel = page.getByTestId("admin-requests-panel");
    await expect(panel).toBeVisible();
    await page.screenshot({ path: "test-results/requests-screens/01-panel.png", fullPage: true });

    const filters = panel.getByTestId("requests-filters-form");
    const rows = panel.locator("tbody tr[data-testid^='request-row-']");

    // Filter by this exact user's own id (a real UUID, exclusive to this throwaway
    // account) -- 1 success + 5 invalid_credentials = 6 rows.
    await filters.getByLabel("User id").fill(userId);
    await filters.getByRole("button", { name: "Apply" }).click();
    await expect(rows).toHaveCount(6);
    await page.screenshot({
      path: "test-results/requests-screens/02-filtered-user.png",
      fullPage: true,
    });

    // DA-15-reqpanel-fe-1: `since`/`until` really narrow the table (combined with the same
    // user_id filter) -- a `since` in the future (after every one of this run's own rows)
    // narrows to 0; a `since` well in the past still shows all 6. Same for `until` from the
    // other side. Left set to a wide [farPast, farFuture] window afterwards (never narrows
    // anything further below), so the rest of this test is unaffected.
    const farFuture = toDatetimeLocal(new Date(Date.now() + 60 * 60 * 1000));
    const farPast = toDatetimeLocal(new Date(Date.now() - 60 * 60 * 1000));
    await filters.getByLabel("Since").fill(farFuture);
    await filters.getByRole("button", { name: "Apply" }).click();
    await expect(rows).toHaveCount(0);
    await filters.getByLabel("Since").fill(farPast);
    await filters.getByRole("button", { name: "Apply" }).click();
    await expect(rows).toHaveCount(6);
    await filters.getByLabel("Until").fill(farPast);
    await filters.getByRole("button", { name: "Apply" }).click();
    await expect(rows).toHaveCount(0);
    await filters.getByLabel("Until").fill(farFuture);
    await filters.getByRole("button", { name: "Apply" }).click();
    await expect(rows).toHaveCount(6);

    // "Suspend user" on one of this user's own invalid_credentials rows.
    const suspendRow = rows.filter({ hasText: "invalid_credentials" }).first();
    await suspendRow.getByRole("button", { name: "Suspend user" }).click();
    await suspendRow.getByRole("button", { name: "Confirm suspend?" }).click();
    await expect(suspendRow.getByRole("button", { name: "Confirm suspend?" })).toHaveCount(0);

    // Proves the suspend is REAL (not just a UI click): the same account, even with its
    // correct password, is now refused with 403 "account suspended".
    const afterSuspend = await attemptLogin(page, USER_EMAIL as string, ADMIN_PASSWORD as string);
    expect(afterSuspend.status()).toBe(403);

    // Filter by kind+result -- exclusive to this spec's own 6-failure drill (no other spec
    // in this shared gate run intentionally locks a LOGIN account; MFA's own lockout is a
    // different `kind`).
    await filters.getByLabel("User id").fill("");
    await filters.getByLabel("Kind").fill("login");
    await filters.getByLabel("Result").fill("locked");
    await filters.getByRole("button", { name: "Apply" }).click();
    await expect(rows).toHaveCount(1);
    const lockedRow = rows.first();
    await expect(lockedRow).toContainText("repeated_failures");
    await page.screenshot({
      path: "test-results/requests-screens/03-filtered-locked.png",
      fullPage: true,
    });

    // This row has no user id -- "Suspend user" must never be offered for it.
    await expect(lockedRow.getByRole("button", { name: "Suspend user" })).toHaveCount(0);

    // "Block IP" -- a real, audited switches.store write. DA-15-reqpanel-fe-2/DEBT-104: not
    // yet enforced anywhere in a request path -- the UI must say so honestly, both in the
    // confirm step and after the call succeeds, never just a generic "Action applied.".
    const notEnforcedNote = "Recorded for audit only -- not yet enforced in any request path.";
    await lockedRow.getByRole("button", { name: "Block IP" }).click();
    await expect(lockedRow).toContainText(notEnforcedNote);
    await lockedRow.getByRole("button", { name: "Confirm block?" }).click();
    await expect(lockedRow.getByRole("button", { name: "Confirm block?" })).toHaveCount(0);
    await expect(lockedRow).toContainText(notEnforcedNote);

    // "Switch off feature" -- a real rollout:off write for a launched, non-dev_only id.
    await lockedRow.getByRole("button", { name: "Switch off feature" }).click();
    await lockedRow.getByLabel("Feature id").fill(SWITCH_OFF_FEATURE_ID);
    await lockedRow.getByRole("button", { name: "Confirm" }).click();
    await expect(lockedRow.getByLabel("Feature id")).toHaveCount(0);
    await page.screenshot({
      path: "test-results/requests-screens/04-after-actions.png",
      fullPage: true,
    });

    // Error/empty state: a filter that matches nothing renders the honest empty state, never
    // a stale row list.
    await filters.getByLabel("Result").fill("no-such-result-xyz");
    await filters.getByRole("button", { name: "Apply" }).click();
    await expect(panel).toContainText("No requests match these filters yet.");
    await page.screenshot({ path: "test-results/requests-screens/05-empty.png", fullPage: true });
  } finally {
    await resetSwitchOffFeature(page);
  }
});
