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
// table, not just be accepted silently; "Block IP" used to show an honest "not yet enforced"
// note (DEBT-104 was still open then).
//
// block-ip-enforce fix round 1 (DA-block-ip-enforce-2): DEBT-104 is now enforced for real
// (backend/src/rag_app/api/deps.py's `_add_ip_block_enforcement` middleware), so the panel
// no longer shows that note at all (dropped, not replaced by a "yes, enforced" badge --
// this cell has no per-row `enforced` field to read, unlike SwitchesPanel.tsx's own badge).
// This test deliberately does NOT click "Block IP" through to a real block: the row blocked
// here is keyed by the SAME IP this whole Playwright test runs its admin traffic from (one
// shared test-runner connection), and the middleware runs before authentication with no
// admin exemption (the ADR's own documented self-lockout boundary) -- a real block would
// refuse every subsequent admin call in this same test, including its own teardown. Real
// enforcement is proven at the backend level instead
// (backend/tests/test_block_ip_enforce.py, incl. its `db`-marked end-to-end case).
//
// Seed data (E2E_REQPANEL_USER_EMAIL, its own throwaway account): one real successful login
// (to learn its own user id via /auth/me, then logged out again) followed by
// LOCKOUT_THRESHOLD free wrong passwords (all 401, no lock yet), the suspend real-effect
// check, and ONLY THEN two more wrong passwords that actually trip the lock (401, then 429)
// -- driven directly against the real `/auth/login` route via `page.request`, never through
// the UI and never `registerAndReachChat` (DA-14-D2-2's signup-velocity budget), exactly the
// real traffic shape `rag_app.api.auth.login`'s own `request_log` writes are built for.
//
// Fix round 2: two bugs, not one. (1) The login lockout is NOT "threshold-th failure gets
// 429" -- it is off-by-one in a second way on top of the MFA off-by-one note from
// the reqpanel-wire review: `rag_app.api.auth.login` reads `lockout.locked_until`
// ONCE at the TOP of the request, before the current attempt's own
// `lockout.record_failed_login` call runs. So the failure that actually sets `locked_until`
// (the (LOCKOUT_THRESHOLD + 1)-th, per `rag_app/lockout.py`'s own
// `failed_count + 1 > :threshold` CASE) still gets an ordinary 401 for ITSELF -- only the
// NEXT request, which reads the now-set `locked_until` at its own top, gets 429. (2) Once
// (1) was fixed and the lock really did trip right after the free failures, the later
// suspend real-effect check (a correct-password login, expecting 403) started getting 429
// instead -- the SAME account was still locked (60s: LOCKOUT_BASE_SECONDS * 2^1) when that
// check ran a few seconds later, since the lock check runs BEFORE the suspended check. Fixed
// by sequencing, not by waiting out the lock: the lock-tripping attempts now run AFTER the
// suspend check, never before it (see "trip the lock" below).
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

// backend/src/rag_app/lockout.py `LOCKOUT_THRESHOLD` -- not exposed over any API, so named
// here to match the one source of truth (not configurable via settings/env; same value in
// every stack, incl. the gate's e2e one). The first LOCKOUT_THRESHOLD wrong passwords cost
// nothing; the NEXT one (LOCKOUT_THRESHOLD + 1-th) is the failure whose own atomic upsert
// sets `locked_until` -- see the file header comment for why even THAT attempt still gets a
// plain 401, and only the one after it (LOCKOUT_THRESHOLD + 2-th overall) gets 429.
const LOCKOUT_THRESHOLD = 5;
// 1 real success + LOCKOUT_THRESHOLD free wrong-password `invalid_credentials` rows, BEFORE
// the lock is ever tripped (see the "trip the lock" comment below for why that step is
// deliberately done LATER, after the suspend real-effect check, not here).
const USER_ROWS_COUNT = LOCKOUT_THRESHOLD + 1;

// Fix round 3: this used to be asserted as a REAL, launched, rollout-eligible feature id. It
// never was one -- `abuse-rate-limiting` matches the "abuse-" prefix `backend/tests/
// test_rollout_never_switchable.py` permanently pins as non-switchable (a security/abuse
// control can never be a rollout target), and that same test file asserts NO registry entry
// is switchable today at all. The write below was always refused (422/400); this spec now
// proves that honest refusal instead of a happy-path write that could never actually happen
// (same "no real switchable id exists" reasoning switches.spec.ts's own header comment
// documents for its own rollout section).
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

/** Best-effort teardown mirroring switches.spec.ts's own resetRolloutSwitch. The write below
 * is always refused today (see the fix-round-3 comment above), so this is normally a no-op
 * safety net -- kept in case the registry ever adds a real switchable id here, so this spec
 * never silently depends on a future code change to stay clean. Swallows its own errors
 * (must never mask the test's real failure, if any). */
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

  // LOCKOUT_THRESHOLD free failures -- none of these trips the lock yet (see the
  // LOCKOUT_THRESHOLD comment above). Deliberately stops HERE, below the threshold: the
  // actual lock is tripped much later (see "trip the lock" below), AFTER the suspend
  // real-effect check, never before it -- `locked_until` on this same account would
  // otherwise still be in the future (lock duration 60s: LOCKOUT_BASE_SECONDS * 2^1) when
  // that check runs a correct-password login a few seconds later, turning its expected 403
  // into an unrelated 429 (fix round 2 found this the hard way: the OLD code tripped the
  // lock here, before the suspend check, and that is exactly what broke it).
  for (let i = 0; i < LOCKOUT_THRESHOLD; i++) {
    const resp = await attemptLogin(page, USER_EMAIL as string, WRONG_PASSWORD);
    expect(resp.status()).toBe(401);
  }

  // T15.24.1 fix round 1 (ASVS V6.3.3, DEC-156 Q1): un-enrolled on purpose (its own real
  // first-time enrolment below), so the forced-login gate lands it on /account/security.
  await loginAndReachChat(page, ADMIN_EMAIL as string, ADMIN_PASSWORD as string);
  await expect(page).toHaveURL(/\/account\/security$/);
  await enrolAndStepUpMfa(page, ADMIN_PASSWORD as string);

  try {
    await page.goto("/admin");
    await page.getByTestId("admin-nav-requests").click();
    const panel = page.getByTestId("admin-requests-panel");
    await expect(panel).toBeVisible();
    await page.screenshot({ path: "test-results/requests-screens/01-panel.png", fullPage: true });

    const filters = panel.getByTestId("requests-filters-form");
    const rows = panel.locator("tbody tr[data-testid^='request-row-']");

    // Filter by this exact user's own id (a real UUID, exclusive to this throwaway
    // account) -- USER_ROWS_COUNT rows (see its own comment above).
    await filters.getByLabel("User id").fill(userId);
    await filters.getByRole("button", { name: "Apply" }).click();
    await expect(rows).toHaveCount(USER_ROWS_COUNT);
    await page.screenshot({
      path: "test-results/requests-screens/02-filtered-user.png",
      fullPage: true,
    });

    // DA-15-reqpanel-fe-1: `since`/`until` really narrow the table (combined with the same
    // user_id filter) -- a `since` in the future (after every one of this run's own rows)
    // narrows to 0; a `since` well in the past still shows all USER_ROWS_COUNT again. Same
    // for `until` from the other side. Left set to a wide [farPast, farFuture] window
    // afterwards (never narrows anything further below), so the rest of this test is
    // unaffected.
    const farFuture = toDatetimeLocal(new Date(Date.now() + 60 * 60 * 1000));
    const farPast = toDatetimeLocal(new Date(Date.now() - 60 * 60 * 1000));
    await filters.getByLabel("Since").fill(farFuture);
    await filters.getByRole("button", { name: "Apply" }).click();
    await expect(rows).toHaveCount(0);
    await filters.getByLabel("Since").fill(farPast);
    await filters.getByRole("button", { name: "Apply" }).click();
    await expect(rows).toHaveCount(USER_ROWS_COUNT);
    await filters.getByLabel("Until").fill(farPast);
    await filters.getByRole("button", { name: "Apply" }).click();
    await expect(rows).toHaveCount(0);
    await filters.getByLabel("Until").fill(farFuture);
    await filters.getByRole("button", { name: "Apply" }).click();
    await expect(rows).toHaveCount(USER_ROWS_COUNT);

    // "Suspend user" on one of this user's own invalid_credentials rows.
    const suspendRow = rows.filter({ hasText: "invalid_credentials" }).first();
    await suspendRow.getByRole("button", { name: "Suspend user" }).click();
    await suspendRow.getByRole("button", { name: "Confirm suspend?" }).click();
    await expect(suspendRow.getByRole("button", { name: "Confirm suspend?" })).toHaveCount(0);

    // Proves the suspend is REAL (not just a UI click): the same account, even with its
    // correct password, is now refused with 403 "account suspended". Must run BEFORE the
    // lock is tripped below (not just before the earlier LOCKOUT_THRESHOLD free failures) --
    // see the "LOCKOUT_THRESHOLD free failures" comment above for why.
    const afterSuspend = await attemptLogin(page, USER_EMAIL as string, ADMIN_PASSWORD as string);
    expect(afterSuspend.status()).toBe(403);

    // Trip the lock now (safe to do so only after the suspend check above): one more wrong
    // password (the (LOCKOUT_THRESHOLD + 1)-th overall) is the failure whose own atomic
    // upsert sets `locked_until` -- its own response is still an ordinary 401 (the route's
    // locked_until check runs BEFORE that failure is recorded). The account being suspended
    // by now does not change this: a wrong password is rejected before the suspended check
    // is ever reached. Only the NEXT request (LOCKOUT_THRESHOLD + 2-th overall) reads the
    // now-set `locked_until` at its own top and gets 429.
    const stillWrong = await attemptLogin(page, USER_EMAIL as string, WRONG_PASSWORD);
    expect(stillWrong.status()).toBe(401);
    const lockedResp = await attemptLogin(page, USER_EMAIL as string, WRONG_PASSWORD);
    expect(lockedResp.status()).toBe(429);

    // Filter by kind+result -- exclusive to this spec's own lockout drill (no other spec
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

    // "Block IP" -- a real, audited switches.store write, now actually enforced (DEBT-104,
    // block block-ip-enforce). The stale "not yet enforced" note is gone (see the file header
    // comment for why this test still does not click it through to a real block: the row's
    // IP is this test's own, and enforcement runs before auth with no admin exemption).
    const staleNote = "not yet enforced";
    await lockedRow.getByRole("button", { name: "Block IP" }).click();
    await expect(lockedRow).not.toContainText(staleNote);
    await lockedRow.getByRole("button", { name: "Cancel" }).click();

    // "Switch off feature" -- this free-text action lets an admin attempt a rollout write
    // for ANY feature id; the backend is the real authority and correctly, honestly refuses
    // one that is not `switchable` (fix round 3: `abuse-rate-limiting` never is, see the
    // const's own comment above) rather than silently pretending to succeed.
    await lockedRow.getByRole("button", { name: "Switch off feature" }).click();
    await lockedRow.getByLabel("Feature id").fill(SWITCH_OFF_FEATURE_ID);
    await lockedRow.getByRole("button", { name: "Confirm" }).click();
    await expect(lockedRow).toContainText(/not switchable/);
    await lockedRow.getByRole("button", { name: "Cancel" }).click();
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
