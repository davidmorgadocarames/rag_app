// T15.9.5/T15.9.6 (DEC-072 = E1 + D1): the admin "Accounts" UI, the invite register page,
// and the forced-change-via-set-password-link path, each through the REAL browser against
// the real BFF + backend (scripts/gate.sh's `e2e` step).
//
// Scope boundary (disclosed, T15.9.6): this file's native backend runs with
// AUTH_ALLOW_OPEN_SIGNUP=true (scripts/gate.sh's `e2e_start_backend`, needed by every OTHER
// spec in this same step) -- `rag_app.api.auth.register`'s entire AUTH_MODE/invite-validity
// branch is SKIPPED whenever that flag is set, so a SECOND, closed-mode native backend
// process would be needed to exercise the real "enterprise mode refuses signup" / "a
// reused/expired invite is refused" backend behaviour through a browser. That would be a
// disproportionate amount of new gate.sh/CI infrastructure for this one block (a second
// backend-start helper, a mode flip between tests, its own port/signal-handling review) --
// those two behaviours are instead proven at the backend level, already in the gate's own
// `security-suite` step: backend/tests/security/test_auth_modes.py (enterprise refusal,
// register blocked per mode, the same generic message) and
// backend/tests/security/test_invites.py (reused/expired/revoked tokens, the concurrent
// double-redeem race, the generic 403 parity). What THIS file proves instead is everything
// genuinely exercisable without that extra infrastructure: the real admin UI creates a real
// invite/user, the real register page reads `?invite=` from the URL and submits it, the
// one-time link is shown with a copy button and never persisted client-side, and the
// no-invite neutral message replaces the form entirely.
import { expect, test } from "@playwright/test";

import {
  enrolAndStepUpMfa,
  loginAndReachChat,
  registerAndReachChat,
  stepUpOnlyMfa,
  uniqueEmail,
} from "./helpers.ts";
import { extractToken, waitForEmailBody } from "./mailpit.ts";

const ADMIN_EMAIL = process.env.E2E_ACCESS_MODES_ADMIN_EMAIL;
const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD;

test.skip(
  !ADMIN_EMAIL || !ADMIN_PASSWORD,
  "E2E_ACCESS_MODES_ADMIN_EMAIL/E2E_ADMIN_PASSWORD not set -- only scripts/gate.sh's" +
    " step_e2e sets these",
);

// T13.7.5/DEBT-051 precedent (admin-dashboard.spec.ts): tests in this file run sequentially
// on one worker (`fullyParallel` defaults false, playwright.config.ts), each in its OWN
// browser context/session -- the FIRST test enrols this seeded admin's MFA for real and
// stores the secret here so the later tests can step up (never re-enrol) a brand new
// session for the SAME, already-enrolled account.
let adminSecret: string | undefined;

test("admin creates an invite, the link is shown once and never persisted, then invite->register->login reaches chat", async ({
  page,
}) => {
  await loginAndReachChat(page, ADMIN_EMAIL as string, ADMIN_PASSWORD as string);
  adminSecret = await enrolAndStepUpMfa(page);

  await page.goto("/admin");
  await page.getByTestId("admin-nav-accounts").click();
  await expect(page.getByTestId("admin-accounts-panel")).toBeVisible();

  await page.getByRole("button", { name: "Create invite" }).click();
  const linkLocator = page.getByTestId("one-time-link");
  await expect(linkLocator).toBeVisible();
  // T15.9.5 changes-since-plan item (b): the exact "shown once" warning next to the link.
  await expect(page.getByText(/you will not be able to see this link again/i)).toBeVisible();
  const link = (await linkLocator.textContent())?.trim() ?? "";
  expect(link).toMatch(/\/register\?invite=/);
  const invite = new URL(link).searchParams.get("invite");
  expect(invite).toBeTruthy();

  // Never written to localStorage/sessionStorage, never logged to the console (T15.9.5
  // changes-since-plan item (b)) -- the token is held in React state only.
  const storageSnapshot = await page.evaluate(() => ({
    local: Object.values(localStorage),
    session: Object.values(sessionStorage),
  }));
  for (const value of [...storageSnapshot.local, ...storageSnapshot.session]) {
    expect(value).not.toContain(invite);
  }

  // Refreshing the invites list shows it as pending, with no token/hash rendered anywhere.
  await page.getByTestId("invites-refresh").click();
  await expect(page.getByText("Pending")).toBeVisible();
  const invitesPanelText = await page.getByTestId("admin-accounts-panel").textContent();
  expect(invitesPanelText ?? "").not.toContain(invite);

  // T15.9.5: /register with NO invite shows the neutral message, never a form -- checked
  // from a fresh, unauthenticated context so the admin's own session cannot mask it.
  const anon = await page.context().browser()!.newContext();
  const anonPage = await anon.newPage();
  await anonPage.goto("/register");
  await expect(anonPage.getByTestId("register-no-invite")).toBeVisible();
  await expect(anonPage.getByRole("button", { name: "REGISTER" })).toHaveCount(0);

  // invite -> register -> login (DEC-072 = D1's own UI path). This stack's
  // AUTH_ALLOW_OPEN_SIGNUP=true means the backend accepts the registration regardless of
  // the token's real validity (see this file's own header comment) -- this proves the
  // FRONTEND passes the invite through, not the backend's mode enforcement.
  const email = uniqueEmail("e2e-invite");
  const password = "correct-horse-battery-staple";
  await registerAndReachChat(anonPage, email, password, invite as string);
  await expect(anonPage).toHaveURL(/\/chat$/);
  await anon.close();
});

test("admin revokes a pending invite", async ({ page }) => {
  await loginAndReachChat(page, ADMIN_EMAIL as string, ADMIN_PASSWORD as string);
  await stepUpOnlyMfa(page, adminSecret as string);

  await page.goto("/admin");
  await page.getByTestId("admin-nav-accounts").click();
  await page.getByRole("button", { name: "Create invite" }).click();
  await expect(page.getByTestId("one-time-link")).toBeVisible();
  await page.getByTestId("invites-refresh").click();

  const row = page.locator('[data-testid^="invite-row-"]').first();
  await row.getByRole("button", { name: "Revoke" }).click();
  await row.getByRole("button", { name: "Confirm revoke?" }).click();
  await expect(row.getByText("Revoked")).toBeVisible();
  await expect(row.getByText("nothing to do")).toBeVisible();
});

test("admin creates a user; the set-password link (via e-mail) unblocks a real login", async ({
  page,
}) => {
  const apiBase = process.env.MAILPIT_API_URL;
  if (!apiBase) throw new Error("MAILPIT_API_URL not set (scripts/gate.sh's step_e2e)");

  await loginAndReachChat(page, ADMIN_EMAIL as string, ADMIN_PASSWORD as string);
  await stepUpOnlyMfa(page, adminSecret as string);

  await page.goto("/admin");
  await page.getByTestId("admin-nav-accounts").click();
  const email = uniqueEmail("e2e-admin-created");
  await page.getByLabel("Account email").fill(email);
  await page.getByRole("button", { name: "Create user" }).click();
  await expect(
    page.getByText("Account created. A set-password link has been emailed."),
  ).toBeVisible();
  // This stack's native backend has SMTP configured (points at the gate's own Mailpit) --
  // the one-time link is therefore sent by e-mail, never also shown in the UI (T12.1.11
  // discipline, AdminCreateUserResponse.set_password_link stays null here).
  await expect(page.getByTestId("one-time-link")).toHaveCount(0);

  const body = await waitForEmailBody(apiBase, email);
  const token = extractToken(body);
  const password = "correct-horse-battery-staple";

  // T15.9.2/T15.9.6: the "forced change" this admin-created account actually goes through,
  // today, is this one-time set-password link (/reset, already built for password resets) --
  // the SAME consume clears `must_change_password` atomically (15-G1's own self-reported
  // boundary: a separate, already-logged-in /change-password screen is reusable
  // infrastructure for a future admin-forced rotation, not reachable through this flow).
  await page.goto(`/reset?token=${token}`);
  await page.getByPlaceholder(/new password/).fill(password);
  await page.getByRole("button", { name: "SET NEW PASSWORD" }).click();
  await expect(page.getByText(/password has been reset/i)).toBeVisible();

  await page.goto("/login");
  await page.getByRole("button", { name: "ABRIR" }).click();
  await page.getByPlaceholder("email").fill(email);
  await page.getByPlaceholder(/password/).fill(password);
  await page.getByRole("button", { name: "ENTER" }).click();
  await expect(page).toHaveURL(/\/chat$/);
});
