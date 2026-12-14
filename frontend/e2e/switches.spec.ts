// T15.14.2 (block 15-switches-fe; backend T15.14.1/15-switches-be): the admin "Switches"
// section, end to end -- login as the e2e-seeded admin (scripts/gate.sh's own
// E2E_SWITCHES_ADMIN_EMAIL, never shared with another spec's own real MFA enrolment, same
// DEBT-051/DEC-041 reasoning as every other admin spec), enrol + step up MFA for real through
// the UI, then set/clear a real emergency switch, read the backend's own honest `enforced`
// flag for a wired (chat) vs. not-yet-wired (agent_tools) category, set a rollout for a real
// launched feature id, and see the change land in the switch-only audit trail -- all against
// the real backend, no mocked routes.
import { expect, test } from "@playwright/test";

import { enrolAndStepUpMfa, loginAndReachChat } from "./helpers.ts";

const ADMIN_EMAIL = process.env.E2E_SWITCHES_ADMIN_EMAIL;
const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD;

test.skip(
  !ADMIN_EMAIL || !ADMIN_PASSWORD,
  "E2E_SWITCHES_ADMIN_EMAIL/E2E_ADMIN_PASSWORD not set -- only scripts/gate.sh's step_e2e sets these",
);

test("an admin sets and clears emergency switches, sees honest enforcement + rollout + the audit trail", async ({
  page,
}) => {
  await loginAndReachChat(page, ADMIN_EMAIL as string, ADMIN_PASSWORD as string);
  await expect(page).toHaveURL(/\/chat$/);
  await enrolAndStepUpMfa(page);

  await page.goto("/admin");
  await page.getByTestId("admin-nav-switches").click();
  const panel = page.getByTestId("admin-switches-panel");
  await expect(panel).toBeVisible();
  await page.screenshot({ path: "test-results/switches-screens/01-empty.png", fullPage: true });

  // Chat is wired into the real request path (15-switches-wire, T15.14.1) -- engaging it
  // reports enforced: true.
  const chatForm = page.getByTestId("switch-set-form-chat");
  await chatForm.getByLabel("Switch").selectOption({ label: "Pause all chat" });
  await chatForm.getByLabel("Reason (optional)").fill("e2e: incident drill");
  await chatForm.getByRole("button", { name: "Set switch" }).click();

  const chatRow = page.getByTestId("switch-row-chat:pause_all");
  await expect(chatRow).toBeVisible();
  await expect(chatRow).toContainText("Engaged");
  await expect(page.getByTestId("switch-enforced-chat:pause_all")).toHaveText(/Enforced/);
  await expect(chatRow).toContainText("e2e: incident drill");
  await page.screenshot({
    path: "test-results/switches-screens/02-chat-engaged.png",
    fullPage: true,
  });

  // Agent tools has no real target to gate yet (Phase 17) -- the SAME "on" mutation reports
  // enforced: false, and the panel must say so honestly, never claim otherwise.
  const toolsForm = page.getByTestId("switch-set-form-agent_tools");
  await toolsForm.getByLabel("Switch").selectOption({ label: "Disable all agent tools" });
  await toolsForm.getByRole("button", { name: "Set switch" }).click();
  const toolsRow = page.getByTestId("switch-row-agent_tools:all");
  await expect(toolsRow).toBeVisible();
  await expect(page.getByTestId("switch-enforced-agent_tools:all")).toHaveText(/Not yet enforced/);
  await page.screenshot({
    path: "test-results/switches-screens/03-not-yet-enforced.png",
    fullPage: true,
  });

  // Rollout: launched feature ids only, offered by the backend itself
  // (rollout_eligible_feature_ids) -- admin-api is always launched + never dev_only.
  const rolloutForm = page.getByTestId("rollout-set-form");
  await rolloutForm.getByLabel("Feature").selectOption("admin-api");
  await rolloutForm.getByLabel("Mode").selectOption("percentage");
  await rolloutForm.getByLabel("Percentage").fill("40");
  await rolloutForm.getByRole("button", { name: "Set rollout" }).click();
  await expect(page.getByTestId("rollout-current-list")).toContainText("admin-api: percentage (40%)");
  await page.screenshot({ path: "test-results/switches-screens/04-rollout.png", fullPage: true });

  // The audit trail view: both switch_set mutations above are real admin_actions rows,
  // never a mocked response -- the switch-only filter must show them (and the panel's own
  // GET /admin/switches calls never pollute it, only switch_set/switch_clear do).
  await expect(page.getByTestId("switch-audit-row").first()).toBeVisible();
  await expect(page.getByTestId("switch-audit-trail")).toContainText("switch_set:chat:pause_all");
  await expect(page.getByTestId("switch-audit-trail")).toContainText("switch_set:agent_tools:all");
  await page.screenshot({ path: "test-results/switches-screens/05-audit-trail.png", fullPage: true });

  // Clear the chat switch back to its implicit default -- the row disappears, a NEW
  // switch_clear audit row appears.
  await chatRow.getByRole("button", { name: "Clear" }).click();
  await chatRow.getByRole("button", { name: "Confirm clear?" }).click();
  await expect(page.getByTestId("switch-row-chat:pause_all")).toHaveCount(0);
  await page.getByTestId("switch-audit-refresh").click();
  await expect(page.getByTestId("switch-audit-trail")).toContainText("switch_clear:chat:pause_all");
  await page.screenshot({ path: "test-results/switches-screens/06-cleared.png", fullPage: true });
});
