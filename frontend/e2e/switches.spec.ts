// T15.14.2 (block 15-switches-fe; backend T15.14.1/15-switches-be): the admin "Switches"
// section, end to end -- login as the e2e-seeded admin (scripts/gate.sh's own
// E2E_SWITCHES_ADMIN_EMAIL, never shared with another spec's own real MFA enrolment, same
// DEBT-051/DEC-041 reasoning as every other admin spec), enrol + step up MFA for real through
// the UI, then set/clear a real emergency switch, read the backend's own honest `enforced`
// flag for a wired (chat) vs. not-yet-wired (agent_tools) category, set a rollout for a real
// launched feature id, and see the change land in the switch-only audit trail -- all against
// the real backend, no mocked routes.
//
// T15.14.2 fix round 2 (idle e2e: 10 failed/33 passed on eaaf4ff, gate-15-switches-fe-e2e-
// idle2.log): this test used to engage `chat:pause_all` -- a GLOBAL switch that refuses
// EVERY user's chat turn (`rag_app.api.deps.require_chat_not_paused`) -- and only cleared it
// as its own LAST step. The real failure (switches.spec.ts:69, a strict-mode "getByLabel(
// 'Percentage') resolved to 2 elements", fixed in SwitchesPanel.tsx) threw before that
// cleanup ever ran, so `chat:pause_all` stayed engaged in the gate's shared e2e database for
// the rest of that run -- every OTHER spec that sends a real chat turn (auth.spec.ts's
// register->chat, plan-panel.spec.ts, the wakeup*.spec.ts family) then failed too, which is
// exactly the 10-failures pattern the orchestrator saw. Two independent fixes, never a
// weakened assertion or a raised timeout (DEC-100):
//   1. `chat:pause_user:<throwaway id>` instead of `chat:pause_all` -- `require_chat_not_
//      paused` only refuses the CALLER's own `chat:pause_user:<id>` (never another user's),
//      so this still proves the exact same "enforced: true" honesty for the wired Chat
//      category without ever being able to block a real user's chat turn in another spec.
//   2. `try`/`finally` around every switch this test sets: even if an assertion throws
//      midway, `finally` always clears every switch it may have engaged (best-effort,
//      swallows its own errors so the ORIGINAL failure is still the one reported) -- the
//      happy path's own clear-and-see-the-audit-row step (the LAST thing in `try`) is left
//      in place to prove the Clear button + its audit trail entry for real; `finally` is
//      purely the safety net for every other, earlier failure.
import { expect, test, type Page } from "@playwright/test";

import { enrolAndStepUpMfa, loginAndReachChat } from "./helpers.ts";

const ADMIN_EMAIL = process.env.E2E_SWITCHES_ADMIN_EMAIL;
const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD;

test.skip(
  !ADMIN_EMAIL || !ADMIN_PASSWORD,
  "E2E_SWITCHES_ADMIN_EMAIL/E2E_ADMIN_PASSWORD not set -- only scripts/gate.sh's step_e2e sets these",
);

// Never a real user id -- `rag_app.switches.store`'s switch_id builders never validate the
// id portion against an existing account (only the category prefix is checked), so any
// throwaway string proves the UI/wiring exactly as well as a real uuid would.
const THROWAWAY_USER_ID = "e2e-throwaway-switches-user";
const CHAT_SWITCH_ID = `chat:pause_user:${THROWAWAY_USER_ID}`;
const TOOLS_SWITCH_ID = "agent_tools:all";

/** Best-effort teardown: clears `switchId` through the real UI if (and only if) its row is
 * still present, swallowing its own errors -- this runs from `finally` and must never mask
 * the test's real failure (if any) with a teardown error of its own. */
async function clearSwitchIfPresent(page: Page, switchId: string): Promise<void> {
  try {
    const row = page.getByTestId(`switch-row-${switchId}`);
    if ((await row.count()) === 0) return;
    await row.getByRole("button", { name: "Clear" }).click();
    await row.getByRole("button", { name: "Confirm clear?" }).click();
  } catch {
    // Best-effort only -- a teardown failure here must never replace the real assertion
    // failure (if any) as the reported error.
  }
}

// T15.14.2 fix round 4 (DA-15-switches-fe-2): `rollout:admin-api` is a REAL launched
// production feature id, not a throwaway (unlike CHAT_SWITCH_ID/TOOLS_SWITCH_ID above) --
// `GET /me/features` (rag_app/api/me_features.py) is a real consumer of its mode. The
// RolloutForm has no "clear"/"reset" control in the UI today (nothing to click), so this
// DELETEs the switch record directly through the real BFF route
// (`DELETE /admin/switches/{id}`, same route `adminClearSwitch` in lib/api.ts calls) with
// the session's own CSRF cookie -- same global-state-leak pattern root cause B already fixed
// for the chat switch (file header, fix round 2), applied here with a direct API call
// because there is no UI path to reset a rollout record.
const CSRF_COOKIE_NAME = "__Host-secrag_csrf"; // must stay in sync with lib/api.ts
const ROLLOUT_SWITCH_ID = "rollout:admin-api";

/** Best-effort teardown: DELETEs `switchId` through the real BFF route if a CSRF cookie is
 * present, swallowing its own errors -- same contract as clearSwitchIfPresent above. */
async function resetRolloutSwitch(page: Page, switchId: string): Promise<void> {
  try {
    const cookies = await page.context().cookies();
    const csrf = cookies.find((c) => c.name === CSRF_COOKIE_NAME)?.value;
    if (!csrf) return;
    await page.request.delete(`/api/admin/switches/${encodeURIComponent(switchId)}`, {
      headers: { "X-CSRF-Token": csrf },
    });
  } catch {
    // Best-effort only -- see clearSwitchIfPresent's own comment.
  }
}

test("an admin sets and clears emergency switches, sees honest enforcement + rollout + the audit trail", async ({
  page,
}) => {
  // T15.24.1 fix round 1 (ASVS V6.3.3, DEC-156 Q1): un-enrolled on purpose (its own real
  // first-time enrolment below), so the forced-login gate lands it on /account/security.
  await loginAndReachChat(page, ADMIN_EMAIL as string, ADMIN_PASSWORD as string);
  await expect(page).toHaveURL(/\/account\/security$/);
  await enrolAndStepUpMfa(page, ADMIN_PASSWORD as string);

  await page.goto("/admin");
  await page.getByTestId("admin-nav-switches").click();
  const panel = page.getByTestId("admin-switches-panel");
  await expect(panel).toBeVisible();
  await page.screenshot({ path: "test-results/switches-screens/01-empty.png", fullPage: true });

  try {
    // Chat is wired into the real request path (15-switches-wire, T15.14.1) -- engaging it
    // reports enforced: true. A per-user pause (never pause_all, see the file header
    // comment) so this can never block another spec's own chat turn.
    const chatForm = page.getByTestId("switch-set-form-chat");
    await chatForm.getByLabel("Switch").selectOption({ label: "Pause one user's chat" });
    await chatForm.getByLabel("User id").fill(THROWAWAY_USER_ID);
    await chatForm.getByLabel("Reason (optional)").fill("e2e: incident drill");
    await chatForm.getByRole("button", { name: "Set switch" }).click();

    const chatRow = page.getByTestId(`switch-row-${CHAT_SWITCH_ID}`);
    await expect(chatRow).toBeVisible();
    await expect(chatRow).toContainText("Engaged");
    await expect(page.getByTestId(`switch-enforced-${CHAT_SWITCH_ID}`)).toHaveText(/Enforced/);
    await expect(chatRow).toContainText("e2e: incident drill");
    await page.screenshot({
      path: "test-results/switches-screens/02-chat-engaged.png",
      fullPage: true,
    });

    // Agent tools has no real target to gate yet (Phase 17) -- the SAME "on" mutation
    // reports enforced: false, and the panel must say so honestly, never claim otherwise.
    const toolsForm = page.getByTestId("switch-set-form-agent_tools");
    await toolsForm.getByLabel("Switch").selectOption({ label: "Disable all agent tools" });
    await toolsForm.getByRole("button", { name: "Set switch" }).click();
    const toolsRow = page.getByTestId(`switch-row-${TOOLS_SWITCH_ID}`);
    await expect(toolsRow).toBeVisible();
    await expect(page.getByTestId(`switch-enforced-${TOOLS_SWITCH_ID}`)).toHaveText(
      /Not yet enforced/,
    );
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
    await expect(page.getByTestId("rollout-current-list")).toContainText(
      "admin-api: percentage (40%)",
    );
    await page.screenshot({ path: "test-results/switches-screens/04-rollout.png", fullPage: true });

    // The audit trail view: both switch_set mutations above are real admin_actions rows,
    // never a mocked response -- the switch-only filter must show them (and the panel's own
    // GET /admin/switches calls never pollute it, only switch_set/switch_clear do).
    // SwitchesPanel.tsx fetches the audit trail ONCE on mount and never auto-refreshes it
    // after a mutation (same documented lazy-load-once pattern as AdminDashboard.tsx's own
    // Audit effect, SwitchesPanel.tsx's own "Recent switch changes" comment) -- a manual
    // "Refresh" click is the real, intended way an admin sees a change they just made, so
    // the test drives that click too, exactly like it already does before the switch_clear
    // check below (T15.14.2 fix round 2: this assertion never actually ran against fresh
    // data before -- idle e2e surfaced it only once the earlier failures were fixed).
    await page.getByTestId("switch-audit-refresh").click();
    await expect(page.getByTestId("switch-audit-row").first()).toBeVisible();
    await expect(page.getByTestId("switch-audit-trail")).toContainText(
      `switch_set:${CHAT_SWITCH_ID}`,
    );
    await expect(page.getByTestId("switch-audit-trail")).toContainText(
      `switch_set:${TOOLS_SWITCH_ID}`,
    );
    await page.screenshot({ path: "test-results/switches-screens/05-audit-trail.png", fullPage: true });

    // Clear the chat switch back to its implicit default -- the row disappears, a NEW
    // switch_clear audit row appears.
    await chatRow.getByRole("button", { name: "Clear" }).click();
    await chatRow.getByRole("button", { name: "Confirm clear?" }).click();
    await expect(page.getByTestId(`switch-row-${CHAT_SWITCH_ID}`)).toHaveCount(0);
    await page.getByTestId("switch-audit-refresh").click();
    await expect(page.getByTestId("switch-audit-trail")).toContainText(
      `switch_clear:${CHAT_SWITCH_ID}`,
    );
    await page.screenshot({ path: "test-results/switches-screens/06-cleared.png", fullPage: true });
  } finally {
    // Safety net (see file header): if anything above threw before the happy path's own
    // clear-and-verify step ran, these never leave a switch engaged for the rest of this
    // gate run's other specs.
    await clearSwitchIfPresent(page, CHAT_SWITCH_ID);
    await clearSwitchIfPresent(page, TOOLS_SWITCH_ID);
    await resetRolloutSwitch(page, ROLLOUT_SWITCH_ID);
  }
});
