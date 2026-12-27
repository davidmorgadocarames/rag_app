// DEC-170 (block e2e-fake-llm): the ONE browser spec that still runs against the REAL chat
// model. Every other spec in this directory runs against a backend started with
// LLM_PROVIDER=fake (rag_app.llm_fake: deterministic replies, real retrieval/embeddings) so
// a gate under load no longer fails on model latency. scripts/gate.sh's step_e2e runs this
// spec in a SECOND pass, after restarting the backend on the real provider, through the
// "real-llm" Playwright project (playwright.config.ts: testMatch + grep on @real-llm, one
// worker). It keeps one end-to-end proof that a genuinely model-generated, streamed,
// grounded answer reaches the screen: browser -> BFF -> backend -> retrieval -> real model
// -> SSE -> UI. Boundaries: docs/adr/adr_e2e_fake_llm.md.
//
// E2E_PLAN_PANEL_EMAIL: a seeded account (never a UI registration -- the signup-velocity
// budget, see plan-panel.spec.ts), reused here because this pass only starts after the main
// pass has finished.
import { expect, test } from "@playwright/test";

import { loginAndReachChat } from "./helpers.ts";

const SECURITY_QUESTION = "How do I prevent SQL injection?";
const EMAIL = process.env.E2E_PLAN_PANEL_EMAIL;
const PASSWORD = process.env.E2E_ADMIN_PASSWORD;
// rag_app.llm_fake.FAKE_ANSWER_MARKER -- present in every fake answer, never in a real one.
const FAKE_ANSWER_MARKER = "(fake LLM provider)";

test(
  "real model: a streamed security answer with sources reaches the screen",
  { tag: "@real-llm" },
  async ({ page }) => {
    // FAIL, never skip, when the gate did not pass the account: this is the only browser
    // proof of the real-model path, and a silent skip would turn it into a green no-op.
    expect(
      EMAIL && PASSWORD,
      "E2E_PLAN_PANEL_EMAIL/E2E_ADMIN_PASSWORD not set -- scripts/gate.sh's step_e2e sets these",
    ).toBeTruthy();
    await loginAndReachChat(page, EMAIL as string, PASSWORD as string);
    await expect(page).toHaveURL(/\/chat$/);

    const thread = page.getByTestId("chat-thread");
    await page.getByPlaceholder("Ask a security question…").fill(SECURITY_QUESTION);
    await page.getByRole("button", { name: "SEND" }).click();

    // A real model can take tens of seconds on a cold or busy machine; this pass runs alone
    // (one worker, nothing else in the browser pool), so the wait is the model's own.
    await expect(thread.getByText(/Sources/)).toBeVisible({ timeout: 75_000 });
    await expect(page.getByRole("button", { name: "SEND" })).toBeEnabled();
    // Proves the backend really was on the real provider: the fake's marker never appears.
    await expect(thread.getByText(FAKE_ANSWER_MARKER)).toHaveCount(0);
  },
);
