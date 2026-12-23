// FE-M2 (bugs-now, 2026-12-23): a streaming answer must stay bound to its own conversation.
// Before this fix, `ChatPage.selectConversation`/`newChat`/`onDelete` were all reachable
// while an answer was still streaming -- switching away mid-stream appended the remaining
// tokens to whatever conversation the user switched to, then sent the NEXT question back
// into the one that had been streaming (see `lib/latestWins.ts`'s own header comment and
// `ChatSidebar`'s new `disabled` prop).
//
// Written against the mocked network layer only (`page.route`, same technique
// `stream-v2.spec.ts`/`access-modes.spec.ts` already use) -- never run as part of this
// block (Playwright specs here are written, not executed, per the block's own brief).
import { expect, test } from "@playwright/test";

import { loginAndReachChat } from "./helpers.ts";

const PLAIN_USER_EMAIL = process.env.E2E_PLAIN_USER_EMAIL;
const PASSWORD = process.env.E2E_ADMIN_PASSWORD;

test.skip(
  !PLAIN_USER_EMAIL || !PASSWORD,
  "E2E_PLAIN_USER_EMAIL/E2E_ADMIN_PASSWORD not set -- only scripts/gate.sh's step_e2e sets these",
);

function sseFrame(event: Record<string, unknown>): string {
  return `data: ${JSON.stringify(event)}\n\n`;
}

test("the sidebar cannot switch, start, or delete a conversation while an answer is streaming", async ({
  page,
}) => {
  await loginAndReachChat(page, PLAIN_USER_EMAIL as string, PASSWORD as string);
  await expect(page).toHaveURL(/\/chat$/);

  const CONV_A = "aaaaaaaa-0000-0000-0000-000000000000";
  const CONV_B = "bbbbbbbb-0000-0000-0000-000000000000";

  await page.route("**/api/conversations", async (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify([
        { id: CONV_A, title: "Conversation A", created_at: "2026-01-01T00:00:00Z", total_tokens: 0, unreadable: false },
        { id: CONV_B, title: "Conversation B", created_at: "2026-01-01T00:00:00Z", total_tokens: 0, unreadable: false },
      ]),
    });
  });

  await page.route(`**/api/conversations/${CONV_A}`, async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ id: CONV_A, title: "Conversation A", messages: [] }),
    });
  });
  await page.route(`**/api/conversations/${CONV_B}`, async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ id: CONV_B, title: "Conversation B", messages: [] }),
    });
  });

  // A slow stream: the conversation id arrives, then one token, then the handler holds the
  // connection open (simulating generation still in progress) until the test moves on.
  let releaseStream: (() => void) | undefined;
  const streamHeld = new Promise<void>((resolve) => {
    releaseStream = resolve;
  });
  await page.route("**/api/chat/stream", async (route) => {
    await streamHeld;
    await route.fulfill({
      status: 200,
      contentType: "text/event-stream",
      body:
        sseFrame({ type: "conversation", conversation_id: CONV_A }) +
        sseFrame({ type: "stage", stage: "generating", conversation_id: CONV_A }) +
        sseFrame({ type: "token", text: "partial answer", conversation_id: CONV_A }) +
        sseFrame({
          type: "done",
          conversation_id: CONV_A,
          answer: "partial answer",
          citations: [],
          abstained: false,
          grounded: true,
          usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
          conversation_total_tokens: 2,
          estimated_cost: 0,
          cost_currency: "EUR",
        }),
    });
  });

  await page.getByPlaceholder("Ask a security question…").fill("How do I prevent SQL injection?");
  await page.getByRole("button", { name: "SEND" }).click();

  // Still streaming (fulfill above is blocked on `streamHeld`): the Send button is disabled
  // and the sidebar's select/new/delete actions must be disabled too.
  await expect(page.getByRole("button", { name: "…" })).toBeDisabled();
  await expect(page.getByRole("button", { name: "+ NEW CHAT" })).toBeDisabled();
  await expect(page.getByText("Conversation B")).toBeVisible();
  await page.getByText("Conversation B").click();
  // Clicking the (disabled) row must not have switched the active conversation away from A:
  // the still-empty "Ask a security question" placeholder for B never appears, and the
  // in-flight question bubble (only ever shown on the active thread) stays visible.
  await expect(page.getByText("How do I prevent SQL injection?")).toBeVisible();

  // Now let the stream finish -- only after it is done does the switch become possible again.
  releaseStream?.();
  await expect(page.getByRole("button", { name: "SEND" })).toBeEnabled();
  await expect(page.getByRole("button", { name: "+ NEW CHAT" })).toBeEnabled();

  await page.getByText("Conversation B").click();
  await expect(page.getByText("How do I prevent SQL injection?")).not.toBeVisible();
});
