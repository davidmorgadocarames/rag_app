// The chat composer's per-conversation model picker, end to end.
//
// (1) The dormant posture: `/models` and `/conversations/{id}/model` are unreachable
//     through the BFF in the real, running app -- the same zero-attack-surface guarantee
//     `dormant.spec.ts`/`stream-v2.spec.ts` already prove for their own dormant routes. No
//     session needed: an unlisted-in-this-shape path is a 404 regardless of who is asking.
// (2) The real chat page's picker, with the backend MOCKED at the browser's own network
//     layer (the same `page.route` technique stream-v2.spec.ts's own header comment
//     documents) -- the real routes do not exist to call in this shape, by design. Every
//     visible state: no active conversation (no picker at all), a conversation with no
//     model chosen yet, and after picking one.
import { expect, test } from "@playwright/test";

import { loginAndReachChat } from "./helpers.ts";

const PLAIN_USER_EMAIL = process.env.E2E_PLAIN_USER_EMAIL;
const PASSWORD = process.env.E2E_ADMIN_PASSWORD; // same throwaway secret every spec here reuses

test.skip(
  !PLAIN_USER_EMAIL || !PASSWORD,
  "E2E_PLAIN_USER_EMAIL/E2E_ADMIN_PASSWORD not set -- only scripts/gate.sh's step_e2e sets these",
);

test("the dormant model routes do not exist through the BFF", async ({ page }) => {
  const models = await page.request.get("/api/models");
  expect(models.status()).toBe(404);

  const fakeId = "00000000-0000-0000-0000-000000000000";
  const get = await page.request.get(`/api/conversations/${fakeId}/model`);
  expect(get.status()).toBe(404);

  const patch = await page.request.patch(`/api/conversations/${fakeId}/model`, {
    data: { model_id: "x" },
  });
  expect(patch.status()).toBe(404);
});

test("preview: no picker before a conversation exists; choosing a model round-trips", async ({
  page,
}) => {
  const conversationId = "22222222-2222-2222-2222-222222222222";

  await page.route("**/api/conversations", async (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify([
        {
          id: conversationId,
          title: "Existing chat",
          created_at: "2026-12-23T00:00:00Z",
          total_tokens: 0,
          unreadable: false,
        },
      ]),
    });
  });
  await page.route(`**/api/conversations/${conversationId}`, async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ id: conversationId, title: "Existing chat", messages: [] }),
    });
  });
  await page.route("**/api/models", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify([
        { id: "model-a", label: "Model A" },
        { id: "model-b", label: "Model B" },
      ]),
    });
  });
  let patchedBody: unknown = null;
  await page.route(`**/api/conversations/${conversationId}/model`, async (route) => {
    if (route.request().method() === "GET") {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ model_id: null }),
      });
      return;
    }
    patchedBody = route.request().postDataJSON();
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ model_id: "model-b" }),
    });
  });

  await loginAndReachChat(page, PLAIN_USER_EMAIL as string, PASSWORD as string);
  await expect(page).toHaveURL(/\/chat$/);

  // No active conversation yet (a fresh session starts on "new chat"): the picker is not
  // rendered at all -- there is nothing yet to attach a model choice to.
  await expect(page.getByTestId("model-picker-select")).toHaveCount(0);
  await page.screenshot({ path: "test-results/model-picker-no-conversation.png" });

  await page.getByText("Existing chat").click();
  const select = page.getByTestId("model-picker-select");
  await expect(select).toBeVisible();
  await expect(select).toHaveValue("");
  await page.screenshot({ path: "test-results/model-picker-no-choice-yet.png" });

  await select.selectOption("model-b");
  await expect(select).toHaveValue("model-b");
  expect(patchedBody).toEqual({ model_id: "model-b" });
  await page.screenshot({ path: "test-results/model-picker-chosen.png" });
});
