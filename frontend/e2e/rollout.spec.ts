// `components/FeatureGate.tsx`, end to end, against the
// one page it wraps today (`app/chat/stream-v2/page.tsx`, dormant -- `streaming-v2` has no
// `/me/features` row at all in the real, running app). `GET /api/me/features` is MOCKED at
// the browser's own network layer here (same `page.route` technique `stream-v2.spec.ts`'s
// own header comment already documents for a dormant/budget-constrained path) so this spec
// can prove BOTH the "off" and the "on" UI outcome without a real switchable feature existing
// yet (see `backend/tests/test_rollout_never_switchable.py`: none does, today).
import { expect, test } from "@playwright/test";

import { loginAndReachChat } from "./helpers.ts";

const PLAIN_USER_EMAIL = process.env.E2E_PLAIN_USER_EMAIL;
const PASSWORD = process.env.E2E_ADMIN_PASSWORD; // same throwaway secret every spec here reuses

test.skip(
  !PLAIN_USER_EMAIL || !PASSWORD,
  "E2E_PLAIN_USER_EMAIL/E2E_ADMIN_PASSWORD not set -- only scripts/gate.sh's step_e2e sets these",
);

function mockMeFeatures(enabledForMe: boolean) {
  return {
    features: [
      { id: "streaming-v2", name: "Streaming v2", rollout: enabledForMe ? "on" : "off", enabled_for_me: enabledForMe },
    ],
  };
}

test("FeatureGate: /me/features reporting the feature off shows the not-found content, never the real page", async ({
  page,
}) => {
  await loginAndReachChat(page, PLAIN_USER_EMAIL as string, PASSWORD as string);
  await expect(page).toHaveURL(/\/chat$/);

  await page.route("**/api/me/features", async (route) => {
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(mockMeFeatures(false)) });
  });

  await page.goto("/chat/stream-v2");
  await expect(page.getByTestId("feature-gate-not-found")).toBeVisible();
  await expect(page.getByTestId("stream-v2-block")).toHaveCount(0);
});

test("FeatureGate: /me/features reporting the feature on renders the real page", async ({
  page,
}) => {
  await loginAndReachChat(page, PLAIN_USER_EMAIL as string, PASSWORD as string);
  await expect(page).toHaveURL(/\/chat$/);

  await page.route("**/api/me/features", async (route) => {
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(mockMeFeatures(true)) });
  });

  await page.goto("/chat/stream-v2");
  await expect(page.getByTestId("stream-v2-block")).toBeVisible();
  await expect(page.getByTestId("feature-gate-not-found")).toHaveCount(0);
});

test("FeatureGate: a failed /me/features call fails closed to the not-found content", async ({
  page,
}) => {
  await loginAndReachChat(page, PLAIN_USER_EMAIL as string, PASSWORD as string);
  await expect(page).toHaveURL(/\/chat$/);

  await page.route("**/api/me/features", async (route) => {
    await route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ detail: "boom" }) });
  });

  await page.goto("/chat/stream-v2");
  await expect(page.getByTestId("feature-gate-not-found")).toBeVisible();
});
