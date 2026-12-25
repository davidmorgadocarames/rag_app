// T15.19.1 (block dsar-export); hardened by block sec-dsar-export (P10, FE-L2), against the
// real, running app (scripts/gate.sh's step_e2e).
//
// (1) The dormant posture (X13): none of the three `/account/export*` routes exist through
//     the BFF -- same zero-attack-surface guarantee `dormant.spec.ts`/`stream-v2.spec.ts`
//     already prove for their own dormant features. The download route is `POST` now (P10
//     part 1 -- no more `?token=` query string).
// (2) The page gate (FE-L2): `/account/export` itself now answers a real HTTP 404 with the
//     vault 404 page (same assertions `not-found.spec.ts` already makes for an unknown
//     route), even for an authenticated session -- it no longer silently renders a working
//     UI whose own API calls 404 underneath it.
//
// Self-reported boundary (see docs/adr/adr_data_export.md): there is no live `previewAll`
// wiring from a real running instance into either the BFF's route-handler or this page's own
// `PAGE_STAGE` check today (the same boundary `stream-v2.spec.ts`'s own header comment names
// for `/chat/stream-v2`) -- so this spec cannot drive the real download UI end to end against
// a real running backend/BFF pair; the HTTP-level contract (export id + session hash + a
// fresh one-time code, the atomic claim, the no-burn-on-unrelated-failure retry) is proved
// directly against the FastAPI app instead, in `backend/tests/test_data_export_api.py`
// (`preview_all=True`).
import { expect, test } from "@playwright/test";

import { loginAndReachChat } from "./helpers.ts";

const PLAIN_USER_EMAIL = process.env.E2E_PLAIN_USER_EMAIL;
const PASSWORD = process.env.E2E_ADMIN_PASSWORD; // same throwaway secret every spec here reuses

test.skip(
  !PLAIN_USER_EMAIL || !PASSWORD,
  "E2E_PLAIN_USER_EMAIL/E2E_ADMIN_PASSWORD not set -- only scripts/gate.sh's step_e2e sets these",
);

test("the dormant data-export routes do not exist through the BFF (X13)", async ({ page }) => {
  const request = await page.request.post("/api/account/export");
  expect(request.status()).toBe(404);

  const status = await page.request.get("/api/account/export/status");
  expect(status.status()).toBe(404);

  // P10 part 1: POST now, never a `?token=` query string.
  const download = await page.request.post("/api/account/export/download", {
    data: { export_id: "00000000-0000-0000-0000-000000000000", code: "123456" },
  });
  expect(download.status()).toBe(404);
});

test("GET /account/export/download (the old query-string shape) no longer exists either", async ({
  page,
}) => {
  const legacyGet = await page.request.get("/api/account/export/download?token=x");
  expect(legacyGet.status()).toBe(404);
});

test("/account/export answers a real HTTP 404 and shows the vault 404 page, even for a logged-in session (FE-L2)", async ({
  page,
}) => {
  await loginAndReachChat(page, PLAIN_USER_EMAIL as string, PASSWORD as string);
  await expect(page).toHaveURL(/\/chat$/);

  const response = await page.goto("/account/export");
  expect(response?.status()).toBe(404);
  await expect(page.getByRole("heading", { name: "This room isn't in the vault." })).toBeVisible();

  // No echo of the dormant feature's own path, same discipline as not-found.spec.ts.
  const bodyText = await page.locator("body").innerText();
  expect(bodyText).not.toContain("/account/export");
});
