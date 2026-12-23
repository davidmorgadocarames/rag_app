// AGPL source-availability link (README.md's "Licences and attribution" section:
// PyMuPDF/pymupdf4llm/pymupdf-layout ship in the backend image) -- renders from the root
// layout, so it must be visible on every page, including before any login.
//
// Uses ONLY seeded accounts (`loginAndReachChat`), never `registerAndReachChat`: every
// `step_e2e` run shares one backend process and `rag_app.risk.SignupTracker`'s 5/hour/IP
// signup budget is already fully spent by the reviewed files in
// `lib/e2eSignupBudget.test.ts`'s `ALLOWED_FILES` -- a 6th real registration here would trip
// it (DA-14-D2-2).
import { expect, test } from "@playwright/test";

import { loginAndReachChat } from "./helpers.ts";

const ADMIN_EMAIL = process.env.E2E_ADMIN_EMAIL;
const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD;
const PLAIN_USER_EMAIL = process.env.E2E_PLAIN_USER_EMAIL;

test("the login page (no session at all) shows a focusable link to the public repository", async ({
  page,
}) => {
  await page.goto("/login");
  const link = page.getByRole("link", { name: "Source code" });
  await expect(link).toBeVisible();
  await expect(link).toHaveAttribute(
    "href",
    "https://github.com/davidmorgadocarames/rag_app",
  );
  await expect(link).toHaveAttribute("target", "_blank");
  await expect(link).toHaveAttribute("rel", "noopener noreferrer");

  await link.focus();
  await expect(link).toBeFocused();
});

test("the chat page (logged-in ordinary user) still shows the link", async ({ page }) => {
  test.skip(
    !PLAIN_USER_EMAIL || !ADMIN_PASSWORD,
    "E2E_PLAIN_USER_EMAIL/E2E_ADMIN_PASSWORD not set -- only scripts/gate.sh's e2e step seeds them",
  );
  await loginAndReachChat(page, PLAIN_USER_EMAIL as string, ADMIN_PASSWORD as string);
  await expect(page).toHaveURL(/\/chat$/);
  await expect(page.getByRole("link", { name: "Source code" })).toBeVisible();
});

test("an admin page still shows the link", async ({ page }) => {
  test.skip(
    !ADMIN_EMAIL || !ADMIN_PASSWORD,
    "E2E_ADMIN_EMAIL/E2E_ADMIN_PASSWORD not set -- only scripts/gate.sh's e2e step seeds them",
  );
  await loginAndReachChat(page, ADMIN_EMAIL as string, ADMIN_PASSWORD as string);
  await page.goto("/admin");
  await expect(page.getByRole("link", { name: "Source code" })).toBeVisible();
});
