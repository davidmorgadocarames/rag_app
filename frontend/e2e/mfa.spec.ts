// T12.3.5 (DEC-024 = B): proves the QR code actually renders client-side on
// `/account/security` once enrolment starts, in a real browser -- `components/QrCode.tsx`
// is otherwise only covered by `node --test` at the pure-render-logic level
// (`components/QrCode.test.tsx`), which cannot see the real `otpauth://` URI returned by
// the backend or a mounted DOM.
import { expect, test } from "@playwright/test";

import { registerAndReachChat, uniqueEmail } from "./helpers.ts";
import { previousTotpCode, totpCode } from "./totp.ts";

test("starting MFA enrolment renders a QR code, Enter submits the confirm/step-up codes, and re-entering the just-confirmed code into step-up shows a reuse hint (DA-15-B2-2)", async ({
  page,
}) => {
  const email = uniqueEmail("mfa");
  const password = "correct-horse-battery-staple";
  await registerAndReachChat(page, email, password);
  // T15.24.1 (ASVS V6.3.3, DEC-156 Q1): a brand-new account has no enabled MFA record yet,
  // so login() now routes it HERE instead of /chat -- this is the forced-enrolment screen
  // itself, which is exactly what this test exercises next (the explicit `page.goto` right
  // below is now a harmless no-op, kept so this test does not depend on the exact redirect
  // timing).
  await expect(page).toHaveURL(/\/account\/security$/);

  await page.goto("/account/security");
  await page.getByLabel(/Confirm your current password/).fill(password);
  await page.getByRole("button", { name: "Start enrolment" }).click();

  const qr = page.getByTestId("mfa-qr-code");
  await expect(qr).toBeVisible();
  // A genuine QR render, not a placeholder: an <svg> with many filled modules (dark rects),
  // not just an empty shell.
  const svg = qr.locator("svg");
  await expect(svg).toHaveAttribute("role", "img");
  const rectCount = await svg.locator("rect").count();
  expect(rectCount).toBeGreaterThan(50);

  // The secret/URI manual-entry fallback is still shown alongside the QR code.
  await expect(page.getByText(/^Secret: /)).toBeVisible();
  await expect(page.getByText(/^URI: otpauth:\/\//)).toBeVisible();

  const secretText = await page.getByText(/^Secret: /).textContent();
  const secret = secretText?.replace("Secret: ", "").trim();
  if (!secret) throw new Error("MFA secret was not rendered");

  // T13.7.4: the code input sits inside a real <form onSubmit> on both the enrol-confirm
  // and the step-up form -- pressing Enter submits it, no button click needed.
  // T15.2.12/DEBT-052: the backend's anti-replay refuses the SAME time-step twice, so
  // confirm uses the PREVIOUS step and step-up uses the genuinely current one -- never the
  // same code twice, and never a step ahead of real time either (see
  // `previousTotpCode`'s own docstring for why the offset lives on confirm, not step-up).
  const confirmInput = page.getByLabel(/6-digit code your app shows/);
  const justUsedCode = previousTotpCode(secret);
  await confirmInput.fill(justUsedCode);
  await confirmInput.press("Enter");
  await expect(page.getByText("Two-factor authentication is enabled.")).toBeVisible();

  // DA-15-B2-2: a real first-time user can plausibly type the SAME still-displayed
  // authenticator code into the step-up field right below the confirm form, moments later.
  // Reuses THIS test's own account/secret rather than registering a second one --
  // `rag_app.risk.SignupTracker`'s 5/hour/IP budget is shared across every spec in one
  // `step_e2e` run (DA-14-D2-2/`lib/e2eSignupBudget.test.ts`); a second
  // `registerAndReachChat` here would silently spend more of it for every OTHER spec that
  // also registers. The backend's anti-replay must keep refusing it (never weakened), but
  // the page must say something more useful than a bare "invalid code".
  const stepUpInput = page.getByLabel(/Step up this session now/);
  await stepUpInput.fill(justUsedCode);
  await stepUpInput.press("Enter");
  await expect(
    page.getByText(/wait for the next code in your authenticator app/i),
  ).toBeVisible();
  await expect(stepUpInput).toHaveValue("");
  // DA-15-B2-2 verify-feature evidence: the reuse-hint state against the real running app.
  await page.screenshot({ path: "test-results/mfa-evidence/reuse-hint.png", fullPage: true });

  // The anti-replay itself is never weakened: a genuinely fresh code still works right
  // after the hint was shown.
  await stepUpInput.fill(totpCode(secret));
  await stepUpInput.press("Enter");
  await expect(page.getByText("MFA verified.")).toBeVisible();
});
