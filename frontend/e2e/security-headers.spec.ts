// T12.2.3/T12.2.5 (E3/E9): the Playwright page walk against the REAL built app in a real
// browser that proves (a) every static header (T12.2.1) and the per-request nonce CSP
// (T12.2.2) are present on every page's top-level response, logged in and out, and (b) zero
// `script-src` (or any other directive) violation is ever triggered. The CSP must be the
// ENFORCED header: a fallback of `CSP_MODE` (frontend/lib/csp.ts) to report-only fails this
// walk, because a report-only policy logs the same violations while blocking nothing.
//
// `scripts/gate.sh`'s `security-headers` step starts the same native backend+frontend pair
// as `e2e`/`zap-baseline` (`e2e_start_backend`/`e2e_start_frontend`); --full only, never CI
// (DEBT-029 keeps the 5 required job names pinned).
import { expect, test } from "@playwright/test";
import type { ConsoleMessage, Page, Response } from "@playwright/test";

import {
  completeForcedEnrollment,
  enrolAndStepUpMfa,
  loginAndReachChat,
  openVaultDoor,
  registerAndReachChat,
  uniqueEmail,
} from "./helpers.ts";

const CSP_VIOLATION_RE = /content security policy|refused to/i;

function assertStaticHeaders(response: Response | null, path: string): void {
  expect(response, `no response for ${path}`).not.toBeNull();
  const headers = response!.headers();
  expect(headers["strict-transport-security"], path).toContain("includeSubDomains");
  expect(headers["strict-transport-security"], path).not.toContain("preload");
  expect(headers["x-content-type-options"], path).toBe("nosniff");
  expect(headers["referrer-policy"], path).toBe("strict-origin-when-cross-origin");
  expect(headers["permissions-policy"], path).toBeTruthy();
}

// Returns the page's nonce so callers can prove it is fresh per request.
async function assertCsp(response: Response | null, path: string): Promise<string> {
  const headers = response!.headers();
  // ENFORCED only: a fallback to the report-only header would keep every directive below
  // "present" while applying none of them, so this walk must fail on it.
  expect(headers["content-security-policy-report-only"], `report-only CSP on ${path}`).toBeUndefined();
  const csp = headers["content-security-policy"];
  expect(csp, `no enforced CSP header on ${path}`).toBeTruthy();
  const cspHeaders = (await response!.headersArray()).filter(
    (h) => h.name.toLowerCase() === "content-security-policy",
  );
  expect(cspHeaders, `CSP header not exactly once on ${path}`).toHaveLength(1);
  const nonce = csp.match(/script-src 'self' 'nonce-([^']+)' 'strict-dynamic'/)?.[1];
  expect(nonce, `no script nonce on ${path}`).toBeTruthy();
  // <style> elements need the same nonce; only style ATTRIBUTES may be inline.
  expect(csp, path).toContain(`style-src 'self' 'nonce-${nonce}';`);
  expect(csp, path).toContain(`style-src-elem 'self' 'nonce-${nonce}';`);
  expect(csp, path).toMatch(/style-src-attr 'unsafe-inline'/);
  expect(csp.match(/'unsafe-inline'/g), path).toHaveLength(1);
  expect(csp, path).toMatch(/base-uri 'none'/);
  expect(csp, path).toMatch(/frame-ancestors 'none'/);
  expect(csp, path).toMatch(/report-uri \/api\/csp-report/);
  expect(headers["reporting-endpoints"], path).toContain("/api/csp-report");
  return nonce as string;
}

async function visit(page: Page, path: string): Promise<string> {
  const response = await page.goto(path);
  assertStaticHeaders(response, path);
  return assertCsp(response, path);
}

test("every page (logged out and in) serves the required headers with zero CSP violations", async ({
  page,
}) => {
  const violations: string[] = [];
  page.on("console", (msg: ConsoleMessage) => {
    if (CSP_VIOLATION_RE.test(msg.text())) violations.push(`${page.url()}: ${msg.text()}`);
  });

  // --- logged out ---
  await visit(page, "/");
  await visit(page, "/login");
  // T13.10.2 (DEBT-057): the custom 404 page (app/not-found.tsx) gets the exact same
  // middleware-set CSP/headers as every other page -- `visit()` below also asserts the
  // response status implicitly matches nothing special, but the 404-specific status check
  // itself lives in e2e/not-found.spec.ts; this is only the headers/CSP-violation proof.
  await visit(page, "/this-page-does-not-exist-secrag-404");

  // --- register -> logged in ---
  const email = uniqueEmail("sechdr");
  const password = "correct-horse-battery-staple";
  await registerAndReachChat(page, email, password);
  // T15.24.1 fix round 1 (ASVS V6.3.3, DEC-156 Q1): a brand-new account lands on the forced
  // enrolment screen, never /chat, until this completes it.
  await completeForcedEnrollment(page, password);
  // The navigation above already happened; re-visit explicitly to capture & assert this
  // page's own top-level response headers (goto returns the navigation's own response).
  await visit(page, "/chat");
  await visit(page, "/account");

  // --- sign out -> logged out again ---
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login$/);
  await visit(page, "/login");

  // --- the forged-cookie 401 redirect path (T12.1.8) also renders through the same CSP ---
  await page.goto("/");
  await page.evaluate(() => {
    document.cookie = "__Host-secrag_session=not-a-real-session-id; Path=/; Secure; SameSite=Lax";
  });
  await visit(page, "/chat");
  await expect(page).toHaveURL(/\/login$/, { timeout: 15_000 });

  expect(violations, `CSP violations:\n${violations.join("\n")}`).toHaveLength(0);
});

test("a fresh login panel still gets the same headers (second vault-door open)", async ({
  page,
}) => {
  // A cheap second data point distinct from the first test's flow: opening the vault door
  // itself (client-side state change, no navigation) must not strip the headers that were
  // already set on the page's own top-level response.
  const response = await page.goto("/login");
  assertStaticHeaders(response, "/login");
  const firstNonce = await assertCsp(response, "/login");
  await openVaultDoor(page);
  await expect(page.getByPlaceholder("email")).toBeVisible();
  // A nonce is only a nonce if every response gets a fresh one.
  const secondNonce = await visit(page, "/login");
  expect(secondNonce).not.toBe(firstNonce);
});

test("a BFF-proxied API response carries the backend's strict API policy, each header once", async ({
  page,
}) => {
  // Unauthenticated on purpose: an error response must carry the same headers as a success.
  const response = await page.request.get("/api/auth/me");
  expect(response.status()).toBe(401);
  const headers = response.headers();
  expect(headers["content-security-policy"]).toBe(
    "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  );
  expect(headers["content-security-policy-report-only"]).toBeUndefined();
  expect(headers["x-content-type-options"]).toBe("nosniff");
  expect(headers["strict-transport-security"]).toContain("includeSubDomains");
  expect(headers["permissions-policy"]).toBeTruthy();
  expect(headers["cache-control"]).toBe("no-store");
  const names = response.headersArray().map((h) => h.name.toLowerCase());
  for (const name of [
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
  ]) {
    expect(names.filter((n) => n === name), `${name} not exactly once`).toHaveLength(1);
  }
});

// DEC-036 = A (DA-13-C-6): the admin dashboard is the one page whose components add inline
// styles (originally Recharts' ResponsiveContainer; since 13-G3, LatencyPanel's own waterfall
// bars compute their left/width inline, no Recharts any more) -- walk it for real, as a
// stepped-up admin, under the same header + zero-violation checks. Its own seeded admin
// (scripts/gate.sh's step_security-headers), separate from step_e2e's, so the two steps'
// MFA enrolments never collide.
const SECHDR_ADMIN_EMAIL = process.env.E2E_SECHDR_ADMIN_EMAIL;
const SECHDR_ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD;

test("the admin dashboard serves the required headers with zero CSP violations", async ({
  page,
}) => {
  test.skip(
    !SECHDR_ADMIN_EMAIL || !SECHDR_ADMIN_PASSWORD,
    "E2E_SECHDR_ADMIN_EMAIL/E2E_ADMIN_PASSWORD not set -- only scripts/gate.sh's" +
      " step_security-headers sets these",
  );
  const violations: string[] = [];
  page.on("console", (msg: ConsoleMessage) => {
    if (CSP_VIOLATION_RE.test(msg.text())) violations.push(`${page.url()}: ${msg.text()}`);
  });

  // T15.24.1 fix round 1: this seeded admin is deliberately left un-enrolled (DEBT-051/
  // DEC-041 precedent -- `enrolAndStepUpMfa` right below does a REAL first-time enrolment
  // through the UI), so the forced-login gate lands it on /account/security, never /chat.
  await loginAndReachChat(page, SECHDR_ADMIN_EMAIL as string, SECHDR_ADMIN_PASSWORD as string);
  await expect(page).toHaveURL(/\/account\/security$/);
  await enrolAndStepUpMfa(page, SECHDR_ADMIN_PASSWORD as string);

  await visit(page, "/admin");
  await expect(page.getByTestId("admin-header-title")).toBeVisible();
  await expect(page.getByTestId("admin-triage-panel")).toBeVisible();
  // The chart must actually have rendered (inline styles applied), not just the shell --
  // Pipeline is no longer the default section (Triage is, 13-G2), so select it first.
  await page.getByTestId("admin-nav-pipeline").click();
  await expect(page.getByTestId("admin-latency-panel")).toBeVisible();

  expect(violations, `CSP violations:\n${violations.join("\n")}`).toHaveLength(0);
});
