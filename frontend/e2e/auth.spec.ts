// T12.1.10: register -> one streamed chat turn -> logout -> login, through the real BFF +
// backend (scripts/gate.sh's `e2e` step starts both; --full only). Proves, in a real
// browser, what the lib-level `node --test` suites can only prove in parts: the cookie
// actually gets set by the browser, the CSRF cookie is actually readable and sent back,
// a multi-chunk, retrieval-backed SSE stream (not the instant, hardcoded chitchat reply)
// actually renders token by token through the whole cookie + CSRF + BFF + Next.js path, and
// a session-less visit to /chat is actually redirected (T12.1.8) by the real middleware.
// DEC-170 (e2e-fake-llm): the gate's e2e backend answers with the deterministic fake chat
// provider (rag_app.llm_fake; retrieval/rerank stay real), so the answer streams in well
// under a second; the real model is covered by real-llm.spec.ts and the eval/latency steps.
//
// DEC-014/DEBT-035 (DA-12aD-1, high): the question used to be "hello", which
// `classify_intent` (backend/src/rag_app/generation.py) resolves to "chitchat" --
// `backend/tests/test_generation.py::test_classify_intent_chitchat` pins exactly that. The
// hardcoded chitchat reply is streamed word-by-word with NO retrieval/rerank/LLM call at
// all, so the whole test completed in under a second and never actually exercised the
// slow, real pipeline this harness exists to prove through a real browser. The question
// below is the one unit-level-verified to resolve to "security" instead
// (`backend/tests/test_generation.py::test_classify_intent_security`, same exact string,
// first parametrize case) -- it is also the backend's own first golden-set item
// (`eval/golden_set.jsonl`, id "sqli-prevent"), so the answer is expected to be grounded.
import { expect, test } from "@playwright/test";

import { completeForcedEnrollment, loginAndReachChat, uniqueEmail } from "./helpers.ts";
import { extractToken, waitForEmailBody } from "./mailpit.ts";

const SECURITY_QUESTION = "How do I prevent SQL injection?";
// Real pipeline stage labels only (ChatPage's STAGE_LABELS), never chitchat's "Responding…".
const REAL_PIPELINE_STAGE =
  /Classifying…|Retrieving sources…|Reranking…|Generating…|Checking grounding…/;

test("register, one streamed chat turn, logout, then login again", async ({ page }) => {
  const email = uniqueEmail();
  const password = "correct-horse-battery-staple";

  // T15.9.1/T15.9.5 (DEC-072): closed signup removed LoginPanel's open, always-visible
  // register form -- the real UI path now needs an admin-generated invite link (its own
  // coverage: access-modes.spec.ts). This test's own point is the LOGIN/chat/logout/
  // re-login path through the real browser, so it registers the one fresh account it needs
  // with a direct BFF call (same fix as helpers.ts's registerAndReachChat) and continues
  // with the real UI exactly as before. ENV=dev (REQUIRE_EMAIL_VERIFICATION defaults off)
  // lets an unverified account log in -- the dedicated Mailpit verify flow is its own test
  // below, not every register here.
  const registerResponse = await page.request.post("/api/auth/register", {
    data: { email, password },
  });
  expect(registerResponse.ok()).toBe(true);

  // T15.24.1 fix round 1 (ASVS V6.3.3, DEC-156 Q1): a brand-new account has no MFA either --
  // the forced-login gate lands it on /account/security, never /chat, until this completes
  // it. The returned secret satisfies the SAME-session login-MFA proof already (no second
  // code needed here), and is reused below for the post-logout re-login's own code step.
  await loginAndReachChat(page, email, password);
  const secret = await completeForcedEnrollment(page, password);

  await page.getByPlaceholder("Ask a security question…").fill(SECURITY_QUESTION);
  // Proves the stream actually went through classify -> retrieve -> rerank -> generate ->
  // check (ChatPage's `stage` state, STAGE_LABELS) rather than finishing instantly: at least
  // one real-pipeline label must appear before the terminal event. DEC-170: with the fake
  // chat provider the whole turn can finish before a `toBeVisible` poll lands (the label
  // disappears once the stream ends), so a MutationObserver installed BEFORE the click
  // records any label the page ever renders -- deterministic at any speed.
  await page.evaluate((source) => {
    const re = new RegExp(source);
    const w = window as unknown as { __sawPipelineStage?: boolean };
    w.__sawPipelineStage = false;
    new MutationObserver(() => {
      if (re.test(document.body.innerText)) w.__sawPipelineStage = true;
    }).observe(document.body, { childList: true, subtree: true, characterData: true });
  }, REAL_PIPELINE_STAGE.source);
  const turnStarted = Date.now();
  await page.getByRole("button", { name: "SEND" }).click();
  // The SEND button re-enables once the stream's terminal "done"/"error" event lands.
  await expect(page.getByRole("button", { name: "SEND" })).toBeEnabled({ timeout: 45_000 });
  expect(
    await page.evaluate(
      () => (window as unknown as { __sawPipelineStage?: boolean }).__sawPipelineStage,
    ),
  ).toBe(true);
  // DEBT-035 proof: a retrieval-backed chat turn (not the hardcoded chitchat reply) actually
  // survived the whole cookie + CSRF + BFF + Next.js path.
  // T15.5.2 (Next 16 upgrade): `eslint .` now also lints `e2e/` (the old `next lint` scope
  // did not), which exposed this directive as unused -- `no-console` was never enabled for
  // this directory; removed rather than left as a stale, now-flagged disable comment.
  console.log(`[e2e] security-question chat turn took ${Date.now() - turnStarted}ms`);
  // A chunk-grounded answer carries at least one citation (Citations component, ChatPage)
  // -- the hardcoded chitchat reply never has any. This is the actual proof that a
  // multi-chunk, retrieval-backed answer arrived, not just that SOME text did.
  // { exact: true }: the fake chat provider's own answer text includes the word "sources"
  // (lower case, mid-sentence), so a non-exact, case-insensitive match resolves to BOTH that
  // answer paragraph and the Citations heading -- exact keeps this asserting the real
  // Citations label, not merely some text containing the substring.
  await expect(page.getByText("Sources", { exact: true })).toBeVisible();

  await page.goto("/account");
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login$/);

  // No session cookie at all now: the middleware (T12.1.8) redirects straight back, before
  // the chat page's own shell (let alone its data) is ever sent.
  await page.goto("/chat");
  await expect(page).toHaveURL(/\/login$/);

  // T15.24.1 fix round 1: the account is now enrolled (the secret from `completeForced
  // Enrollment` above) -- the forced-login gate needs its code this time, not enrolment.
  await loginAndReachChat(page, email, password, secret);
  await expect(page).toHaveURL(/\/chat$/);
});

// T12.4.4/T12.4.5 ("verification via Mailpit in local/e2e"): register sends a real
// verification email through the gate's own Mailpit (scripts/gate.sh's e2e_ensure_mailpit);
// this proves the WHOLE link end to end -- the email actually arrives, its link points at
// the frontend's /verify page (PUBLIC_APP_URL, not the backend), and the page's own button
// click (a POST, never the GET that loaded the page) is what actually verifies the account.
test("register, verify via Mailpit, then login reaches chat", async ({ page }) => {
  const email = uniqueEmail();
  const password = "correct-horse-battery-staple";
  const apiBase = process.env.MAILPIT_API_URL;
  if (!apiBase) throw new Error("MAILPIT_API_URL not set (scripts/gate.sh's step_e2e)");

  // T15.9.1/T15.9.5: same direct-registration fix as the test above -- this test's own point
  // is the verification-email round trip, unaffected by how the account was created.
  const registerResponse = await page.request.post("/api/auth/register", {
    data: { email, password },
  });
  expect(registerResponse.ok()).toBe(true);

  const body = await waitForEmailBody(apiBase, email);
  const token = extractToken(body);

  // The email link's own GET only renders the page -- it is this explicit button click
  // that issues the POST (T12.4.5: a mail scanner pre-fetching the GET link could never
  // reach this click).
  await page.goto(`/verify?token=${token}`);
  await page.getByRole("button", { name: "VERIFY EMAIL" }).click();
  await expect(page.getByText("Email verified. You can now log in.")).toBeVisible();

  // T15.24.1 fix round 1 (ASVS V6.3.3, DEC-156 Q1): a brand-new account has no MFA either --
  // the forced-login gate lands it on /account/security, never /chat, until this completes
  // it; this test's own point (the verification round trip) is already proven above.
  await loginAndReachChat(page, email, password);
  await completeForcedEnrollment(page, password);
});

test("a forged session cookie still gets 401 from the backend (T12.1.8)", async ({ page }) => {
  // `page.context().addCookies(...)` (CDP's Storage.setCookies) kept rejecting every
  // combination tried for a `__Host-` prefixed cookie ("Invalid cookie fields", "Cookie
  // should have either url or path", url+domain, url+path, bare url, url with a trailing
  // slash -- all reproduced) with this Playwright/Chromium pair. `document.cookie` (the
  // same readable-cookie API the CSRF cookie itself is designed to be read with, T12.1.4)
  // is the standard, well-tested path instead -- Chromium enforces the SAME `__Host-`
  // rules (Secure, Path=/, no Domain) for a script-set cookie, and this works.
  await page.goto("/");
  await page.evaluate(() => {
    document.cookie = "__Host-secrag_session=not-a-real-session-id; Path=/; Secure; SameSite=Lax";
  });
  // The middleware only checks the cookie's PRESENCE (D8): this forged one passes that
  // UX-only guard and the chat shell loads, but its own data call (GET /conversations)
  // gets 401 from the backend and the page redirects itself back to /login.
  await page.goto("/chat");
  await expect(page).toHaveURL(/\/login$/, { timeout: 15_000 });
});
