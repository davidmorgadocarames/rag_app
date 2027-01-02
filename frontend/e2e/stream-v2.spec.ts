// T15.13.2 (block 15-stream-fe; backend T15.13.1, block 15-stream-be): streaming v2, end to
// end.
//
// (1) The dormant posture (DEC-125, X13): `/stream/v2/*` is unreachable through the BFF in
//     the real, running app -- the same zero-attack-surface guarantee `dormant.spec.ts`
//     proves for `rag-answer-cache`. No session needed: an unlisted-in-this-shape path is a
//     404 regardless of who is asking.
// (2) The preview harness (`/chat/stream-v2`, never linked from the real nav): with the
//     backend MOCKED at the browser's own network layer (Playwright `page.route` -- the real
//     `/stream/v2/*` routes do not exist to call in this shape, by design) -- drives the
//     three new UI states this block ships: streaming (append-only), Stop -> "stopped by
//     user", and a dropped connection that reconnects with Last-Event-ID and never
//     duplicates already-rendered text (idempotent by seq). The page itself sits behind
//     `FeatureGate` (dormant `streaming-v2`), so `/api/me/features` is ALSO mocked here --
//     the same technique `rollout.spec.ts` uses to prove both FeatureGate outcomes for this
//     exact page -- otherwise the gate's non-preview-all backend fails the gate closed and
//     there is no composer to drive at all.
import { expect, test } from "@playwright/test";

import { loginAndReachChat } from "./helpers.ts";

const PLAIN_USER_EMAIL = process.env.E2E_PLAIN_USER_EMAIL;
const PASSWORD = process.env.E2E_ADMIN_PASSWORD; // same throwaway secret every spec here reuses

test.skip(
  !PLAIN_USER_EMAIL || !PASSWORD,
  "E2E_PLAIN_USER_EMAIL/E2E_ADMIN_PASSWORD not set -- only scripts/gate.sh's step_e2e sets these",
);

test("the dormant stream-v2 routes do not exist through the BFF (X13, DEC-125)", async ({
  page,
}) => {
  const start = await page.request.post("/api/stream/v2/chat", { data: { question: "x" } });
  expect(start.status()).toBe(404);

  const taskId = "00000000-0000-0000-0000-000000000000";
  const events = await page.request.get(`/api/stream/v2/${taskId}`);
  expect(events.status()).toBe(404);

  const stop = await page.request.post(`/api/stream/v2/${taskId}/stop`);
  expect(stop.status()).toBe(404);
});

function sse(seq: number, type: string, data: object): string {
  return `id: ${seq}\nevent: ${type}\ndata: ${JSON.stringify(data)}\n\n`;
}

test("streaming v2 preview: append-only render, Stop freezes 'stopped by user', reconnect replays by seq without duplicating already-rendered text", async ({
  page,
}) => {
  await loginAndReachChat(page, PLAIN_USER_EMAIL as string, PASSWORD as string);
  // Every other spec using loginAndReachChat waits for the post-login navigation to land on
  // /chat before doing anything else (see plan-panel.spec.ts, access-modes.spec.ts,
  // sessions.spec.ts, ...) -- loginAndReachChat itself only clicks ENTER and returns, it does
  // not wait for the redirect/cookie to settle. Without this wait, the page.goto below races
  // the login's own navigation and lands back on /login (session cookie not set yet), which is
  // exactly the "locator.fill: Test timeout exceeded while waiting for the placeholder"
  // symptom this test hit in the gate.
  await expect(page).toHaveURL(/\/chat$/);

  const taskId = "11111111-1111-1111-1111-111111111111";

  // `app/chat/stream-v2/page.tsx` is wrapped in `FeatureGate` for the `streaming-v2`
  // feature, which is `stage="dormant"` (backend/src/rag_app/features.py) -- the gate's e2e
  // backend never runs with `preview_all=True` (test 1 above proves the real BFF routes are
  // still a genuine 404), so the real `/me/features` response never lists `streaming-v2` and
  // `FeatureGate` fails closed to the not-found page, leaving no placeholder for the fill()
  // below to ever find (a 90s timeout, not a login race -- this mock was simply missing).
  // Mocked here the SAME way `rollout.spec.ts` already proves both FeatureGate outcomes for
  // this exact page.
  await page.route("**/api/me/features", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        features: [
          { id: "streaming-v2", name: "Streaming v2", rollout: "on", enabled_for_me: true },
        ],
      }),
    });
  });

  await page.route("**/api/stream/v2/chat", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ task_id: taskId, conversation_id: "c1" }),
    });
  });

  let eventsCallCount = 0;
  await page.route(`**/api/stream/v2/${taskId}`, async (route) => {
    eventsCallCount += 1;
    if (eventsCallCount === 1) {
      // First connection: two tokens, then the response ends with no terminal event -- the
      // client must reconnect, never report this alone as a final error.
      await route.fulfill({
        status: 200,
        contentType: "text/event-stream",
        body: sse(1, "stage", { stage: "generating" }) + sse(2, "token", { text: "Hello" }),
      });
    } else {
      // Reconnect (Last-Event-ID: 2): the server replays seq 2 again (must be dropped,
      // idempotent by seq) before the genuinely new seq 3 and the terminal "stopped" event.
      const lastEventId = await route.request().headerValue("last-event-id");
      expect(lastEventId).toBe("2");
      await route.fulfill({
        status: 200,
        contentType: "text/event-stream",
        body:
          sse(2, "token", { text: "Hello" }) +
          sse(3, "token", { text: " world" }) +
          sse(4, "stopped", { text: "stopped by user" }),
      });
    }
  });

  await page.route(`**/api/stream/v2/${taskId}/stop`, async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ task_id: taskId, detail: "stop requested" }),
    });
  });

  await page.goto("/chat/stream-v2");
  await page.getByPlaceholder("Ask a security question…").fill("How do I prevent SQL injection?");
  await page.getByTestId("stream-v2-start").click();

  // Streaming: the first token is appended into the one block (append-only).
  await expect(page.getByTestId("stream-v2-block")).toContainText("Hello");
  await page.screenshot({ path: "test-results/stream-v2-streaming.png" });

  // The dropped connection (no terminal event) shows "Reconnecting…", never an error.
  await expect(page.getByTestId("stream-v2-reconnecting")).toBeVisible();
  await page.screenshot({ path: "test-results/stream-v2-reconnecting.png" });

  // Stop, while the reconnect is in flight -- the POST is sent now; the actual freeze comes
  // from the "stopped" event the reconnected stream delivers below.
  await page.getByTestId("stream-v2-stop").click();

  await expect(page.getByTestId("stream-v2-stopped")).toBeVisible();
  const text = await page.getByTestId("stream-v2-block").innerText();
  // Append-only + idempotent by seq: "Hello world" appears, and "Hello" is never duplicated
  // despite the server replaying seq 2 on reconnect.
  expect(text).toContain("Hello world");
  expect(text).toContain("stopped by user");
  expect(text.match(/Hello/g)?.length).toBe(1);
  await page.screenshot({ path: "test-results/stream-v2-stopped.png" });

  expect(eventsCallCount).toBe(2);
});
