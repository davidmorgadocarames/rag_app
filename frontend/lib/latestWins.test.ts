import assert from "node:assert/strict";
import { test } from "node:test";

import { createLatestWinsGuard } from "./latestWins.ts";

test("the first token is current right after it is started", () => {
  const guard = createLatestWinsGuard();
  const token = guard.start();
  assert.equal(guard.isCurrent(token), true);
});

test("starting a second attempt invalidates the first token, even though the first call has not resolved yet", () => {
  const guard = createLatestWinsGuard();
  const first = guard.start();
  const second = guard.start();
  assert.equal(guard.isCurrent(first), false);
  assert.equal(guard.isCurrent(second), true);
});

test("FE-M2: a slower earlier call that resolves AFTER a faster later one is correctly identified as stale", () => {
  // Models two sidebar clicks (A then B) where A's network response arrives last: the guard
  // must still say A's token is not current, regardless of resolution order -- it only ever
  // tracks which `start()` call was the latest, never which one settled last.
  const guard = createLatestWinsGuard();
  const tokenA = guard.start(); // user clicks conversation A
  const tokenB = guard.start(); // user immediately clicks conversation B

  // B's response arrives first.
  assert.equal(guard.isCurrent(tokenB), true);
  // A's response arrives afterwards -- must be dropped, not applied over B's already-shown state.
  assert.equal(guard.isCurrent(tokenA), false);
});

test("DA-bug-frontend-a-2: a question sent while a select is still loading invalidates that select, so its late result is dropped", () => {
  // Models the exact race: click conversation B (selectConversation starts a token and calls
  // getConversation, not yet resolved), then submit a question before it resolves
  // (sendQuestion must ALSO call start()). B's getConversation then resolves late -- it must
  // no longer be current, so the UI stays on whatever sendQuestion's own stream is writing to.
  const guard = createLatestWinsGuard();
  const selectToken = guard.start(); // selectConversation("B") starts; getConversation(B) in flight
  const sendToken = guard.start(); // the user presses Enter before B's getConversation resolves
  assert.equal(guard.isCurrent(sendToken), true);
  assert.equal(guard.isCurrent(selectToken), false); // B's late result must be dropped, not applied
});

test("tokens are never reused or equal to each other across many starts", () => {
  const guard = createLatestWinsGuard();
  const seen = new Set<number>();
  for (let i = 0; i < 10; i += 1) {
    seen.add(guard.start());
  }
  assert.equal(seen.size, 10);
});
