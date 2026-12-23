// DA-bug-frontend-a-2 (fix round 1): `ChatPage.sendQuestion` must invalidate any in-flight
// `selectConversation()` call the moment it starts -- otherwise a question submitted while an
// earlier sidebar click's own `getConversation()` is still in flight (click conversation B,
// then press Enter before it resolves, `busy` still false at that point) goes to the old
// `activeId`, and the stale select's later resolution still looks "current" and overwrites
// `activeId`/`messages` with B's content mid-stream -- this turn's own onToken/onDone callbacks
// then patch the WRONG conversation's bubble.
//
// No component-render harness exists in this repo (no @testing-library/react/jsdom
// dependency -- see lib/adminAudit.ts's own header), so this checks the real wiring the same
// way lib/e2eSignupBudget.test.ts already does: a real call in the function's own source, not
// a rendered DOM. The actual race-safety logic itself (does starting a new token really
// invalidate the earlier one) is already covered directly by lib/latestWins.test.ts.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";

const PAGE_PATH = path.join(import.meta.dirname, "..", "app", "chat", "page.tsx");

function sendQuestionBody(): string {
  const text = readFileSync(PAGE_PATH, "utf8");
  const start = text.indexOf("async function sendQuestion(");
  assert.ok(start >= 0, "sendQuestion() was not found in app/chat/page.tsx");
  const end = text.indexOf("\n  async function onSubmit(", start);
  assert.ok(end > start, "could not isolate the end of sendQuestion()'s body");
  return text.slice(start, end);
}

test("sendQuestion starts the select guard, so a late conversation-select can never swap threads mid-stream", () => {
  const body = sendQuestionBody();
  assert.match(
    body,
    /selectGuardRef\.current\.start\(\)/,
    "sendQuestion must call selectGuardRef.current.start() -- without it, a selectConversation()" +
      " call already in flight when a question is submitted is never invalidated, and its late" +
      " resolution overwrites activeId/messages mid-stream (DA-bug-frontend-a-2).",
  );
});
