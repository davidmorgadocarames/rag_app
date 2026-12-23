// `ChatPage.sendQuestion` must invalidate any in-flight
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

// A regex check against the raw source is satisfied just as well by the call sitting inside a
// `//`/`/* */` comment -- which proves nothing about the real wiring -- so comments (and the
// contents of string/template literals, where `//`/`/*` are not comments at all) are stripped
// first. A small hand-rolled scanner rather than a single regex, since JS/TS comment and
// string syntax cannot be matched correctly by a regex alone (quotes nested inside comments,
// `/` inside strings, etc).
function stripCommentsAndStrings(code: string): string {
  let out = "";
  let i = 0;
  while (i < code.length) {
    const two = code.slice(i, i + 2);
    if (two === "//") {
      while (i < code.length && code[i] !== "\n") i++;
      continue;
    }
    if (two === "/*") {
      i += 2;
      while (i < code.length && code.slice(i, i + 2) !== "*/") i++;
      i += 2;
      continue;
    }
    const ch = code[i];
    if (ch === '"' || ch === "'" || ch === "`") {
      i++;
      while (i < code.length && code[i] !== ch) {
        i += code[i] === "\\" ? 2 : 1;
      }
      i++;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function sendQuestionBody(): string {
  const text = readFileSync(PAGE_PATH, "utf8");
  const start = text.indexOf("async function sendQuestion(");
  assert.ok(start >= 0, "sendQuestion() was not found in app/chat/page.tsx");
  const end = text.indexOf("\n  async function onSubmit(", start);
  assert.ok(end > start, "could not isolate the end of sendQuestion()'s body");
  return stripCommentsAndStrings(text.slice(start, end));
}

test("sendQuestion starts the select guard, so a late conversation-select can never swap threads mid-stream", () => {
  const body = sendQuestionBody();
  assert.match(
    body,
    /selectGuardRef\.current\.start\(\)/,
    "sendQuestion must call selectGuardRef.current.start() -- without it, a selectConversation()" +
      " call already in flight when a question is submitted is never invalidated, and its late" +
      " resolution overwrites activeId/messages mid-stream.",
  );
});

test("the check ignores a call that only sits inside a comment", () => {
  const commented = `async function sendQuestion() {\n  // selectGuardRef.current.start();\n  doSomethingElse();\n}\n  async function onSubmit(`;
  const stripped = stripCommentsAndStrings(commented);
  assert.doesNotMatch(stripped, /selectGuardRef\.current\.start\(\)/);
});
