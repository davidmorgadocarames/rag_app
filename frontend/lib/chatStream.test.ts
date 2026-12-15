// Unit tests for the SSE consumer (T11.2.16): `npm test` (node --test, type stripping).
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  CONVERSATION_GONE,
  CONVERSATION_UNREADABLE,
  DAILY_CAP_REACHED,
  STOPPED_BY_USER,
  STREAM_INTERRUPTED,
  type StreamV2Done,
  consumeChatStream,
  consumeStreamV2,
  conversationLoadError,
  parseFrames,
  parseV2Frames,
  refusedStream,
} from "./chatStream.ts";

function body(...chunks: string[]): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  return new ReadableStream({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(encoder.encode(chunk));
      controller.close();
    },
  });
}

const sse = (payload: object) => `data: ${JSON.stringify(payload)}\n\n`;

function record() {
  const calls: string[] = [];
  return {
    calls,
    handlers: {
      onConversation: (id: string) => calls.push(`conversation:${id}`),
      onStage: (stage: string) => calls.push(`stage:${stage}`),
      onStep: (stage: string, step: string, phase: string, detail?: string) =>
        calls.push(`step:${stage}:${step}:${phase}${detail !== undefined ? `:${detail}` : ""}`),
      onToken: (text: string) => calls.push(`token:${text}`),
      onDone: () => calls.push("done"),
      onError: (detail: string, id: string | null) => calls.push(`error:${id}:${detail}`),
    },
  };
}

test("the id from the first event is kept and reported with the error", async () => {
  const { calls, handlers } = record();
  await consumeChatStream(
    body(
      sse({ type: "conversation", conversation_id: "c1" }),
      sse({ type: "stage", stage: "retrieving" }),
      sse({ type: "error", conversation_id: "c1", code: "retrieval_failed", detail: "down" }),
    ),
    handlers,
  );
  assert.deepEqual(calls, ["conversation:c1", "stage:retrieving", "error:c1:down"]);
});

test("T13.12.5: a step event dispatches onStep with stage/step/phase", async () => {
  const { calls, handlers } = record();
  await consumeChatStream(
    body(
      sse({ type: "conversation", conversation_id: "c1" }),
      sse({ type: "stage", stage: "retrieving" }),
      sse({ type: "step", stage: "retrieving", step: "embed_query", phase: "start" }),
      sse({ type: "step", stage: "retrieving", step: "embed_query", phase: "end" }),
      sse({ type: "done", conversation_id: "c1" }),
    ),
    handlers,
  );
  assert.deepEqual(calls, [
    "conversation:c1",
    "stage:retrieving",
    "step:retrieving:embed_query:start",
    "step:retrieving:embed_query:end",
    "done",
  ]);
});

test("T14.4.1: a step event's detail is forwarded; a missing/null detail is undefined", async () => {
  const { calls, handlers } = record();
  await consumeChatStream(
    body(
      sse({ type: "conversation", conversation_id: "c1" }),
      sse({ type: "step", stage: "classifying", step: "understood", phase: "end", detail: "security/en" }),
      sse({ type: "step", stage: "retrieving", step: "embed_query", phase: "start", detail: null }),
      sse({ type: "done", conversation_id: "c1" }),
    ),
    handlers,
  );
  assert.deepEqual(calls, [
    "conversation:c1",
    "step:classifying:understood:end:security/en",
    "step:retrieving:embed_query:start",
    "done",
  ]);
});

test("T13.12.5: an unknown event type is ignored -- an older client never crashes or misfires another handler", async () => {
  const { calls, handlers } = record();
  await consumeChatStream(
    body(
      sse({ type: "conversation", conversation_id: "c1" }),
      sse({ type: "some_future_event", stage: "retrieving", whatever: 42 }),
      sse({ type: "done", conversation_id: "c1" }),
    ),
    handlers,
  );
  assert.deepEqual(calls, ["conversation:c1", "done"]);
});

test("frames split across chunks are reassembled; done ends the stream", async () => {
  const { calls, handlers } = record();
  const all = sse({ type: "conversation", conversation_id: "c2" }) + sse({ type: "token", text: "hi" });
  await consumeChatStream(
    body(all.slice(0, 7), all.slice(7, 40), all.slice(40), sse({ type: "done", conversation_id: "c2" })),
    handlers,
  );
  assert.deepEqual(calls, ["conversation:c2", "token:hi", "done"]);
});

test("a stream that ends without done/error is reported, never left hanging", async () => {
  const { calls, handlers } = record();
  await consumeChatStream(
    body(sse({ type: "conversation", conversation_id: "c3" }), sse({ type: "stage", stage: "generating" })),
    handlers,
  );
  assert.deepEqual(calls, ["conversation:c3", "stage:generating", `error:c3:${STREAM_INTERRUPTED}`]);
});

test("a broken connection is reported as an error with the id", async () => {
  const { calls, handlers } = record();
  const encoder = new TextEncoder();
  let pulls = 0;
  const broken = new ReadableStream<Uint8Array>({
    pull(controller) {
      pulls += 1;
      if (pulls === 1) {
        controller.enqueue(encoder.encode(sse({ type: "conversation", conversation_id: "c4" })));
      } else {
        controller.error(new Error("network down"));
      }
    },
  });
  await consumeChatStream(broken, handlers);
  assert.equal(calls.at(-1), `error:c4:${STREAM_INTERRUPTED}`);
});

test("malformed frames are skipped", () => {
  const [events, rest] = parseFrames("data: {oops\n\n" + sse({ type: "stage", stage: "x" }) + "data: {");
  assert.deepEqual(events, [{ type: "stage", stage: "x" }]);
  assert.equal(rest, "data: {");
});

test("keep-alive comment frames are ignored (DA-G2-3)", async () => {
  const { calls, handlers } = record();
  await consumeChatStream(
    body(": keep-alive\n\n", sse({ type: "conversation", conversation_id: "c1" }), ": keep-alive\n\n",
      sse({ type: "done", conversation_id: "c1" })),
    handlers,
  );
  assert.deepEqual(calls, ["conversation:c1", "done"]);
});

test("the daily answer cap ends the turn with its message and keeps the id (R6-1)", async () => {
  const server = "SecRAG has reached its daily answer limit. Please come back after midnight UTC.";
  const withDetail = record();
  await consumeChatStream(
    body(
      sse({ type: "conversation", conversation_id: "c1" }),
      sse({ type: "error", conversation_id: "c1", code: "daily_cap_reached", detail: server }),
    ),
    withDetail.handlers,
  );
  assert.deepEqual(withDetail.calls, ["conversation:c1", `error:c1:${server}`]);

  const noDetail = record();
  await consumeChatStream(
    body(
      sse({ type: "conversation", conversation_id: "c2" }),
      sse({ type: "error", conversation_id: "c2", code: "daily_cap_reached" }),
    ),
    noDetail.handlers,
  );
  assert.deepEqual(noDetail.calls, ["conversation:c2", `error:c2:${DAILY_CAP_REACHED}`]);
});

test("a 404 before streaming drops the stale conversation id (DA-G2-7)", () => {
  assert.deepEqual(refusedStream(404, "conversation not found", "c1"), {
    detail: CONVERSATION_GONE,
    conversationId: null,
    dropConversation: true,
  });
  assert.deepEqual(refusedStream(429, "rate limit exceeded", "c1"), {
    detail: "rate limit exceeded",
    conversationId: "c1",
    dropConversation: false,
  });
});

test("an unreadable (409) or vanished (404) conversation gets a clear message (DA-G2-7)", () => {
  assert.deepEqual(conversationLoadError(409, "this conversation cannot be decrypted right now"), {
    message: CONVERSATION_UNREADABLE,
    clear: true,
  });
  assert.deepEqual(conversationLoadError(404, "conversation not found"), {
    message: CONVERSATION_GONE,
    clear: true,
  });
  assert.deepEqual(conversationLoadError(500, "request failed (500)"), {
    message: "request failed (500)",
    clear: false,
  });
});

// --- Streaming v2 (T15.13.2, block 15-stream-fe) --------------------------------------------

function bodyV2(...chunks: string[]): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  return new ReadableStream({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(encoder.encode(chunk));
      controller.close();
    },
  });
}

const sseV2 = (seq: number, type: string, data: object) =>
  `id: ${seq}\nevent: ${type}\ndata: ${JSON.stringify(data)}\n\n`;

function recordV2() {
  const calls: string[] = [];
  return {
    calls,
    handlers: {
      onStage: (stage: string) => calls.push(`stage:${stage}`),
      onStep: (stage: string, step: string, phase: string, detail?: string) =>
        calls.push(`step:${stage}:${step}:${phase}${detail !== undefined ? `:${detail}` : ""}`),
      onToken: (text: string) => calls.push(`token:${text}`),
      onDone: (data: StreamV2Done) =>
        calls.push(`done:${data.answer}:${data.ttft_ms}:${data.abstention_reason ?? ""}`),
      onStopped: (text: string) => calls.push(`stopped:${text}`),
      onError: (code: string) => calls.push(`error:${code}`),
    },
  };
}

test("v2: parseV2Frames reads id/event/data lines; a frame missing id or event is skipped", () => {
  const [events, rest] = parseV2Frames(
    "id: 1\nevent: stage\ndata: {\"stage\":\"x\"}\n\n" +
      ": keep-alive\n\n" +
      "event: token\ndata: {\"text\":\"no id\"}\n\n" +
      "id: 2\nevent: token\ndata: {oops\n\n" +
      "id: 3",
  );
  assert.deepEqual(events, [{ seq: 1, type: "stage", data: { stage: "x" } }]);
  assert.equal(rest, "id: 3");
});

test("v2: stage/step/token/done are dispatched in order", async () => {
  const { calls, handlers } = recordV2();
  await consumeStreamV2(
    bodyV2(
      sseV2(1, "stage", { stage: "retrieving" }),
      sseV2(2, "step", { stage: "retrieving", step: "embed_query", phase: "start", detail: null }),
      sseV2(3, "token", { text: "Hello" }),
      sseV2(4, "done", { answer: "Hello", abstained: false, grounded: true, ttft_ms: 42.5 }),
    ),
    handlers,
  );
  assert.deepEqual(calls, [
    "stage:retrieving",
    "step:retrieving:embed_query:start",
    "token:Hello",
    "done:Hello:42.5:",
  ]);
});

test("v2: an optional abstention_reason (blk/abstain-contract) is forwarded when present, absent otherwise", async () => {
  const { calls, handlers } = recordV2();
  await consumeStreamV2(
    bodyV2(
      sseV2(1, "done", {
        answer: "",
        abstained: true,
        grounded: false,
        ttft_ms: null,
        abstention_reason: "no_match",
      }),
    ),
    handlers,
  );
  assert.deepEqual(calls, ["done::null:no_match"]);
});

test("v2: Stop freezes the text 'stopped by user' (T15.13.1's own done-when) and ends the turn", async () => {
  const { calls, handlers } = recordV2();
  const result = await consumeStreamV2(
    bodyV2(
      sseV2(1, "token", { text: "partial" }),
      sseV2(2, "stopped", { text: STOPPED_BY_USER }),
      // Anything after the terminal event (should never happen server-side, but proves the
      // client freezes too) is never dispatched.
      sseV2(3, "token", { text: "more" }),
    ),
    handlers,
  );
  assert.deepEqual(calls, ["token:partial", `stopped:${STOPPED_BY_USER}`]);
  assert.deepEqual(result, { lastSeq: 2, finished: true });
});

test("v2: idempotent by seq -- a replayed/duplicate event (seq <= lastSeq) is dropped, never re-rendered", async () => {
  const { calls, handlers } = recordV2();
  await consumeStreamV2(
    bodyV2(
      sseV2(1, "token", { text: "Hello" }),
      sseV2(1, "token", { text: "Hello" }), // duplicate seq: dropped
      sseV2(2, "token", { text: " world" }),
    ),
    handlers,
  );
  assert.deepEqual(calls, ["token:Hello", "token: world"]);
});

test("v2: a dropped connection with no terminal event reports finished=false (the caller reconnects, not an immediate error)", async () => {
  const { calls, handlers } = recordV2();
  const result = await consumeStreamV2(
    bodyV2(sseV2(1, "stage", { stage: "generating" }), sseV2(2, "token", { text: "Hi" })),
    handlers,
  );
  assert.deepEqual(calls, ["stage:generating", "token:Hi"]);
  assert.deepEqual(result, { lastSeq: 2, finished: false });
});

test("v2: a reconnect (sinceSeq from the previous result) never duplicates already-dispatched text", async () => {
  const { calls, handlers } = recordV2();
  const first = await consumeStreamV2(
    bodyV2(sseV2(1, "token", { text: "Hello" }), sseV2(2, "token", { text: " world" })),
    handlers,
  );
  assert.equal(first.finished, false);
  // The server replays from Last-Event-ID (= first.lastSeq), which always includes the last
  // event already seen, plus the new terminal one.
  const second = await consumeStreamV2(
    bodyV2(
      sseV2(2, "token", { text: " world" }),
      sseV2(3, "done", { answer: "Hello world", abstained: false, grounded: true, ttft_ms: 10 }),
    ),
    handlers,
    first.lastSeq,
  );
  assert.deepEqual(calls, ["token:Hello", "token: world", "done:Hello world:10:"]);
  assert.deepEqual(second, { lastSeq: 3, finished: true });
});

test("v2: an unrecognised event type is ignored -- an older client never crashes or misfires another handler", async () => {
  const { calls, handlers } = recordV2();
  await consumeStreamV2(
    bodyV2(
      sseV2(1, "some_future_event", { whatever: 42 }),
      sseV2(2, "done", { answer: "x", abstained: false, grounded: true, ttft_ms: 1 }),
    ),
    handlers,
  );
  assert.deepEqual(calls, ["done:x:1:"]);
});

test("v2: an error event reports its code", async () => {
  const { calls, handlers } = recordV2();
  await consumeStreamV2(bodyV2(sseV2(1, "error", { code: "generation_failed" })), handlers);
  assert.deepEqual(calls, ["error:generation_failed"]);
});
